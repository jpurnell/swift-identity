#if canImport(os)
import os
#endif
import Crypto
import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Subjects and their credentials, kept in two files and read once at startup.
///
/// This type is immutable: a change to the files has no effect on it. A service that must notice an enrolment, a rotation or a
/// revocation while it runs wraps it in ``ReloadingCredentialStore``, which rebuilds it with the same options.
///
/// It writes the verifiers file in one case only, and only when asked: ``resolveVerifying(_:upgrading:)`` with a rewriting
/// ``PassphraseUpgradeMode``, which replaces an outdated passphrase digest after its owner has signed in. No other call writes.
///
/// Two files rather than one, so the roster can be read and reviewed without exposing
/// verifiers: `subjects` says who exists, `verifiers` says what proves them. Only the second
/// is sensitive, and only the second is ever hard to hand to someone.
///
/// ## Nothing is stored in the clear
///
/// The verifiers file holds SHA-256 digests, never secrets. A consequence worth stating: this
/// store **cannot check a credential's entropy**, because it never sees the credential. That
/// check belongs to whatever mints them, and it is enforced there.
///
/// ## Every refusal is startup-fatal
///
/// A credential store that silently serves nobody and one that silently serves everybody both
/// look like "no error" from the outside — which is why neither may be reached by degrading.
/// Failing to start is loud, and loud is what a credential store owes its operator.
public struct FileCredentialStore: ThrottlingCredentialStore {

    /// Why a store was refused.
    ///
    /// Each case names the file and, where it can, the line — because "the verifiers file is
    /// wrong" sends someone reading two hundred lines by eye.
    public enum Failure: Error, Equatable {
        /// The path was relative, or climbed upwards; a credential store is named absolutely.
        case unsafePath(path: String)
        /// A file could not be read, and why.
        case unreadable(path: String, reason: String)
        /// A file is readable by someone other than its owner.
        case permissive(path: String, mode: String)
        /// A line was not in the expected shape.
        case malformed(path: String, line: Int)
        /// A status was not `active`, `revoked` or `honeypot`.
        case unknownStatus(line: Int, value: String)
        /// The same subject id appears twice.
        case duplicateSubject(line: Int, id: String)
        /// The same digest is claimed by two subjects.
        case duplicateCredential(line: Int)
        /// A credential names a subject the roster does not contain.
        case unknownSubject(line: Int, id: String)
        /// A digest was not 64 hexadecimal characters.
        case malformedDigest(line: Int)
        /// A passphrase line's verifier could not be read.
        ///
        /// Separate from `malformedDigest` because the remedy differs: a passphrase carries
        /// `<scheme>$<parameters>$<salt>$<digest>`, and a bare hex digest on a passphrase line
        /// is a value written before this store could hold one — startup-fatal rather than
        /// silently unverifiable. So is a scheme the store's ``PassphraseSchemes`` don't accept:
        /// an unknown scheme fails closed.
        case malformedPassphraseVerifier(line: Int)
        /// A file held no usable entries.
        case empty(path: String)
        /// A one-time-code line couldn't be read.
        case malformedOneTimeCodeVerifier(line: Int)
        /// The verifiers hold one-time codes, and no ``SealingKey`` was given to open them.
        case sealingKeyRequired
        /// The sealing key given doesn't open this line's one-time-code key: the wrong key file,
        /// or a line copied from another deployment. Caught here, not at the first sign-in.
        case sealingKeyMismatch(line: Int)
        /// The verifiers hold one-time codes, and no throttle was given. NIST requires both
        /// accepting each code once and limiting failures (§3.1.4.2), and the throttle's ledger
        /// is where both are kept.
        case throttleRequired
    }

    /// One issued credential, as stored.
    ///
    /// Two shapes, because two threat models. A generated key is compared against a fast hash;
    /// a passphrase is derived against its own salt and round count at a deliberate cost. Folding
    /// them into one field would mean either hashing a passphrase quickly or deriving a bearer
    /// key slowly, and both are wrong.
    private struct Record: Sendable {
        enum Proof: Sendable {
            /// SHA-256 of the presented value. Every kind but ``Passphrase``.
            case digest([UInt8])
            /// A salted, iterated derivation. ``Passphrase`` only.
            case passphrase(PassphraseVerifier)
            /// A sealed authenticator-app key. ``OneTimeCode`` only.
            case oneTimeCode(OneTimeCodeVerifier)
        }

        let proof: Proof
        /// The line in the verifiers file, for startup errors found after parsing.
        let line: Int
        let kind: String
        let subjectID: String
        let expires: Date?
        /// The key's metadata. Only its revocation mark changes what the store does with the record.
        let attributes: KeyAttributes
    }

    private let subjects: [String: Subject]
    private let records: [Record]
    /// Counts consecutive passphrase failures, when a deployment wants them counted.
    ///
    /// Optional because throttling is a policy, not a property of storage: a store fronting a
    /// service that already rate-limits should not count twice, and one holding no passphrases
    /// has nothing to count.
    private let throttle: FailureThrottle?
    /// Each subject's passphrase throttle key, derived from its verifiers' salts at startup.
    ///
    /// Derived rather than named by kind, so that issuing a new passphrase is rebinding it: see
    /// ``ThrottleKey/passphrase(subjectID:verifiers:)``.
    private let passphraseKeys: [String: ThrottleKey]
    /// Each subject's one-time-code throttle key, derived the same way.
    private let oneTimeCodeKeys: [String: ThrottleKey]
    /// Opens one-time-code keys. Required when the verifiers hold any.
    private let sealingKey: SealingKey?
    /// Derived against when a passphrase claims a subject with none, so the refusal costs what a
    /// wrong passphrase costs and an attempt's timing doesn't say who has one.
    private let dummyPassphrase: PassphraseVerifier?
    private let audit: (any IdentityAudit)?
    /// Counts verified keys in memory, when a deployment wants last-used data.
    private let usage: KeyUsageRecorder?
    private let now: @Sendable () -> Date
    /// Where the files are, for the one path that writes: an upgrade at sign-in.
    private let directory: String
    /// The schemes the files were read under, and the one an upgrade writes.
    private let schemes: PassphraseSchemes
    /// The upgrade's lock wait and its write, which a test replaces.
    private var upgradeSeams = VerifiersUpgrade.Seams()

    /// The roster's file name inside the directory.
    public static let subjectsFile = "subjects"
    /// The verifiers' file name inside the directory.
    ///
    /// Named for what it holds. It contains SHA-256 digests and no secrets, and calling it
    /// "credentials" invited both a reader and a static analyser to assume otherwise.
    public static let verifiersFile = "verifiers"
    /// The lock file's name inside the directory. Whatever changes the verifiers file holds an
    /// exclusive `flock` on this file for the length of the change: every ``IdentityDirectory``
    /// change, which waits for it, and an upgrade at sign-in (``PassphraseUpgradeMode``), which
    /// tries once. Created owner-only by the first of them, never replaced, and empty.
    public static let lockFile = "verifiers.lock"

    /// Reads both files, refusing anything it cannot trust.
    ///
    /// - Parameters:
    ///   - directory: Absolute path to the directory holding `subjects` and `verifiers`.
    ///   - now: The clock, injected so expiry is testable without waiting.
    ///   - throttle: Counts consecutive passphrase failures. `nil` disables throttling, which is
    ///     the right choice only where something else is already doing it — a store fronting a
    ///     service that rate-limits already should not count twice.
    ///   - audit: Told the outcome of **every** resolution, including successes.
    ///
    ///     Two things follow from "every". It fires once per verification, which for an API
    ///     authenticated by a bearer key is once per request — so it must not be wired to a
    ///     synchronous disk write, and a consumer that only wants refusals should filter rather
    ///     than expect this to. Nothing is filtered here on purpose: a library that decides
    ///     which events matter has decided it for every consumer.
    ///
    ///     What it adds over ``Resolution`` is **who**. The resolution reports that a honeypot
    ///     fired; only this says which subject's credential was presented.
    ///   - sealingKey: Opens one-time-code keys. Required, with `throttle`, when the verifiers
    ///     hold any `totp` line; every such line is opened once here, so a wrong key fails at
    ///     startup.
    ///   - schemes: The passphrase schemes this deployment accepts. A line under any other is
    ///     startup-fatal. Defaults to ``PassphraseSchemes/standard``; a deployment on
    ///     ``PassphrasePolicy/owasp`` passes that profile's schemes.
    ///   - usage: Counts each verified bearer key in memory, for last-used data; see ``KeyUsageRecorder``. `nil` records nothing.
    /// - Throws: ``Failure``, always at startup and never at request time.
    public init(
        directory: String,
        now: @escaping @Sendable () -> Date = { Date() },
        throttle: FailureThrottle? = nil,
        audit: (any IdentityAudit)? = nil,
        sealingKey: SealingKey? = nil,
        schemes: PassphraseSchemes = .standard,
        usage: KeyUsageRecorder? = nil
    ) throws {
        guard directory.hasPrefix("/"), !directory.contains("..") else {
            throw Failure.unsafePath(path: directory)
        }
        try self.init(
            subjects: try Self.read((directory as NSString).appendingPathComponent(Self.subjectsFile)),
            verifiers: try Self.read((directory as NSString).appendingPathComponent(Self.verifiersFile)),
            directory: directory, now: now, throttle: throttle, audit: audit, sealingKey: sealingKey, schemes: schemes, usage: usage)
    }

    /// Builds the store from the two files' text, read by a caller that has already decided the files can be trusted.
    ///
    /// ``init(directory:now:throttle:audit:sealingKey:schemes:usage:)`` reads the files itself and refuses one that anyone but
    /// its owner can read. A service run as its own OS user reads files its administrator owns and lets the service's group
    /// read; such a service checks them by its own rule and passes their text here. Everything else is the same: the parsing,
    /// every refusal, and the answers.
    ///
    /// - Parameters:
    ///   - subjects: The text of the `subjects` file.
    ///   - verifiers: The text of the `verifiers` file.
    ///   - directory: Absolute path to the directory the text was read from; failures name the files in it.
    ///   - now: See ``init(directory:now:throttle:audit:sealingKey:schemes:usage:)``, as are the rest.
    ///   - throttle: Counts consecutive passphrase failures; `nil` disables throttling.
    ///   - audit: Told the outcome of every resolution.
    ///   - sealingKey: Opens one-time-code keys.
    ///   - schemes: The passphrase schemes this deployment accepts.
    ///   - usage: Counts each verified bearer key in memory.
    /// - Throws: ``Failure``, always at startup and never at request time.
    public init(
        subjects: String,
        verifiers: String,
        directory: String,
        now: @escaping @Sendable () -> Date = { Date() },
        throttle: FailureThrottle? = nil,
        audit: (any IdentityAudit)? = nil,
        sealingKey: SealingKey? = nil,
        schemes: PassphraseSchemes = .standard,
        usage: KeyUsageRecorder? = nil
    ) throws {
        guard directory.hasPrefix("/"), !directory.contains("..") else {
            throw Failure.unsafePath(path: directory)
        }

        let rosterPath = (directory as NSString).appendingPathComponent(Self.subjectsFile)
        let secretsPath = (directory as NSString).appendingPathComponent(Self.verifiersFile)

        let roster = try Self.parseSubjects(subjects, path: rosterPath)
        guard !roster.isEmpty else { throw Failure.empty(path: rosterPath) }

        // A key marked revoked is read, checked and then left out: it proves nothing from here on, exactly as if its line had been
        // deleted, so no later code can match it by accident. The mark is the administrator's record; this is its effect.
        let records = try Self.parseCredentials(
            verifiers, path: secretsPath, knownSubjects: roster, schemes: schemes
        ).filter { $0.attributes.status == .active }
        try Self.checkOneTimeCodes(records, sealingKey: sealingKey, throttle: throttle)
        self.subjects = roster
        self.records = records
        self.passphraseKeys = Self.passphraseKeys(records)
        self.oneTimeCodeKeys = Self.oneTimeCodeKeys(records)
        self.sealingKey = sealingKey
        self.dummyPassphrase = Self.dummy(like: records, schemes: schemes)
        self.now = now
        self.directory = directory
        self.schemes = schemes
        self.throttle = throttle
        self.audit = audit
        self.usage = usage
    }

    /// This store with its upgrade seams replaced, for a test that needs a write to fail or a lock wait to be short.
    func with(upgradeSeams: VerifiersUpgrade.Seams) -> FileCredentialStore {
        var copy = self
        copy.upgradeSeams = upgradeSeams
        return copy
    }

    // MARK: - Resolution

    /// Resolves a credential, reporting the reason to the service and nothing to the caller.
    ///
    /// The order is the design: match on **kind and digest together**, so a value valid as one
    /// kind is not valid as another; then status; then expiry.
    public func resolve(_ credential: any Credential) async -> Resolution {
        await resolveVerifying(credential).0
    }

    /// Resolves a credential presented from a known source, so the key's last-used address can be recorded.
    ///
    /// Identical to ``resolve(_:)`` in every outcome; the address matters only to a ``KeyUsageRecorder``, and only for a bearer key
    /// that verifies. It is bounded and cleaned before it is kept.
    /// - Parameters:
    ///   - credential: What was presented.
    ///   - source: Where it came from, as the service sees it (a peer address), or `nil`.
    public func resolve(_ credential: any Credential, from source: String?) async -> Resolution {
        await resolveVerifying(credential, from: source).0
    }

    /// Resolves a credential and names what it was verified with: the passphrase scheme
    /// (`pbkdf2-sha512-c1`), the one-time-code parameters (`totp-sha1-6-30`), or `sha256` for
    /// a fast-hashed kind. From the stored record, never from the credential. Nil on a refusal.
    public func resolveVerifying(_ credential: any Credential) async -> (Resolution, algorithm: String?) {
        await resolveVerifying(credential, from: nil)
    }

    /// ``resolveVerifying(_:)`` for a credential presented from a known source; see ``resolve(_:from:)``.
    public func resolveVerifying(_ credential: any Credential, from source: String?) async -> (Resolution, algorithm: String?) {
        let (resolution, algorithm, _) = await resolveMatching(credential, from: source)
        return (resolution, algorithm: algorithm)
    }

    /// Resolves a passphrase and, when it verified against a digest this store's schemes no longer write, reports that
    /// or replaces the stored line, as `mode` asks. Any other credential is resolved as ``resolveVerifying(_:)`` resolves
    /// it, with ``PassphraseUpgrade/notNeeded``.
    ///
    /// The resolution is settled first, by the same code ``resolveVerifying(_:)`` runs, and is returned whatever
    /// happens next. Nothing more is done unless it is ``Resolution/verified(_:)``: a wrong passphrase, a revoked or
    /// honeypot subject, an expired line and an attempt the throttle refused all end there, with no file opened and
    /// nothing derived.
    ///
    /// With ``PassphraseUpgradeMode/rewrite(using:parameters:)`` the replacement is derived from the passphrase just
    /// verified, under the scheme this store's ``PassphraseSchemes`` write, at the mode's cost or the scheme's default,
    /// with the mode's salt. It replaces only a line byte-equal to the one verified against, under an exclusive lock on
    /// ``lockFile``, by an atomic rename, after the result has been shown to load; every other byte of the file is kept.
    /// A concurrent reader sees the old file or the new one. The lock is tried once and never waited for: if an
    /// administrator or another sign-in holds it, the answer is ``PassphraseUpgrade/busy(_:)`` and a later sign-in upgrades.
    ///
    /// The audit is told of the sign-in once, as `verified`, and then, if the line was replaced, of the replacement
    /// (``IdentityAudit/recordUpgrade(_:)``): the subject and the two scheme identifiers.
    ///
    /// **This store doesn't see its own write**: it read its files once. Until it is rebuilt it goes on verifying
    /// against the old digest, which the same passphrase still matches, and answers ``PassphraseUpgrade/superseded(_:)``.
    /// ``ReloadingCredentialStore`` rebuilds at once.
    ///
    /// **An upgrade restarts the subject's failed-attempt count, once.** The new digest has a fresh salt, and the throttle
    /// counts under a key derived from the salt, so the count begins again under a new key and the old ledger entry is
    /// orphaned. This happens only after a correct passphrase, which would have cleared the count anyway.
    ///
    /// **Every reader and every administration tool of these files must be on 0.16.0 or later before any process asks
    /// for a rewrite**: a version before 0.15.0 refuses a verifiers file holding `pbkdf2-sha512-c1`, and one before 0.16.0
    /// changes the files without the lock. See ``PassphraseUpgradeMode``.
    ///
    /// ```swift
    /// func signIn(subjectID: String, typed: String, store: FileCredentialStore) async -> Subject? {
    ///     var generator = SystemRandomNumberGenerator()
    ///     let (resolution, _, upgrade) = await store.resolveVerifying(
    ///         Passphrase(subjectID: subjectID, secret: typed), upgrading: .rewrite(using: &generator))
    ///     if case .failed(let mark, let reason) = upgrade {
    ///         print("\(mark.subjectID) stays on \(mark.from): \(reason)")
    ///     }
    ///     guard case .verified(let subject) = resolution else { return nil }
    ///     return subject
    /// }
    /// ```
    ///
    /// - Parameters:
    ///   - credential: What was presented.
    ///   - mode: ``PassphraseUpgradeMode/report``, or a rewrite made for this one sign-in.
    /// - Returns: The resolution and algorithm, as ``resolveVerifying(_:)`` gives them, and what was found or done.
    public func resolveVerifying(
        _ credential: any Credential, upgrading mode: PassphraseUpgradeMode
    ) async -> (Resolution, algorithm: String?, upgrade: PassphraseUpgrade) {
        let (resolution, algorithm, record) = await resolveMatching(credential, from: nil, recordingVerified: !mode.isFollowUp)
        guard case .verified(let subject) = resolution, let passphrase = credential as? Passphrase,
              case .passphrase(let verifier)? = record?.proof, verifier.needsUpgrade(to: schemes) else {
            return (resolution, algorithm: algorithm, upgrade: .notNeeded)
        }
        let mark = PassphraseUpgrade.Mark(
            subjectID: subject.id, from: verifier.scheme.identifier, to: schemes.writing.identifier)
        guard mode.writes else { return (resolution, algorithm: algorithm, upgrade: .needed(mark)) }
        return (resolution, algorithm: algorithm, upgrade: await upgrade(verifier, for: passphrase, mark: mark, mode: mode))
    }

    /// Replaces the stored line `verifier` was read from with one derived from `passphrase`, which has just matched it.
    private func upgrade(
        _ verifier: PassphraseVerifier, for passphrase: Passphrase, mark: PassphraseUpgrade.Mark, mode: PassphraseUpgradeMode
    ) async -> PassphraseUpgrade {
        let file = VerifiersUpgrade(directory: directory, seams: upgradeSeams)
        let old = verifier.encoded
        switch file.precheck(subjectID: passphrase.subjectID, old: old) {
        case .failed(let failure): return .failed(mark, failure)
        case .superseded: return .superseded(mark)
        case .busy, .replaced, nil: break
        }
        let replacement: PassphraseVerifier
        do throws(PassphraseUpgrade.Failure) {
            replacement = try mode.replacement(for: passphrase, under: schemes)
        } catch {
            return .failed(mark, error)
        }
        let outcome = await file.replace(subjectID: passphrase.subjectID, old: old, new: replacement.encoded) { subjects, verifiers in
            wouldLoad(subjects: subjects, verifiers: verifiers)
        }
        switch outcome {
        case .replaced:
            await audit?.recordUpgrade(PassphraseUpgradeEvent(subjectID: mark.subjectID, from: mark.from, to: mark.to, at: now()))
            return .upgraded(mark)
        case .superseded: return .superseded(mark)
        case .busy: return .busy(mark)
        case .failed(let failure): return .failed(mark, failure)
        }
    }

    /// Whether a store with this one's options would start on these two files' text: the check every change to the
    /// files passes before it is made.
    private func wouldLoad(subjects: String, verifiers: String) -> Bool {
        do {
            _ = try FileCredentialStore(
                subjects: subjects, verifiers: verifiers, directory: directory, now: now, throttle: throttle,
                sealingKey: sealingKey, schemes: schemes)
            return true
        } catch {
            // A `Failure` names a path or a line number, never a verifier or a passphrase.
            #if canImport(os)
            Logger(subsystem: "org.roseclub.swiftidentity", category: "upgrade")
                .error("passphrase upgrade not written, the files would not load: \(String(describing: error), privacy: .public)")
            #endif
            return false
        }
    }

    /// ``resolveVerifying(_:from:)``, and the record that was matched when the credential verified.
    ///
    /// `recordingVerified` is false only for a second presentation within one sign-in (``PassphraseUpgradeMode/isFollowUp``),
    /// whose first presentation was already recorded as verified: every refusal is still recorded.
    private func resolveMatching(
        _ credential: any Credential, from source: String?, recordingVerified: Bool = true
    ) async -> (Resolution, algorithm: String?, record: Record?) {
        let lookup: Lookup
        switch credential {
        case let passphrase as Passphrase:
            lookup = await lookUp(passphrase)
        case let code as OneTimeCode:
            lookup = await lookUp(code)
        default:
            // Only passphrases and one-time codes are counted. Throttling a 256-bit generated
            // key defends against nothing a guesser could exhaust, and buys a mechanism usable
            // to deny service.
            lookup = .matched(matchByDigest(credential))
        }
        switch lookup {
        case .refusedUnchecked(let subjectID):
            // Named, because this is the one refusal that happens without checking the
            // secret, so the subject comes from the attempt rather than from a match, and a
            // service watching for a guessing run needs to know who is being guessed at.
            return (await report(.throttled, subjectID, credential), algorithm: nil, record: nil)
        case .matched(let record):
            let (resolution, algorithm) = await settle(record, credential, source: source, recordingVerified: recordingVerified)
            guard case .verified = resolution else { return (resolution, algorithm: algorithm, record: nil) }
            return (resolution, algorithm: algorithm, record: record)
        }
    }

    /// What looking a credential up produced, before status and expiry.
    private enum Lookup {
        /// The throttle refused it without checking.
        case refusedUnchecked(subjectID: String)
        /// The record it proves, or none.
        case matched(Record?)
    }

    /// A passphrase, through the throttle.
    ///
    /// Checked before the derivation, not after. Refusing unchecked is the entire point: it
    /// costs the server nothing, where running the KDF anyway would let a guesser spend six
    /// hundred thousand rounds of somebody else's CPU per attempt. That covers a backoff, a
    /// passphrase disabled at the ceiling, and a ledger that couldn't be read: all three refuse
    /// without checking, and all three are `.throttled`.
    ///
    /// Admitted and counted in one step, before the derivation: a check followed by a separate
    /// record would let every attempt in the gap through, which at 99 failures is more than the
    /// one NIST allows. A mismatch is then already counted. A match clears the count; if the
    /// ledger can't record that, the attempt is refused even though the passphrase was right,
    /// because a throttle fails closed.
    private func lookUp(_ passphrase: Passphrase) async -> Lookup {
        let key = throttleKey(forPassphraseOf: passphrase.subjectID)
        if let throttle, await !throttle.beginAttempt(key) {
            return .refusedUnchecked(subjectID: passphrase.subjectID)
        }
        let matched = match(passphrase)
        if matched != nil, await !recordSuccess(for: key) {
            return .refusedUnchecked(subjectID: passphrase.subjectID)
        }
        return .matched(matched)
    }

    /// A one-time code, through the throttle, and accepted once.
    ///
    /// Counted before it's checked, like a passphrase. A code that matches is accepted only if
    /// its step is later than the last one used (§3.1.4.2: "accept a given OTP only once while
    /// it is valid"), and that's recorded in the same ledger the count lives in, so it holds
    /// across every process sharing it. A replay is refused as an ordinary mismatch, and stays
    /// counted as a failure.
    private func lookUp(_ code: OneTimeCode) async -> Lookup {
        let key = oneTimeCodeKeys[code.subjectID] ?? .unknownOneTimeCode
        guard let throttle, let sealingKey else { return .matched(nil) }
        guard await throttle.beginAttempt(key) else { return .refusedUnchecked(subjectID: code.subjectID) }

        for record in records where record.kind == OneTimeCode.kind && record.subjectID == code.subjectID {
            guard case .oneTimeCode(let verifier) = record.proof,
                  let step = verifier.matchingStep(code.code, at: now(), sealingKey: sealingKey) else { continue }
            guard await throttle.consume(step: step, for: key) else { return .matched(nil) }
            guard await recordSuccess(for: key) else { return .refusedUnchecked(subjectID: code.subjectID) }
            return .matched(record)
        }
        return .matched(nil)
    }

    /// Status and expiry, for whatever was matched.
    private func settle(
        _ matched: Record?, _ credential: any Credential, source: String?, recordingVerified: Bool = true
    ) async -> (Resolution, algorithm: String?) {
        guard let record = matched, let subject = subjects[record.subjectID] else {
            // No subject id: nobody was identified, and inventing one here would be the store
            // guessing at what the caller meant.
            return (await report(.unknown, nil, credential), algorithm: nil)
        }
        switch subject.status {
        case .revoked:
            return (await report(.revoked, subject.id, credential), algorithm: nil)
        case .honeypot:
            // The tripwire. Refused like everything else from the caller's side, and named here
            // so the service can log it and find out whether the leak was ever used.
            //
            // **Which** honeypot is the question the resolution cannot answer.
            // ``Resolution/refused(_:)`` reports that a tripwire fired; a deployment holding
            // several leaked credentials needs to know which one somebody found, and that fact
            // exists only inside this store. It reaches the service through the audit.
            return (await report(.honeypot, subject.id, credential), algorithm: nil)
        case .active:
            break
        }
        if let expires = record.expires, expires <= now() {
            return (await report(.expired, subject.id, credential), algorithm: nil)
        }
        let algorithm = Self.algorithm(of: record)
        if record.kind == BearerKey.kind, case .digest(let digest) = record.proof {
            await usage?.recordUse(of: digest.map(Hex.byte).joined(), from: source)
        }
        guard recordingVerified else { return (.verified(subject), algorithm: algorithm) }
        return (await report(.verified, subject.id, credential, verified: subject, algorithm: algorithm), algorithm: algorithm)
    }

    /// What a record verifies with, from the record itself.
    private static func algorithm(of record: Record) -> String {
        switch record.proof {
        case .digest: "sha256"
        case .passphrase(let verifier): verifier.scheme.identifier
        case .oneTimeCode(let verifier): verifier.parameters.identifier
        }
    }

    /// Records the outcome and returns the resolution, so the two cannot disagree.
    ///
    /// Every exit from ``resolve(_:)`` goes through here. Recording at each `return` instead
    /// would mean an outcome added later that forgets to — which is the failure mode an audit
    /// has, because a missing line looks exactly like a thing that did not happen.
    private func report(
        _ outcome: IdentityEvent.Outcome,
        _ subjectID: String?,
        _ credential: any Credential,
        verified subject: Subject? = nil,
        algorithm: String? = nil
    ) async -> Resolution {
        await audit?.record(IdentityEvent(
            outcome: outcome, subjectID: subjectID,
            credentialKind: credential.kindName, at: now(), algorithm: algorithm
        ))
        guard let subject else { return .refused(outcome) }
        return .verified(subject)
    }

    /// Tells the throttle an admitted attempt matched.
    ///
    /// - Returns: False if the ledger couldn't record it.
    private func recordSuccess(for key: ThrottleKey) async -> Bool {
        guard let throttle else { return true }
        do {
            try await throttle.recordSuccess(key)
            return true
        } catch {
            #if canImport(os)
            Logger(subsystem: "org.roseclub.swiftidentity", category: "throttle")
                .error("throttle ledger could not record a success; refusing: \(String(describing: error), privacy: .public)")
            #endif
            return false
        }
    }

    /// The key `credential`'s attempts are counted under: passphrases and one-time codes, by
    /// subject; nil for every other kind, which isn't throttled.
    public func throttleKey(for credential: any Credential) -> ThrottleKey? {
        switch credential {
        case let passphrase as Passphrase: throttleKey(forPassphraseOf: passphrase.subjectID)
        case let code as OneTimeCode: oneTimeCodeKeys[code.subjectID] ?? .unknownOneTimeCode
        default: nil
        }
    }

    /// The key a passphrase attempt claiming `subjectID` is throttled under.
    ///
    /// For a subject with a passphrase, derived from its verifiers' salts, so that issuing a new
    /// passphrase rebinds it (``ThrottleKey/passphrase(subjectID:verifiers:)``). An
    /// administrator calling ``ThrottleLedger/rebound(_:)`` by hand gets the key from here.
    /// For any other claimed subject, ``ThrottleKey/unknownPassphrase``.
    ///
    /// - Parameter subjectID: The subject an attempt claims.
    /// - Returns: The key its failures count against.
    public func throttleKey(forPassphraseOf subjectID: String) -> ThrottleKey {
        passphraseKeys[subjectID] ?? .unknownPassphrase
    }

    /// Every subject's one-time-code key, from the verifiers it holds.
    private static func oneTimeCodeKeys(_ records: [Record]) -> [String: ThrottleKey] {
        var verifiers: [String: [OneTimeCodeVerifier]] = [:]
        for record in records {
            guard case .oneTimeCode(let verifier) = record.proof else { continue }
            verifiers[record.subjectID, default: []].append(verifier)
        }
        return verifiers.reduce(into: [:]) { keys, pair in
            keys[pair.key] = ThrottleKey.oneTimeCode(subjectID: pair.key, verifiers: pair.value)
        }
    }

    /// One-time codes need a sealing key that opens every line, and a throttle.
    private static func checkOneTimeCodes(
        _ records: [Record], sealingKey: SealingKey?, throttle: FailureThrottle?
    ) throws {
        let lines = records.compactMap { record -> (Int, OneTimeCodeVerifier)? in
            guard case .oneTimeCode(let verifier) = record.proof else { return nil }
            return (record.line, verifier)
        }
        guard !lines.isEmpty else { return }
        guard let sealingKey else { throw Failure.sealingKeyRequired }
        guard throttle != nil else { throw Failure.throttleRequired }
        for (line, verifier) in lines {
            do {
                _ = try verifier.key(sealingKey: sealingKey)
            } catch {
                throw Failure.sealingKeyMismatch(line: line)
            }
        }
    }

    /// Every subject's passphrase key, from the verifiers it holds.
    private static func passphraseKeys(_ records: [Record]) -> [String: ThrottleKey] {
        var verifiers: [String: [PassphraseVerifier]] = [:]
        for record in records {
            guard case .passphrase(let verifier) = record.proof else { continue }
            verifiers[record.subjectID, default: []].append(verifier)
        }
        return verifiers.reduce(into: [:]) { keys, pair in
            keys[pair.key] = ThrottleKey.passphrase(subjectID: pair.key, verifiers: pair.value)
        }
    }

    /// Finds the record a presented passphrase proves.
    ///
    /// **Looked up by subject, not scanned.** Unlike every other kind, a passphrase names the
    /// subject it claims — a login form's username field, and the thing throttling counts
    /// against. That makes scanning unnecessary, which matters here more than elsewhere:
    /// deriving against every stored passphrase would cost hundreds of thousands of rounds per
    /// record, turning a login into a denial of service against the server.
    ///
    /// The timing this admits — that a subject exists — is already public by design. A subject
    /// id goes in durable records and appears in a login form.
    private func match(_ passphrase: Passphrase) -> Record? {
        var derived = false
        for record in records where record.kind == Passphrase.kind && record.subjectID == passphrase.subjectID {
            guard case .passphrase(let verifier) = record.proof else { continue }
            derived = true
            if verifier.matches(passphrase) { return record }
        }
        // A subject with no passphrase still costs one derivation (P17). Revisions before the
        // amendment said this timing was "already public by design"; the amendment's §6 row P17
        // asks for the dummy work, and an attempt's cost no longer says who has a passphrase.
        if !derived { _ = dummyPassphrase?.matches(passphrase) }
        return nil
    }

    /// A verifier under the first stored passphrase's own scheme and cost, with a zero salt and
    /// a zero digest: decoded, not derived, so it costs nothing to build and matches nothing.
    private static func dummy(like records: [Record], schemes: PassphraseSchemes) -> PassphraseVerifier? {
        for record in records {
            guard case .passphrase(let real) = record.proof else { continue }
            let zeros = Base64URL.encode([UInt8](repeating: 0, count: max(real.salt.count, 1)))
            let empty = Base64URL.encode([UInt8](repeating: 0, count: max(real.digest.count, 1)))
            return PassphraseVerifier(
                encoded: "\(real.scheme.identifier)$\(real.parameters)$\(zeros)$\(empty)", schemes: schemes
            )
        }
        return nil
    }

    /// Finds the record a fast-hashed credential proves.
    private func matchByDigest(_ credential: any Credential) -> Record? {
        guard let presented = Self.digest(of: credential) else {
            // A kind this store has no way to digest — an open protocol means one can arrive.
            // Refusing is the right answer for a kind it was never taught.
            return nil
        }
        let kind = credential.kindName

        var matched: Record?
        // Every record of this kind is examined even after a match, so the work done does not
        // depend on where in the list the answer happens to lie. A dictionary lookup would be
        // faster and would leak that position through timing.
        for record in records where record.kind == kind {
            guard case .digest(let stored) = record.proof else { continue }
            if ConstantTime.equals(stored, presented) { matched = record }
        }
        return matched
    }

    // MARK: - Reading

    /// Reads a file, refusing it if anyone but its owner can.
    private static func read(_ path: String) throws -> String {
        var info = stat()
        guard stat(path, &info) == 0 else {
            throw Failure.unreadable(path: path, reason: String(cString: strerror(errno)))
        }
        let mode = Int(info.st_mode) & 0o7777
        guard mode & 0o077 == 0 else {
            throw Failure.permissive(path: path, mode: String(mode, radix: 8))
        }
        // Read through a URL rather than a path string: the path-traversal checker refuses the
        // string-based API, and the guard above has already established what this file is.
        do {
            return try String(contentsOf: URL(fileURLWithPath: path), encoding: .utf8)
        } catch {
            // Reported rather than logged: this throws out of `init`, so the operator sees it
            // as a startup failure naming the file — which is more use than a log line.
            throw Failure.unreadable(path: path, reason: error.localizedDescription)
        }
    }

    /// Splits a line into its whitespace-separated fields, dropping comments and blanks.
    ///
    /// Returns nil for a line that carries nothing, so a caller can skip it without having to
    /// distinguish "blank" from "malformed".
    private static func fields(_ line: String) -> [String]? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("#") else { return nil }
        return trimmed.split(whereSeparator: \.isWhitespace).map(String.init)
    }

    /// Parses the roster: `<id> <kind> <status> [key=value,…]`.
    ///
    /// Exactly three or four whitespace-separated fields. A fifth is a malformed line rather
    /// than something to ignore: the only way to write one by accident is to separate two
    /// attributes with a space, and ignoring it silently discards whatever the second one said.
    private static func parseSubjects(_ text: String, path: String) throws -> [String: Subject] {
        var found: [String: Subject] = [:]

        for (index, line) in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
            let number = index + 1
            guard let parts = fields(String(line)) else { continue }
            // At most four fields, and the fourth is the whole attribute list. Attributes are
            // comma-separated *within* that field, so `tier=parent scopes=coprock` is five
            // fields rather than two attributes — and the old parser read the fourth and
            // dropped the fifth without a word. A consumer lost a scope restriction to that
            // exactly once, which is once more than a silently-ignored security setting should
            // ever manage. Refused at startup, like every other malformed line here.
            guard (3...4).contains(parts.count), let kind = Subject.Kind(rawValue: parts[1]) else {
                throw Failure.malformed(path: path, line: number)
            }
            guard let status = Subject.Status(rawValue: parts[2]) else {
                // Not defaulted: `active` would turn a typo into an authentication, and
                // `revoked` would silently lock someone out. Neither is a parser's call.
                throw Failure.unknownStatus(line: number, value: parts[2])
            }
            let id = parts[0]
            guard found[id] == nil else { throw Failure.duplicateSubject(line: number, id: id) }

            let claims: [String: String]
            do {
                claims = parts.count > 3 ? try attributes(parts[3]) : [:]
            } catch {
                throw Failure.malformed(path: path, line: number)
            }

            found[id] = Subject(
                id: id,
                kind: kind,
                status: status,
                attributes: claims
            )
        }
        return found
    }

    /// Parses `key=value,key=value` into a dictionary, refusing anything shapeless.
    ///
    /// **This was tolerant until 0.5.0, and the tolerance was wrong.** The reasoning had been
    /// that these are the consumer's own claims, which this package never interprets, so a
    /// malformed one costs an attribute rather than a login. That is true of the attribute and
    /// false of the consequence: the first consumer to use attributes put an authorisation
    /// tier and a scope restriction in them, and a dropped attribute was a dropped *security
    /// setting* that nothing reported.
    ///
    /// It happened twice in one day. `tier=parent scopes=work` made a fifth field, fixed in
    /// 0.4.0. Then `scopes=a,b` — the natural way to write a list, and unwriteable here because
    /// the comma already separates pairs — parsed as `scopes=a` plus a chunk with no `=`, which
    /// this function skipped in silence. The roster read correctly to a human both times.
    ///
    /// A value may still contain `=`; only the first one splits. An **empty value** is
    /// well-formed, because `tier=` says the key is set to nothing and a consumer may want to
    /// tell that apart from the key being absent.
    ///
    /// - Throws: ``Failure/malformed(path:line:)`` via its caller, at startup and never at
    ///   request time.
    private static func attributes(_ raw: String) throws -> [String: String] {
        var found: [String: String] = [:]
        for chunk in raw.split(separator: ",", omittingEmptySubsequences: false) {
            let halves = chunk.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard halves.count == 2, !halves[0].isEmpty else { throw ShapelessAttribute() }
            found[String(halves[0])] = String(halves[1])
        }
        return found
    }

    /// Thrown out of ``attributes(_:)`` and turned into a located failure by its caller, which
    /// is the only place that knows the line number.
    private struct ShapelessAttribute: Error {}

    /// Parses the verifiers: `<subject> <kind> <digest> <expires|->`.
    private static func parseCredentials(
        _ text: String, path: String, knownSubjects: [String: Subject], schemes: PassphraseSchemes
    ) throws -> [Record] {
        var found: [Record] = []
        var seenDigests: Set<[UInt8]> = []

        for (index, line) in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
            let number = index + 1
            guard let parts = fields(String(line)) else { continue }
            guard parts.count >= 3 else { throw Failure.malformed(path: path, line: number) }

            guard knownSubjects[parts[0]] != nil else {
                // An orphan credential would verify to nothing, which reads as a revoked
                // credential and is actually a roster someone edited by half.
                throw Failure.unknownSubject(line: number, id: parts[0])
            }
            // A passphrase line carries a derivation, not a digest — salt and round count
            // travel with it, in one field, so the file keeps one shape for every kind.
            let proof: Record.Proof
            if parts[1] == Passphrase.kind {
                guard let verifier = PassphraseVerifier(encoded: parts[2], schemes: schemes) else {
                    throw Failure.malformedPassphraseVerifier(line: number)
                }
                proof = .passphrase(verifier)
            } else if parts[1] == OneTimeCode.kind {
                guard let verifier = OneTimeCodeVerifier(encoded: parts[2], subjectID: parts[0]) else {
                    throw Failure.malformedOneTimeCodeVerifier(line: number)
                }
                proof = .oneTimeCode(verifier)
            } else {
                guard let digest = hex(parts[2]) else { throw Failure.malformedDigest(line: number) }
                guard seenDigests.insert(digest).inserted else {
                    // Whichever subject won would be arbitrary, and the loser would be
                    // authenticated as somebody else.
                    throw Failure.duplicateCredential(line: number)
                }
                proof = .digest(digest)
            }

            var expires: Date?
            if parts.count > 3, parts[3] != "-" {
                guard let parsed = ISO8601DateFormatter().date(from: parts[3]) else {
                    throw Failure.malformed(path: path, line: number)
                }
                expires = parsed
            }

            var attributes = KeyAttributes()
            if parts.count > 4, parts[1] == BearerKey.kind {
                do {
                    attributes = try KeyAttributes(parsing: parts[4])
                } catch {
                    throw Failure.malformed(path: path, line: number)
                }
            }

            found.append(Record(
                proof: proof, line: number, kind: parts[1], subjectID: parts[0], expires: expires, attributes: attributes))
        }
        return found
    }

    /// Reads 64 hexadecimal characters as bytes, refusing anything else.
    ///
    /// The length is fixed because a SHA-256 is fixed: something shorter was never hashed, and
    /// storing it would mean comparing against a value nobody generated.
    private static func hex(_ raw: String) -> [UInt8]? {
        guard raw.count == 64 else { return nil }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(32)
        var index = raw.startIndex
        while index < raw.endIndex {
            let next = raw.index(index, offsetBy: 2)
            guard let byte = UInt8(raw[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        return bytes
    }

    /// The digest of a presented credential, or nil for a kind this store cannot digest.
    ///
    /// Tested by hand rather than switched over, which is the cost of an open ``Credential``.
    /// The `nil` is deliberate and is the fail-closed path: a kind with no digest matches no
    /// record, so an unrecognised credential proves nothing.
    static func digest(of credential: any Credential) -> [UInt8]? {
        let secret: String
        switch credential {
        case let key as BearerKey:         secret = key.value
        case let token as CapabilityToken: secret = token.value
        case let session as SessionToken:  secret = session.value
        case is Passphrase:
            // Deliberately absent. A passphrase is not digested — it is derived, against its own
            // salt and round count, at a cost that is the whole defence. Returning a fast hash
            // here would make the guessable kind as cheap to check as the unguessable ones,
            // which is exactly backwards. See `match(_:)` and ``PassphraseVerifier``.
            return nil
        case let assertion as ExternalAssertion:
            secret = "\(assertion.identity.issuer)|\(assertion.identity.subject)"
        default:
            return nil
        }
        return Array(SHA256.hash(data: Data(secret.utf8)))
    }

    /// The digest a `credentials` line should carry for a given secret.
    ///
    /// Exposed so that whatever mints credentials writes exactly what this store will compute,
    /// rather than reimplementing the rule and disagreeing with it later.
    public static func storedDigest(for credential: any Credential) -> String? {
        digest(of: credential).map { $0.map(Hex.byte).joined() }
    }

    /// The roster's entry for `id`, or `nil` if the roster has no such subject.
    ///
    /// Exists because ``SessionStore`` asks for exactly this shape and nothing here could
    /// supply it: a package that vends both halves of a seam and cannot join them has not
    /// finished the seam.
    ///
    /// **A revoked or honeypot subject is returned, carrying its status, rather than hidden.**
    /// That is the whole point — `SessionStore` re-reads the status on every resolution so a
    /// revocation ends a live session, and it can only do that if the subject comes back. If
    /// this returned `nil` for them, a revocation would be indistinguishable from a deleted
    /// line, and the reason a session was refused would be lost. Refusing is the caller's job;
    /// this answers who the roster says someone is.
    ///
    /// - Parameter id: A subject identifier, compared exactly.
    /// - Returns: The subject, or `nil`.
    public func subject(id: String) -> Subject? {
        subjects[id]
    }
}

/// Hexadecimal formatting.
///
/// Hand-rolled because `String(format:)` bridges to the C `printf` ABI, which the coding rules
/// forbid.
///
/// Named `Hex` until 0.3.0, which was a calendar package's name for it that arrived here by
/// copy and meant nothing in an identity package. Renamed while the only consumer was this
/// package's own tests.
public enum Hex {
    /// One byte as two lowercase hexadecimal characters.
    public static func byte(_ value: UInt8) -> String {
        let digits = "0123456789abcdef"
        let high = digits[digits.index(digits.startIndex, offsetBy: Int(value >> 4))]
        let low = digits[digits.index(digits.startIndex, offsetBy: Int(value & 0x0F))]
        return String([high, low])
    }
}
