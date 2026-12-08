import Foundation

/// What a sign-in found about the stored passphrase digest it verified against, and what was done.
///
/// Returned beside the ``Resolution`` by ``CredentialStore/resolveVerifying(_:upgrading:)``, and
/// never instead of it: **a sign-in's answer doesn't depend on this value.** A correct passphrase
/// is `.verified` whether its digest was upgraded, could not be, or was only reported.
///
/// Everything in it may be logged. It carries a subject ID, scheme identifiers and a reason, and
/// never a passphrase, a salt or a digest.
///
/// ```swift
/// let mark = PassphraseUpgrade.Mark(subjectID: "ada", from: "pbkdf2-sha256-c1", to: "pbkdf2-sha512-c1")
/// let outcome = PassphraseUpgrade.failed(mark, .readOnly)
/// if case .failed(let mark, let reason) = outcome {
///     print("\(mark.subjectID): \(mark.from) stays, \(reason)")
/// }
/// // ada: pbkdf2-sha256-c1 stays, readOnly
/// ```
public enum PassphraseUpgrade: Sendable, Equatable {
    /// Nothing to upgrade: the credential was refused, isn't a passphrase, or its digest is
    /// already what the deployment writes.
    case notNeeded
    /// The digest is one the deployment no longer writes, and nothing was written, because the
    /// caller asked with ``PassphraseUpgradeMode/report``.
    case needed(Mark)
    /// The stored digest was replaced by one under ``Mark/to``, derived from the passphrase just
    /// verified, with a fresh salt.
    case upgraded(Mark)
    /// The digest this store verified against is no longer the one stored: another sign-in
    /// upgraded it first, or a new passphrase was issued. Nothing was written. A store that reads
    /// its files once (``FileCredentialStore``) answers this for an upgraded subject until it is
    /// rebuilt; ``ReloadingCredentialStore`` rebuilds at once.
    case superseded(Mark)
    /// Another writer held the store's lock at that moment, so nothing was written this time. Not
    /// a fault: a sign-in doesn't wait for a lock, and the digest is upgraded at a later sign-in.
    case busy(Mark)
    /// A write was attempted and didn't happen. The old digest is still stored and still verifies.
    case failed(Mark, Failure)
    /// This store neither reports nor upgrades: what the protocol's default answers.
    case unsupported

    /// Which digest, and between which schemes. Identifiers only.
    public struct Mark: Sendable, Equatable {
        /// The subject whose passphrase verified.
        public let subjectID: String
        /// The identifier of the scheme the stored digest is under, such as `pbkdf2-sha256-c1`.
        public let from: String
        /// The identifier of the scheme the deployment writes, such as `pbkdf2-sha512-c1`. The same
        /// as ``from`` when only the cost is behind.
        public let to: String

        /// A mark.
        ///
        /// - Parameters:
        ///   - subjectID: The subject whose passphrase verified.
        ///   - from: The stored digest's scheme identifier.
        ///   - to: The identifier of the scheme the deployment writes.
        public init(subjectID: String, from: String, to: String) {
            self.subjectID = subjectID
            self.from = from
            self.to = to
        }
    }

    /// Why an upgrade wasn't written. None of these refuses the sign-in.
    public enum Failure: Error, Sendable, Equatable {
        /// The passphrase verified under a scheme that compares raw bytes and can't be
        /// canonicalized under the one now written (a control character, say). It can never be
        /// upgraded; its owner needs a new passphrase.
        case notCanonicalizable
        /// No cost to write with: the mode named parameters the writing scheme refuses or would
        /// itself mark for upgrade, or named none and the scheme has no default.
        case invalidParameters
        /// The key derivation failed.
        case derivationFailed
        /// The store's file or directory isn't writable by this process.
        case readOnly
        /// A file or the directory was refused by ``SecureIdentityFiles``, or the write failed.
        case files(SecureIdentityFiles.Failure)
        /// The files, as they are or as the upgrade would leave them, wouldn't load. Files that
        /// don't load are never written over.
        case wouldNotLoad
        /// The file was replaced by a writer that doesn't take the lock, between this upgrade
        /// reading it and writing it. Nothing was written.
        case changedDuringUpgrade
        /// A store's own reason, for a store that isn't file-backed. Never a secret.
        case storage(String)
    }
}

/// How a host asks a store about upgrading a passphrase digest at sign-in: report, or rewrite.
///
/// **Opt-in, per call.** ``CredentialStore/resolve(_:)`` and ``CredentialStore/resolveVerifying(_:)``
/// never report and never write. A host that wants either calls
/// ``CredentialStore/resolveVerifying(_:upgrading:)`` with one of these.
///
/// - ``report``: the store says whether the digest it verified against needs upgrading and
///   writes nothing. For a process that must not, or cannot, write the store.
/// - ``rewrite(using:parameters:)``: the store also replaces the digest, after a successful
///   verification and never otherwise. It tries the store's lock once and doesn't wait: if another
///   writer holds it, the answer is ``PassphraseUpgrade/busy(_:)`` and a later sign-in upgrades.
///
/// **Before any process asks for a rewrite, every reader and every administration tool of that
/// verifiers file must be on 0.16.0 or later.** Two reasons. An upgraded digest is under the
/// scheme the deployment writes, `pbkdf2-sha512-c1` by default, and a version before 0.15.0
/// doesn't know that identifier: it refuses the whole verifiers file at startup. And a rewrite
/// makes the signing-in process a second writer of the file: 0.16.0's ``IdentityDirectory`` takes
/// the lock the upgrade takes, and an earlier one takes none, so its change and an upgrade can
/// erase each other. (A reader on 0.15.0 can read an upgraded file; the rule is 0.16.0 for
/// everything so that there is one version to check.)
///
/// **An upgrade restarts that subject's failed-attempt count, once.** The new digest has a fresh
/// salt, the throttle counts under a key derived from the salt (``ThrottleKey``), and so the
/// count begins again under a new key and the old ledger entry is left behind, orphaned. It
/// happens only after a correct passphrase, which would have cleared the count anyway; a
/// passphrase disabled at the ceiling is refused unchecked and can't be upgraded.
///
/// ```swift
/// var generator = SystemRandomNumberGenerator()
/// let mode = PassphraseUpgradeMode.rewrite(using: &generator)
/// print(mode.writes, PassphraseUpgradeMode.report.writes)
/// // true false
/// ```
public struct PassphraseUpgradeMode: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    /// The salt a replacement digest is derived with, or nil when only reporting.
    ///
    /// For a store implementing an upgrade. A salt isn't a secret, and it still has no reason to
    /// be in a log: neither description prints it.
    public let salt: [UInt8]?
    /// The cost to write with, in the writing scheme's own format, or nil for the scheme's
    /// ``PassphraseScheme/defaultParameters``.
    public let parameters: String?

    /// Whether this call presents again a credential that was already verified, and recorded,
    /// earlier in the same sign-in: ``Authenticator/authenticate(_:upgrading:)`` asks its stores to
    /// report first and comes back to rewrite only once every credential has verified. A store
    /// verifies the passphrase again all the same, and **records no second `verified` event**, so
    /// one sign-in is one event in the audit.
    public let isFollowUp: Bool

    /// Whether the store is asked to write.
    public var writes: Bool { salt != nil }

    /// Report only: the store writes nothing.
    public static let report = PassphraseUpgradeMode(salt: nil, parameters: nil)

    /// This mode, marked as a second presentation within one sign-in. Only this package's
    /// ``Authenticator`` makes one.
    func followingUp() -> PassphraseUpgradeMode {
        PassphraseUpgradeMode(salt: salt, parameters: parameters, isFollowUp: true)
    }

    /// Rewrite: after a successful verification of an outdated digest, replace it.
    ///
    /// The salt for the replacement is drawn here, from your generator, for the reason
    /// ``PassphraseVerifier`` gives: this package doesn't choose a deployment's randomness. It is
    /// drawn whether or not the sign-in then succeeds, so drawing it tells nobody which happened.
    /// **Make one per sign-in**; a mode used twice would salt two digests alike.
    ///
    /// - Parameters:
    ///   - generator: The source the salt is drawn from: `SystemRandomNumberGenerator()` in
    ///     production.
    ///   - parameters: The cost to write with, in the writing scheme's format, such as
    ///     ``PassphrasePolicy/parameters``. Nil uses the scheme's default: for the standard
    ///     schemes, 300,000 rounds.
    /// - Returns: The mode.
    public static func rewrite<Generator: RandomNumberGenerator>(
        using generator: inout Generator, parameters: String? = nil
    ) -> PassphraseUpgradeMode {
        PassphraseUpgradeMode(salt: PassphraseVerifier.salt(using: &generator), parameters: parameters)
    }

    /// A mode with a salt chosen by the caller, for tests that need the written line to be known.
    init(salt: [UInt8]?, parameters: String?, isFollowUp: Bool = false) {
        self.salt = salt
        self.parameters = parameters
        self.isFollowUp = isFollowUp
    }

    /// The verifier that replaces an outdated one: `passphrase` under the scheme `schemes`
    /// writes, at this mode's cost, with this mode's salt.
    ///
    /// For a store implementing ``CredentialStore/resolveVerifying(_:upgrading:)``. **Call it
    /// only with a passphrase the store has just verified**: it derives, and can't know whether
    /// what it was given is right.
    ///
    /// - Parameters:
    ///   - passphrase: The passphrase just verified, and its subject.
    ///   - schemes: The deployment's schemes; the replacement is under ``PassphraseSchemes/writing``.
    /// - Returns: The replacement, which ``PassphraseVerifier/needsUpgrade(to:)`` no longer marks.
    /// - Throws: ``PassphraseUpgrade/Failure``.
    public func replacement(
        for passphrase: Passphrase, under schemes: PassphraseSchemes
    ) throws(PassphraseUpgrade.Failure) -> PassphraseVerifier {
        let scheme = schemes.writing
        guard let salt, let parameters = parameters ?? scheme.defaultParameters else { throw .invalidParameters }
        let replacement: PassphraseVerifier
        do {
            replacement = try PassphraseVerifier(for: passphrase, scheme: scheme, parameters: parameters, salt: salt)
        } catch PassphraseVerifier.Failure.refused {
            throw .notCanonicalizable
        } catch PassphraseVerifier.Failure.derivationFailed {
            throw .derivationFailed
        } catch {
            throw .invalidParameters
        }
        // A replacement that is itself marked would be rewritten at every sign-in, forever.
        guard !replacement.needsUpgrade(to: schemes) else { throw .invalidParameters }
        return replacement
    }

    /// `report` or `rewrite`, and never the salt.
    public var description: String { writes ? "PassphraseUpgradeMode(rewrite)" : "PassphraseUpgradeMode(report)" }

    /// The same, so a debugger or `String(reflecting:)` doesn't print the salt either.
    public var debugDescription: String { description }
}
