#if canImport(os)
import os
#endif
import Foundation

/// What to create: a subject, and how it is described.
public struct SubjectSpec: Sendable, Equatable {
    /// The subject's id: 1 to 64 letters, digits, `.`, `_` or `-`. Chosen once and stable forever.
    public let id: String
    /// A person or a service.
    public let kind: Subject.Kind
    /// The consumer's own claims, written as `name=value`. Names and values use the same alphabet as an id.
    public let attributes: [String: String]
    /// When the first key expires, if it does.
    public let expires: Date?
    /// What is recorded about the first key: its creator, label, class and predecessor.
    public let keyDetails: KeyDetails

    /// Creates a specification.
    public init(
        id: String, kind: Subject.Kind, attributes: [String: String] = [:], expires: Date? = nil,
        keyDetails: KeyDetails = KeyDetails()
    ) {
        self.id = id
        self.kind = kind
        self.attributes = attributes
        self.expires = expires
        self.keyDetails = keyDetails
    }
}

/// One key of a subject, as a listing shows it: never the key, never the whole digest.
public struct KeyListing: Sendable, Equatable {
    /// The first eight hexadecimal characters of the key's digest, enough to name it to `revokeKey`.
    public let digestPrefix: String
    /// When the key expires, if it does.
    public let expires: Date?
    /// Everything recorded about the key, including a revocation mark.
    public let metadata: KeyMetadata
}

/// One subject, as a listing shows it.
public struct SubjectListing: Sendable, Equatable {
    /// The subject's id.
    public let id: String
    /// A person or a service.
    public let kind: Subject.Kind
    /// Whether it may authenticate.
    public let status: Subject.Status
    /// The consumer's own claims.
    public let attributes: [String: String]
    /// Its keys.
    public let keys: [KeyListing]
}

/// Why an administrative change was refused. Nothing was written when one of these is thrown.
public enum AdministrationFailure: Error, Equatable, Sendable {
    /// A name was empty, longer than 64, or held a character outside letters, digits, `.`, `_` and `-`.
    case invalidName(String)
    /// The subject, or the identity files, already exist.
    case alreadyExists(String)
    /// There is no such subject.
    case notFound(String)
    /// A digest prefix shorter than eight characters, which could match more than one key.
    case prefixTooShort
    /// No key has that digest prefix.
    case keyNotFound
    /// More than one key has that digest prefix.
    case ambiguousPrefix
    /// A file or the directory was refused by ``SecureIdentityFiles``.
    case files(SecureIdentityFiles.Failure)
    /// The files, as they are or as the change would leave them, would not load through ``FileCredentialStore``.
    case wouldNotLoad(FileCredentialStore.Failure)
    /// A key offered for adoption was not 16 to 128 visible ASCII characters without a space. Also what a generated passphrase
    /// that could not be hashed reports, which only a fault of this package's own could cause.
    case invalidKey
    /// A passphrase was asked for under a cost below ``PassphraseVerifier/writeRoundFloor``; the value is that floor.
    case roundsBelowFloor(Int)
    /// A key detail (`label`, `class`, `createdBy`, `rotatedFrom` or `revokedBy`) was empty, too long, or held something it may not. The value
    /// names the field and never repeats what was offered, which could be a key.
    case invalidMetadata(String)
}

/// A passphrase the directory generated, and the one place its text is ever handed over.
///
/// The text is shown to the person who asked for it once, and nowhere else: neither description prints it, and the files hold only its
/// slow-hashed verifier.
public struct IssuedPassphrase: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    /// The passphrase itself: 256 random bits as base64url. Hand it over once; it is not stored anywhere.
    public let secret: String

    /// A description that never names the secret.
    public var description: String { "IssuedPassphrase(secret: <redacted>)" }

    /// The same, so a debugger or `String(reflecting:)` cannot print the secret either.
    public var debugDescription: String { description }
}

/// Adds, rotates, revokes and lists the subjects and keys in a directory of the two files ``FileCredentialStore`` reads.
///
/// **Every change is checked before it is made.** The new text of both files is written to a staging directory inside this one and
/// loaded through ``FileCredentialStore``; only if that loads are the live files replaced, each atomically. A writer and the
/// reader therefore cannot disagree about the format, and a change that would leave a store that refuses to start is refused
/// instead. Files that already do not load are never written over.
///
/// **Every change holds the directory's lock**, an exclusive `flock` on ``FileCredentialStore/lockFile`` inside it, from before
/// the files are read until after they are replaced, so two administrators, or an administrator and a sign-in that is upgrading a
/// passphrase digest (``PassphraseUpgradeMode``), can't erase each other's change. The file is made by the first change, so a
/// directory holds `verifiers.lock` beside `subjects` and `verifiers` from then on. A change waits up to ten seconds for the lock
/// and is then refused with `files(.unreadable(_:))` naming the lock file, having written nothing. Listing takes no lock.
///
/// **Keys are returned once.** ``create(first:using:)``, ``add(_:using:)`` and ``addKey(for:expires:details:using:)`` hand back a ``MintedKey``; only its
/// digest is stored, and a listing shows the first eight characters of one.
public struct IdentityDirectory: Sendable {
    private let path: String
    private let minter: BearerKeyMinter
    private let now: @Sendable () -> Date
    /// How long a change waits for the directory's lock before it is refused.
    private let lockTimeout: Duration

    private static let subjectsHeader = "# subject kind status attributes (written by IdentityDirectory)\n"
    private static let verifiersHeader = "# subject kind sha256-of-key expiry-or-dash (digests only; the keys are not stored)\n"

    /// - Parameters:
    ///   - path: The absolute path of the directory holding `subjects` and `verifiers`.
    ///   - minter: Makes the keys; a prefix can be set on it.
    ///   - now: The clock that stamps a key's creation and revocation; a test moves it.
    public init(path: String, minter: BearerKeyMinter = BearerKeyMinter(), now: @escaping @Sendable () -> Date = { Date() }) {
        self.init(path: path, minter: minter, now: now, lockTimeout: .seconds(10))
    }

    /// The same, with the wait for the directory's lock chosen, for a test that holds it.
    init(path: String, minter: BearerKeyMinter, now: @escaping @Sendable () -> Date, lockTimeout: Duration) {
        self.path = path
        self.minter = minter
        self.now = now
        self.lockTimeout = lockTimeout
    }

    // MARK: Changes

    /// Creates the directory (owner-only; its parent must exist) with its first subject and that subject's first key.
    /// - Parameters:
    ///   - first: The first subject and how its first key is described.
    ///   - generator: The source of the key's randomness: `SystemRandomNumberGenerator()` for a real key, a seeded one in a test.
    /// - Throws: ``AdministrationFailure``, including `alreadyExists` when identity files are already there.
    public func create<Generator: RandomNumberGenerator>(
        first: SubjectSpec, using generator: inout Generator
    ) throws(AdministrationFailure) -> MintedKey {
        try Self.validate(first)
        let attributes = try first.keyDetails.attributes(createdAt: now(), secrets: [])
        try prepareForFirstSubject()
        let held = try takeLock()
        defer { held?.release() }
        let minted = minter.mint(using: &generator)
        let state = State(
            subjects: Self.subjectsHeader + Self.subjectLine(first),
            verifiers: Self.verifiersHeader + Self.keyLine(first.id, minted, first.expires, attributes))
        try commit(state, replacing: [.subjects, .verifiers])
        return minted
    }

    /// Adds a subject whose first key already exists, such as the key an app was built with, keeping only its digest. If there are no
    /// identity files yet this makes the directory, as ``create(first:using:)`` does.
    ///
    /// This is how a service moves keys it already issued into the files without rebuilding what carries them. The key is read, hashed
    /// and forgotten: neither file holds its text.
    /// - Parameters:
    ///   - spec: The subject.
    ///   - key: The existing key: 16 to 128 visible ASCII characters, no space.
    /// - Throws: ``AdministrationFailure/invalidKey``, ``AdministrationFailure/alreadyExists(_:)`` if the id is taken,
    ///   ``AdministrationFailure/invalidName(_:)``, or a refusal of the files. Nothing is written when one is thrown.
    public func adopt(_ spec: SubjectSpec, key: String) throws(AdministrationFailure) {
        try Self.validate(spec)
        guard BearerKeyMinter.isAdoptable(key) else { throw .invalidKey }
        let attributes = try spec.keyDetails.attributes(createdAt: now(), secrets: [key])
        let adopted = MintedKey(key: key, digest: BearerKeyMinter.digest(of: key))
        let held = try takeLock()
        defer { held?.release() }
        let isFirst = SecureIdentityFiles.stamp(of: path + "/" + FileCredentialStore.subjectsFile) == nil
            && SecureIdentityFiles.stamp(of: path + "/" + FileCredentialStore.verifiersFile) == nil
        if isFirst {
            try prepareForFirstSubject()
            let state = State(
                subjects: Self.subjectsHeader + Self.subjectLine(spec), verifiers: Self.verifiersHeader + Self.keyLine(spec.id, adopted, spec.expires, attributes))
            try commit(state, replacing: [.subjects, .verifiers])
            return
        }
        var state = try load()
        guard !state.subjectLines.contains(where: { $0.id == spec.id }) else { throw .alreadyExists(spec.id) }
        state.subjects += Self.subjectLine(spec)
        state.verifiers += Self.keyLine(spec.id, adopted, spec.expires, attributes)
        try commit(state, replacing: [.subjects, .verifiers])
    }

    /// Adds a subject with its first key.
    /// - Parameters:
    ///   - spec: The subject and how its first key is described.
    ///   - generator: The source of the key's randomness.
    /// - Throws: ``AdministrationFailure/alreadyExists(_:)`` if the id is taken, ``AdministrationFailure/invalidName(_:)``, or a refusal of the files.
    public func add<Generator: RandomNumberGenerator>(
        _ spec: SubjectSpec, using generator: inout Generator
    ) throws(AdministrationFailure) -> MintedKey {
        try Self.validate(spec)
        let attributes = try spec.keyDetails.attributes(createdAt: now(), secrets: [])
        let held = try takeLock()
        defer { held?.release() }
        var state = try load()
        guard !state.subjectLines.contains(where: { $0.id == spec.id }) else { throw .alreadyExists(spec.id) }
        let minted = minter.mint(using: &generator)
        state.subjects += Self.subjectLine(spec)
        state.verifiers += Self.keyLine(spec.id, minted, spec.expires, attributes)
        try commit(state, replacing: [.subjects, .verifiers])
        return minted
    }

    /// Adds a further key to a subject, which verifies beside its others: rotation by overlap.
    /// - Parameters:
    ///   - subject: The id of the subject the key is for.
    ///   - expires: When the new key expires, if it does.
    ///   - details: Who asked for the key, its label and class, and the key it replaces; ``KeyDetails``. Its creation time is recorded
    ///     whether or not any is given.
    ///   - generator: The source of the key's randomness.
    /// - Throws: ``AdministrationFailure/notFound(_:)`` if there is no such subject, ``AdministrationFailure/invalidMetadata(_:)``, or a
    ///   refusal of the files. Nothing is written when one is thrown.
    public func addKey<Generator: RandomNumberGenerator>(
        for subject: String, expires: Date?, details: KeyDetails = KeyDetails(), using generator: inout Generator
    ) throws(AdministrationFailure) -> MintedKey {
        let attributes = try details.attributes(createdAt: now(), secrets: [])
        let held = try takeLock()
        defer { held?.release() }
        var state = try load()
        guard state.subjectLines.contains(where: { $0.id == subject }) else { throw .notFound(subject) }
        let minted = minter.mint(using: &generator)
        state.verifiers += Self.keyLine(subject, minted, expires, attributes)
        try commit(state, replacing: [.verifiers])
        return minted
    }

    /// Generates a passphrase for a subject and keeps only its verifier: the server makes the secret, so nobody has to choose, type or
    /// hand-write one.
    ///
    /// - **A new subject** (or a directory with no identity files yet) is created with this one passphrase and **no bearer key**.
    /// - **An existing subject's passphrase is replaced**, not added to: the old secret stops working, and every other line in both
    ///   files is left exactly as it was. Replacing is also how a disabled passphrase is lifted, since the throttle's key is derived
    ///   from the verifier's salt, so a new passphrase is a new binding and its failure count starts again (see ``ThrottleKey``).
    /// - **A revoked subject is not revived**: its status is left alone and its new secret is refused, like its old one.
    /// - The secret is 256 random bits as base64url (the same strength as a bearer key, which is not guessable, so there is no policy
    ///   to meet), hashed with PBKDF2-HMAC-SHA512 (`pbkdf2-sha512-c1`) under `rounds`. It is returned once, in an ``IssuedPassphrase`` that does not print it.
    ///
    /// A separate process can run this against the directory a running server reads: a ``ReloadingCredentialStore`` picks the change up.
    ///
    /// - Parameters:
    ///   - spec: The subject, as ``create(first:using:)`` takes it. Its kind and attributes are used only if the subject is new.
    ///   - rounds: The PBKDF2 cost; at least ``PassphraseVerifier/writeRoundFloor``, and ``PassphraseVerifier/defaultRounds`` by default.
    ///   - generator: The source of the secret's and the salt's randomness: `SystemRandomNumberGenerator()` for a real one.
    /// - Throws: ``AdministrationFailure/invalidName(_:)``, ``AdministrationFailure/roundsBelowFloor(_:)``, or a refusal of the files.
    ///   Nothing is written when one is thrown.
    public func issuePassphrase<Generator: RandomNumberGenerator>(
        for spec: SubjectSpec, rounds: Int = PassphraseVerifier.defaultRounds, using generator: inout Generator
    ) throws(AdministrationFailure) -> IssuedPassphrase {
        try Self.validate(spec)
        guard rounds >= PassphraseVerifier.writeRoundFloor else { throw .roundsBelowFloor(PassphraseVerifier.writeRoundFloor) }
        let secret = BearerKeyMinter().mint(using: &generator).key
        let verifier: PassphraseVerifier
        do {
            verifier = try PassphraseVerifier(for: Passphrase(subjectID: spec.id, secret: secret), using: &generator, rounds: rounds)
        } catch {
            throw .invalidKey
        }
        let line = "\(spec.id) \(Passphrase.kind) \(verifier.encoded) -\n"
        let held = try takeLock()
        defer { held?.release() }
        let isFirst = SecureIdentityFiles.stamp(of: path + "/" + FileCredentialStore.subjectsFile) == nil
            && SecureIdentityFiles.stamp(of: path + "/" + FileCredentialStore.verifiersFile) == nil
        if isFirst {
            try prepareForFirstSubject()
            try commit(
                State(subjects: Self.subjectsHeader + Self.subjectLine(spec), verifiers: Self.verifiersHeader + line),
                replacing: [.subjects, .verifiers])
            return IssuedPassphrase(secret: secret)
        }
        var state = try load()
        let isNew = !state.subjectLines.contains(where: { $0.id == spec.id })
        if isNew { state.subjects += Self.subjectLine(spec) }
        state.verifiers = Self.terminated(
            state.verifiers.split(omittingEmptySubsequences: true, whereSeparator: \.isNewline).filter { raw in
                let fields = raw.split(whereSeparator: \.isWhitespace)
                return !(fields.count >= 2 && fields[0] == spec.id && fields[1] == Passphrase.kind)
            }.joined(separator: "\n")) + line
        try commit(state, replacing: isNew ? [.subjects, .verifiers] : [.verifiers])
        return IssuedPassphrase(secret: secret)
    }

    /// Revokes a subject: its status becomes `revoked`, so every key of it refuses. Revoking twice is not an error.
    /// - Parameter subject: The id of the subject to revoke.
    /// - Throws: ``AdministrationFailure/notFound(_:)`` or a refusal of the files.
    public func revoke(subject: String) throws(AdministrationFailure) {
        try setStatus(.revoked, of: subject)
    }

    /// Sets a subject's status, including `honeypot`, which refuses the subject's keys while telling the service who presented one.
    /// - Parameters:
    ///   - status: The new status.
    ///   - subject: The id of the subject.
    /// - Throws: ``AdministrationFailure/notFound(_:)`` or a refusal of the files.
    public func setStatus(_ status: Subject.Status, of subject: String) throws(AdministrationFailure) {
        let held = try takeLock()
        defer { held?.release() }
        var state = try load()
        guard state.subjectLines.contains(where: { $0.id == subject }) else { throw .notFound(subject) }
        var lines: [String] = []
        for raw in state.subjects.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            var fields = raw.split(whereSeparator: \.isWhitespace).map(String.init)
            if fields.count >= 3, fields[0] == subject, !fields[0].hasPrefix("#") {
                fields[2] = status.rawValue
                lines.append(fields.joined(separator: " "))
            } else {
                lines.append(String(raw))
            }
        }
        state.subjects = Self.terminated(lines.joined(separator: "\n"))
        try commit(state, replacing: [.subjects])
    }

    /// Revokes one key, named by the first eight or more characters of its digest: it is **marked, not deleted**.
    ///
    /// From the moment the file is replaced the key refuses to authenticate (as an unknown key does: ``Resolution/refused(_:)``
    /// with `.unknown`), and a ``ReloadingCredentialStore`` notices at its next look. The key stays in the files and in every
    /// listing, with ``KeyMetadata/status`` `revoked`, ``KeyMetadata/revokedAt`` and ``KeyMetadata/revokedBy``, so that an
    /// administrator can see what was revoked, when and by whom. Revoking twice is not an error and keeps the first mark.
    ///
    /// The line's expiry is also moved to the revocation time if it was later (the original is kept in the mark), so a reader older
    /// than this release, which does not know marks, still refuses the key as expired.
    ///
    /// To delete the line instead, as this method did before 0.13.0, use ``removeKey(digestPrefix:)``.
    /// - Parameters:
    ///   - digestPrefix: The first eight or more hexadecimal characters of the key's digest, as a listing shows them.
    ///   - revoker: Who is revoking it, if it is known.
    /// - Throws: ``AdministrationFailure/prefixTooShort``, ``AdministrationFailure/keyNotFound``, ``AdministrationFailure/ambiguousPrefix``,
    ///   ``AdministrationFailure/invalidMetadata(_:)`` for a `revoker` that is not a valid actor, or a refusal of the files.
    public func revokeKey(digestPrefix: String, by revoker: KeyActor? = nil) throws(AdministrationFailure) {
        if let revoker, !KeyDetails.isValid(revoker) { throw .invalidMetadata("revokedBy") }
        guard digestPrefix.count >= 8 else { throw .prefixTooShort }
        let held = try takeLock()
        defer { held?.release() }
        var state = try load()
        let target = try Self.target(of: digestPrefix, in: state)
        // Marks are a bearer key's metadata. A passphrase or one-time-code line, which a prefix can also name, has none, so it is removed
        // as it always was: leaving it unmarked and listed would leave it verifying.
        guard target.kind == BearerKey.kind else {
            // The lock is already held, and it is not reentrant.
            try removeKeyLocked(digestPrefix: digestPrefix)
            return
        }
        guard target.attributes.status == .active else { return }
        let moment = now()
        let formatter = ISO8601DateFormatter()
        var attributes = target.attributes
        attributes.status = .revoked
        attributes.revokedAt = moment
        attributes.revokedBy = revoker
        attributes.expiresWas = target.expires ?? "-"
        let expiry: String
        if let existing = target.expires.flatMap({ formatter.date(from: $0) }), existing <= moment {
            expiry = target.expires ?? "-"
        } else {
            expiry = formatter.string(from: moment)
        }
        var lines: [String] = []
        for raw in state.verifiers.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            let fields = raw.split(whereSeparator: \.isWhitespace).map(String.init)
            if fields.count >= 3, !fields[0].hasPrefix("#"), fields[2] == target.digest {
                lines.append([fields[0], fields[1], fields[2], expiry, attributes.encoded].compactMap { $0 }.joined(separator: " "))
            } else {
                lines.append(String(raw))
            }
        }
        state.verifiers = Self.terminated(lines.joined(separator: "\n"))
        try commit(state, replacing: [.verifiers])
    }

    /// Deletes one key's line, named by the first eight or more characters of its digest. The key stops verifying and leaves no trace
    /// in the files or in a listing; this is what ``revokeKey(digestPrefix:by:)`` did before 0.13.0. Prefer revoking, which keeps the
    /// record of what was revoked; remove only what should not be listed at all.
    /// - Parameter digestPrefix: The first eight or more hexadecimal characters of the key's digest, as a listing shows them.
    /// - Throws: ``AdministrationFailure/prefixTooShort``, ``AdministrationFailure/keyNotFound``, ``AdministrationFailure/ambiguousPrefix``, or a refusal of the files.
    public func removeKey(digestPrefix: String) throws(AdministrationFailure) {
        guard digestPrefix.count >= 8 else { throw .prefixTooShort }
        let held = try takeLock()
        defer { held?.release() }
        try removeKeyLocked(digestPrefix: digestPrefix)
    }

    /// ``removeKey(digestPrefix:)``, for a caller that already holds the directory's lock.
    private func removeKeyLocked(digestPrefix: String) throws(AdministrationFailure) {
        guard digestPrefix.count >= 8 else { throw .prefixTooShort }
        var state = try load()
        let target = try Self.target(of: digestPrefix, in: state)
        var lines: [String] = []
        for raw in state.verifiers.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            let fields = raw.split(whereSeparator: \.isWhitespace).map(String.init)
            if fields.count >= 3, !fields[0].hasPrefix("#"), fields[2] == target.digest { continue }
            lines.append(String(raw))
        }
        state.verifiers = Self.terminated(lines.joined(separator: "\n"))
        try commit(state, replacing: [.verifiers])
    }

    private static func target(of digestPrefix: String, in state: State) throws(AdministrationFailure) -> KeyLine {
        let wanted = digestPrefix.lowercased()
        let matches = state.keyLines.filter { $0.digest.hasPrefix(wanted) }
        guard !matches.isEmpty else { throw .keyNotFound }
        guard matches.count == 1, let target = matches.first else { throw .ambiguousPrefix }
        return target
    }

    // MARK: Listing

    /// The subjects in id order, with each one's keys by digest prefix and expiry, **revoked keys included** with their marks. Never a key.
    /// - Throws: ``AdministrationFailure``.
    public func list() throws(AdministrationFailure) -> [SubjectListing] {
        let state = try load()
        let formatter = ISO8601DateFormatter()
        let usage = KeyUsageFile.read(directory: path)
        return state.subjectLines.sorted { $0.id < $1.id }.map { subject in
            SubjectListing(
                id: subject.id, kind: subject.kind, status: subject.status, attributes: subject.attributes,
                keys: state.keyLines.filter { $0.subject == subject.id }.map {
                    KeyListing(
                        digestPrefix: String($0.digest.prefix(8)), expires: $0.expires.flatMap { formatter.date(from: $0) },
                        metadata: Self.metadata(of: $0, usage: usage[$0.digest]))
                })
        }
    }

    /// Everything known about every bearer key, revoked ones included, by subject id and then in the order the keys were added.
    ///
    /// Reads the files and the usage file; it never holds the key or its whole digest. ``KeyMetadata/lastUsedAt``,
    /// ``KeyMetadata/lastUsedFrom`` and ``KeyMetadata/useCount`` are as of the last flush of ``KeyUsageRecorder``, up to a minute
    /// behind a service that is running.
    /// - Throws: ``AdministrationFailure``.
    public func keyMetadata() throws(AdministrationFailure) -> [KeyMetadata] {
        let state = try load()
        let usage = KeyUsageFile.read(directory: path)
        let keys = state.keyLines.filter { $0.kind == BearerKey.kind }.enumerated().map { index, line in
            (index, Self.metadata(of: line, usage: usage[line.digest]))
        }
        return keys.sorted { ($0.1.subject, $0.0) < ($1.1.subject, $1.0) }.map(\.1)
    }

    /// ``keyMetadata()`` for one subject's keys.
    /// - Parameter subject: The subject's id; a subject with no keys, or none at all, gives an empty list.
    /// - Throws: ``AdministrationFailure``.
    public func keyMetadata(for subject: String) throws(AdministrationFailure) -> [KeyMetadata] {
        try keyMetadata().filter { $0.subject == subject }
    }

    private static func metadata(of line: KeyLine, usage: KeyUsageEntry?) -> KeyMetadata {
        let formatter = ISO8601DateFormatter()
        let expiry = line.attributes.status == .revoked ? line.attributes.expiresWas.flatMap { $0 == "-" ? nil : $0 } : line.expires
        return KeyMetadata(
            id: String(line.digest.prefix(8)), subject: line.subject, createdAt: line.attributes.created,
            createdBy: line.attributes.createdBy, label: line.attributes.label, keyClass: line.attributes.keyClass,
            rotatedFrom: line.attributes.rotatedFrom, status: line.attributes.status, revokedAt: line.attributes.revokedAt,
            revokedBy: line.attributes.revokedBy, expiresAt: expiry.flatMap { formatter.date(from: $0) },
            lastUsedAt: usage?.lastUsedAt, lastUsedFrom: usage?.lastFrom, useCount: usage?.count ?? 0)
    }

    /// Takes the directory's lock for the length of a change, waiting up to the timeout, or nil when there is no directory
    /// yet to hold one. The same lock an upgrade at sign-in takes (``FileCredentialStore/lockFile``): without it, a change
    /// made between an upgrade's read and its write would be erased by that write. Taken always, and the lock file made
    /// if it is absent, so that the first upgrade ever to run in a directory is excluded like any other.
    private func takeLock() throws(AdministrationFailure) -> SecureIdentityFiles.HeldLock? {
        let lockPath = path + "/" + FileCredentialStore.lockFile
        guard SecureIdentityFiles.stamp(of: path) != nil else { return nil }
        do throws(SecureIdentityFiles.LockFailure) {
            return try SecureIdentityFiles.lock(lockPath, timeout: lockTimeout)
        } catch {
            switch error {
            case .unavailable: throw .files(.unreadable(lockPath))
            case .refused(let failure): throw .files(failure)
            }
        }
    }

    /// Makes the directory if it is absent, or accepts an existing one that holds no identity files yet.
    private func prepareForFirstSubject() throws(AdministrationFailure) {
        let subjects = path + "/" + FileCredentialStore.subjectsFile
        let verifiers = path + "/" + FileCredentialStore.verifiersFile
        if SecureIdentityFiles.stamp(of: path) == nil {
            do { try SecureIdentityFiles.makeDirectory(path) } catch { throw .files(error) }
        } else {
            do { try SecureIdentityFiles.requireDirectory(path) } catch { throw .files(error) }
            guard SecureIdentityFiles.stamp(of: subjects) == nil, SecureIdentityFiles.stamp(of: verifiers) == nil else {
                throw .alreadyExists(path)
            }
        }
    }

    // MARK: State

    private enum Target {
        case subjects
        case verifiers
    }

    private struct SubjectLine {
        let id: String
        let kind: Subject.Kind
        let status: Subject.Status
        let attributes: [String: String]
    }

    private struct KeyLine {
        let subject: String
        let kind: String
        let digest: String
        let expires: String?
        let attributes: KeyAttributes
    }

    private struct State {
        var subjects: String
        var verifiers: String

        var subjectLines: [SubjectLine] {
            subjects.split(whereSeparator: \.isNewline).compactMap { raw in
                let fields = raw.split(whereSeparator: \.isWhitespace).map(String.init)
                guard fields.count >= 3, !fields[0].hasPrefix("#"), let kind = Subject.Kind(rawValue: fields[1]),
                      let status = Subject.Status(rawValue: fields[2]) else { return nil }
                var attributes: [String: String] = [:]
                if fields.count > 3 {
                    for pair in fields[3].split(separator: ",") {
                        let parts = pair.split(separator: "=", maxSplits: 1).map(String.init)
                        if parts.count == 2 { attributes[parts[0]] = parts[1] }
                    }
                }
                return SubjectLine(id: fields[0], kind: kind, status: status, attributes: attributes)
            }
        }

        var keyLines: [KeyLine] {
            verifiers.split(whereSeparator: \.isNewline).compactMap { raw in
                let fields = raw.split(whereSeparator: \.isWhitespace).map(String.init)
                guard fields.count >= 3, !fields[0].hasPrefix("#") else { return nil }
                let attributes = fields.count > 4 && fields[1] == BearerKey.kind ? Self.attributes(fields[4]) : .init()
                return KeyLine(
                    subject: fields[0], kind: fields[1], digest: fields[2], expires: fields.count > 3 && fields[3] != "-" ? fields[3] : nil,
                    attributes: attributes)
            }
        }

        /// A line's metadata field. A field that cannot be read reads as none: ``load()`` has already proved the files load through
        /// ``FileCredentialStore``, which refuses such a line, so this is never the first place one is noticed.
        private static func attributes(_ field: String) -> KeyAttributes {
            do {
                return try KeyAttributes(parsing: field)
            } catch {
                #if canImport(os)
                Logger(subsystem: "org.roseclub.swiftidentity", category: "administration")
                    .error("a key's metadata field could not be read; listing it with none")
                #endif
                return KeyAttributes()
            }
        }
    }

    /// Reads both files, after the directory and each file pass ``SecureIdentityFiles``, and checks they load as they are.
    private func load() throws(AdministrationFailure) -> State {
        let subjectsPath = path + "/" + FileCredentialStore.subjectsFile
        let verifiersPath = path + "/" + FileCredentialStore.verifiersFile
        do {
            try SecureIdentityFiles.requireDirectory(path)
            try SecureIdentityFiles.requireFile(subjectsPath)
            try SecureIdentityFiles.requireFile(verifiersPath)
        } catch {
            throw .files(error)
        }
        do {
            _ = try FileCredentialStore(directory: path)
        } catch let failure as FileCredentialStore.Failure {
            throw .wouldNotLoad(failure)
        } catch {
            throw .files(.unreadable(path))
        }
        do {
            return State(
                subjects: Self.terminated(try String(contentsOfFile: subjectsPath, encoding: .utf8)),
                verifiers: Self.terminated(try String(contentsOfFile: verifiersPath, encoding: .utf8)))
        } catch {
            throw .files(.unreadable(path))
        }
    }

    /// Loads the new state through the reader in a staging directory, and only then replaces the live files.
    private func commit(_ state: State, replacing targets: [Target]) throws(AdministrationFailure) {
        let staging = path + "/.staging-" + String(getpid()) + "-" + String(DispatchTime.now().uptimeNanoseconds, radix: 16)
        do {
            try SecureIdentityFiles.makeDirectory(staging)
            try SecureIdentityFiles.replace(staging + "/" + FileCredentialStore.subjectsFile, with: state.subjects)
            try SecureIdentityFiles.replace(staging + "/" + FileCredentialStore.verifiersFile, with: state.verifiers)
        } catch {
            removeStaging(staging)
            throw .files(error)
        }
        defer { removeStaging(staging) }
        do {
            _ = try FileCredentialStore(directory: staging)
        } catch let failure as FileCredentialStore.Failure {
            throw .wouldNotLoad(failure)
        } catch {
            throw .files(.unreadable(staging))
        }
        do {
            // The roster first, so a verifier never names a subject a reader has not yet been told about.
            if targets.contains(.subjects) {
                try SecureIdentityFiles.replace(path + "/" + FileCredentialStore.subjectsFile, with: state.subjects)
            }
            if targets.contains(.verifiers) {
                try SecureIdentityFiles.replace(path + "/" + FileCredentialStore.verifiersFile, with: state.verifiers)
            }
        } catch {
            throw .files(error)
        }
    }

    /// Removes a staging directory this type made, after proving it is exactly one level inside the identity directory and named
    /// as a staging directory, so a deletion can never reach outside it.
    private func removeStaging(_ staging: String) {
        let root = URL(fileURLWithPath: path).resolvingSymlinksInPath().pathComponents
        let target = URL(fileURLWithPath: staging).resolvingSymlinksInPath().pathComponents
        guard target.count == root.count + 1, target.starts(with: root), target.last?.hasPrefix(".staging-") == true else { return }
        try? FileManager.default.removeItem(atPath: staging)
    }

    // MARK: Lines

    private static func validate(_ spec: SubjectSpec) throws(AdministrationFailure) {
        guard isName(spec.id) else { throw .invalidName(spec.id) }
        for (name, value) in spec.attributes {
            guard isName(name) else { throw .invalidName(name) }
            guard isName(value) else { throw .invalidName(value) }
        }
    }

    private static func isName(_ text: String) -> Bool {
        guard (1...64).contains(text.utf8.count) else { return false }
        return text.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) || (byte >= 0x41 && byte <= 0x5A) || (byte >= 0x61 && byte <= 0x7A)
                || byte == 0x2E || byte == 0x5F || byte == 0x2D
        }
    }

    private static func subjectLine(_ spec: SubjectSpec) -> String {
        var line = "\(spec.id) \(spec.kind.rawValue) \(Subject.Status.active.rawValue)"
        if !spec.attributes.isEmpty {
            line += " " + spec.attributes.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: ",")
        }
        return line + "\n"
    }

    private static func keyLine(_ subject: String, _ minted: MintedKey, _ expires: Date?, _ attributes: KeyAttributes) -> String {
        let base = "\(subject) \(BearerKey.kind) \(minted.digest) \(expires.map { ISO8601DateFormatter().string(from: $0) } ?? "-")"
        return base + (attributes.encoded.map { " " + $0 } ?? "") + "\n"
    }

    private static func terminated(_ text: String) -> String {
        text.isEmpty || text.hasSuffix("\n") ? text : text + "\n"
    }
}
