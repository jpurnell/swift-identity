import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
@testable import SwiftIdentity

/// Stored digests and expected upgrades for the upgrade-on-sign-in tests, read from `Fixtures/`.
///
/// Nothing here is derived by the code under test. `identity-0.14.0/` is a directory SwiftIdentity
/// 0.14.0 wrote; `upgrade-reference/reference.json` comes from `generate.py` beside it (Python's
/// `hashlib` and `hmac`, and `openssl kdf` for Argon2id). Each has a note saying how it was made.
enum UpgradeFixtures {

    /// `reference.json`, decoded.
    struct Reference: Decodable {
        struct Entry: Decodable {
            /// The passphrase.
            let secret: String
            /// The third field of the subject's verifiers line, as stored before any upgrade.
            let stored: String
            /// What an upgrade with ``Reference/upgradeSalt`` must store, by target.
            let upgraded: [String: String]
        }

        let upgradeSalt: String
        let pepper: String
        let retiredPepper: String
        let argon2Parameters: String
        let subjects: [String: Entry]
    }

    /// The keys of ``Reference/Entry/upgraded``.
    enum Target: String {
        case sha512 = "pbkdf2-sha512-c1"
        case sha512Peppered = "pbkdf2-sha512-c1+pepper"
        case argon2id = "argon2id-c1"
    }

    static let directory = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures")

    static func reference() throws -> Reference {
        let data = try Data(contentsOf: directory.appendingPathComponent("upgrade-reference/reference.json"))
        return try JSONDecoder().decode(Reference.self, from: data)
    }

    /// One subject's entry.
    static func entry(_ subject: String) throws -> Reference.Entry {
        guard let entry = try reference().subjects[subject] else { throw CocoaError(.fileReadCorruptFile) }
        return entry
    }

    /// The subject's passphrase, as its owner would present it.
    static func passphrase(_ subject: String) throws -> Passphrase {
        Passphrase(subjectID: subject, secret: try entry(subject).secret)
    }

    /// What an upgrade of the subject's line to `target` must store.
    static func upgraded(_ subject: String, to target: Target) throws -> String {
        guard let line = try entry(subject).upgraded[target.rawValue] else { throw CocoaError(.fileReadCorruptFile) }
        return line
    }

    /// A rewrite mode with the salt every expected upgrade was computed with, so the line it
    /// writes is known before it runs.
    static func rewrite(parameters: String? = nil) throws -> PassphraseUpgradeMode {
        let salt = try bytes(hex: reference().upgradeSalt)
        return PassphraseUpgradeMode(salt: salt, parameters: parameters)
    }

    static func pepper() throws -> Pepper { try Pepper(data: Data(bytes(hex: reference().pepper))) }

    static func retiredPepper() throws -> Pepper { try Pepper(data: Data(bytes(hex: reference().retiredPepper))) }

    private static func bytes(hex: String) throws -> [UInt8] {
        guard let bytes = VectorFiles.bytes(hex: hex) else { throw CocoaError(.fileReadCorruptFile) }
        return bytes
    }

    // MARK: Directories

    /// A copy of the 0.14.0 directory in a fresh owner-only directory, files owner-only.
    static func copyOf014() throws -> String {
        let source = directory.appendingPathComponent("identity-0.14.0")
        return try makeDirectory(
            subjects: try String(contentsOf: source.appendingPathComponent("subjects"), encoding: .utf8),
            verifiers: try String(contentsOf: source.appendingPathComponent("verifiers"), encoding: .utf8))
    }

    /// A directory holding the named reference subjects, each active with its stored line, plus
    /// any further verifier lines.
    static func directory(of subjects: [String], extraSubjects: String = "", extraVerifiers: String = "") throws -> String {
        var roster = "# subject kind status\n"
        var verifiers = "# subject kind verifier expiry\n"
        for subject in subjects {
            roster += "\(subject) person active\n"
            verifiers += "\(subject) passphrase \(try entry(subject).stored) -\n"
        }
        return try makeDirectory(subjects: roster + extraSubjects, verifiers: verifiers + extraVerifiers)
    }

    static func makeDirectory(subjects: String, verifiers: String) throws -> String {
        let path = try AdministrationTestSupport.directory()
        try write(subjects, to: path + "/" + FileCredentialStore.subjectsFile)
        try write(verifiers, to: path + "/" + FileCredentialStore.verifiersFile)
        return path
    }

    static func write(_ text: String, to path: String) throws {
        try Data(text.utf8).write(to: URL(fileURLWithPath: path))
        guard chmod(path, 0o600) == 0 else { throw CocoaError(.fileWriteNoPermission) }
    }

    static func verifiersPath(_ directory: String) -> String { directory + "/" + FileCredentialStore.verifiersFile }

    static func lockPath(_ directory: String) -> String { directory + "/" + FileCredentialStore.lockFile }

    /// The verifiers file's bytes.
    static func verifiers(_ directory: String) throws -> Data {
        try Data(contentsOf: URL(fileURLWithPath: verifiersPath(directory)))
    }

    /// The verifiers file's lines, without the terminators.
    static func lines(_ directory: String) throws -> [String] {
        String(decoding: try verifiers(directory), as: UTF8.self).split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map(String.init)
    }

    /// The third field of the subject's passphrase lines.
    static func storedLines(for subject: String, in directory: String) throws -> [String] {
        try lines(directory).compactMap { line in
            let fields = line.split(separator: " ")
            guard fields.count >= 3, fields[0] == subject, fields[1] == Passphrase.kind else { return nil }
            return String(fields[2])
        }
    }

    /// Everything observable about the verifiers file: its bytes, and its inode, size and modification time.
    struct Snapshot: Equatable {
        let bytes: Data
        let stamp: SecureIdentityFiles.Stamp?
        let lockExists: Bool
    }

    static func snapshot(_ directory: String) throws -> Snapshot {
        Snapshot(
            bytes: try verifiers(directory), stamp: SecureIdentityFiles.stamp(of: verifiersPath(directory)),
            lockExists: FileManager.default.fileExists(atPath: lockPath(directory)))
    }

    /// Holds an exclusive `flock` on a path until ``release()``: a writer that got there first.
    final class HeldLock {
        private let descriptor: Int32

        init(path: String) throws {
            descriptor = open(path, O_RDWR | O_CREAT, 0o600)
            guard descriptor >= 0, flock(descriptor, LOCK_EX | LOCK_NB) == 0 else { throw CocoaError(.fileLocking) }
        }

        func release() {
            flock(descriptor, LOCK_UN)
            close(descriptor)
        }
    }
}

/// A scheme that counts how many times it derives, wrapping another. The count is what stands in
/// for time in the tests: a statistical timing assertion is flaky, and a derivation count isn't.
struct CountingScheme: PassphraseScheme {
    // Justification: every access to `count` is serialised by `lock`, so the mutable state is never reached concurrently.
    final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0

        var value: Int {
            lock.lock(); defer { lock.unlock() }
            return count
        }

        func increment() {
            lock.lock(); defer { lock.unlock() }
            count += 1
        }
    }

    let base: any PassphraseScheme
    let counter: Counter

    var identifier: String { base.identifier }
    var canonicalization: PassphraseCanonicalization? { base.canonicalization }
    var roundPolicy: RoundPolicy? { base.roundPolicy }
    var defaultParameters: String? { base.defaultParameters }
    func isValid(parameters: String) -> Bool { base.isValid(parameters: parameters) }
    func isBelowCurrentCost(_ parameters: String) -> Bool { base.isBelowCurrentCost(parameters) }

    func derive(_ material: [UInt8], parameters: String, salt: [UInt8]) throws -> [UInt8] {
        counter.increment()
        return try base.derive(material, parameters: parameters, salt: salt)
    }
}

/// An audit that keeps everything it is told, in order, as one line each: `verified ada passphrase`
/// for a verification attempt, `upgrade ada pbkdf2-sha256-c1 -> pbkdf2-sha512-c1` for a replacement.
actor UpgradeAuditRecorder: IdentityAudit {
    private(set) var lines: [String] = []

    func record(_ event: IdentityEvent) async {
        lines.append("\(event.outcome.rawValue) \(event.subjectID ?? "-") \(event.credentialKind)")
    }

    func recordUpgrade(_ event: PassphraseUpgradeEvent) async {
        lines.append("upgrade \(event.subjectID) \(event.from) -> \(event.to)")
    }
}
