import Crypto
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation
import Testing
@testable import SwiftIdentity

/// The store built from the two files' text, read by a caller that has already decided the files can be trusted: a service run as
/// its own OS user, whose administrator owns these files and lets the service's group read them. Everything but the reading is the
/// file store's: the same parsing, the same refusals, the same answers.
@Suite("FileCredentialStore from text")
struct FileCredentialStoreTextTests {

    private static let now: @Sendable () -> Date = { Date(timeIntervalSince1970: 1_800_000_000) }

    private static func digest(_ secret: String) -> String {
        SHA256.hash(data: Data(secret.utf8)).map { Hex.byte($0) }.joined()
    }

    private static let subjects = """
        # id     kind    status
        ada      person  active
        former   person  revoked
        """

    private static var verifiers: String {
        """
        # subject  kind    digest
        ada        bearer  \(digest("ada-key"))
        former     bearer  \(digest("former-key"))
        """
    }

    private static func directory(mode: mode_t) throws -> String {
        let path = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("FileCredentialStoreTextTests-\(UUID().uuidString)", isDirectory: true).standardized.path
        try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)
        for (name, text) in [(FileCredentialStore.subjectsFile, subjects), (FileCredentialStore.verifiersFile, verifiers)] {
            let file = (path as NSString).appendingPathComponent(name)
            try Data(text.utf8).write(to: URL(fileURLWithPath: file))
            #expect(chmod(file, mode) == 0)
        }
        return path
    }

    @Test("From text it answers exactly as from the files")
    func sameAnswers() async throws {
        let directory = try Self.directory(mode: 0o600)
        defer { try? FileManager.default.removeItem(atPath: directory) }
        let fromFiles = try FileCredentialStore(directory: directory, now: Self.now)
        let fromText = try FileCredentialStore(subjects: Self.subjects, verifiers: Self.verifiers, directory: directory, now: Self.now)
        for key in ["ada-key", "former-key", "never-issued"] {
            #expect(await fromText.resolve(BearerKey(key)) == (await fromFiles.resolve(BearerKey(key))))
        }
        #expect(await fromText.subject(for: BearerKey("ada-key"))?.id == "ada")
        #expect(await fromText.resolve(BearerKey("former-key")) == .refused(.revoked))
    }

    @Test("Group-readable files: the file store refuses them; the caller who read and trusted them builds one from their text")
    func groupReadable() throws {
        let directory = try Self.directory(mode: 0o640)
        defer { try? FileManager.default.removeItem(atPath: directory) }
        let subjectsPath = (directory as NSString).appendingPathComponent(FileCredentialStore.subjectsFile)
        #expect(throws: FileCredentialStore.Failure.permissive(path: subjectsPath, mode: "640")) {
            try FileCredentialStore(directory: directory, now: Self.now)
        }
        #expect(throws: Never.self) {
            try FileCredentialStore(subjects: Self.subjects, verifiers: Self.verifiers, directory: directory, now: Self.now)
        }
    }

    @Test("The text is checked as the files are, and a failure names the file it came from")
    func sameRefusals() {
        let directory = "/var/empty/identity"
        #expect(throws: FileCredentialStore.Failure.empty(path: directory + "/subjects")) {
            try FileCredentialStore(subjects: "# nobody\n", verifiers: Self.verifiers, directory: directory, now: Self.now)
        }
        #expect(throws: FileCredentialStore.Failure.malformed(path: directory + "/verifiers", line: 2)) {
            try FileCredentialStore(subjects: Self.subjects, verifiers: "# header\nada bearer\n", directory: directory, now: Self.now)
        }
        #expect(throws: FileCredentialStore.Failure.unknownSubject(line: 1, id: "nobody")) {
            try FileCredentialStore(
                subjects: Self.subjects, verifiers: "nobody bearer \(Self.digest("x"))\n", directory: directory, now: Self.now)
        }
        #expect(throws: FileCredentialStore.Failure.unsafePath(path: "relative")) {
            try FileCredentialStore(subjects: Self.subjects, verifiers: Self.verifiers, directory: "relative", now: Self.now)
        }
    }
}
