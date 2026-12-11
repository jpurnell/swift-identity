import Foundation
import Testing
@testable import SwiftIdentity
import SwiftIdentityConformance

/// What 1.0.0 promises about bytes: every 1.x reads what a 0.14.0-or-later writer wrote, an identifier is
/// never reused, the unknown is refused, and the lists the policy calls "open" change only on purpose.
///
/// Nothing here is derived by the code under test. `Fixtures/identity-0.16.0/` is a directory SwiftIdentity
/// 0.16.0 wrote; its `README.md` says how.
@Suite("Format compatibility, 1.0.0")
struct FormatCompatibilityTests {

    private static let source = UpgradeFixtures.directory.appendingPathComponent("identity-0.16.0")

    /// A copy of the 0.16.0 directory, owner-only (git does not keep the mode), with `edit` applied to the verifiers text.
    private static func copyOf016(editVerifiers edit: (String) -> String = { $0 }) throws -> String {
        let path = try AdministrationTestSupport.directory()
        for name in ["subjects", "verifiers", "keyusage", "verifiers.lock"] {
            let text = try String(contentsOf: source.appendingPathComponent(name), encoding: .utf8)
            try UpgradeFixtures.write(name == "verifiers" ? edit(text) : text, to: path + "/" + name)
        }
        return path
    }

    private static func secret(_ file: String) throws -> String {
        try String(contentsOf: source.appendingPathComponent(file), encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func isVerified(_ resolution: Resolution, as id: String) -> Bool {
        guard case .verified(let subject) = resolution else { return false }
        return subject.id == id
    }

    // MARK: - A directory a 0.16.0 process wrote

    @Test("every credential in a directory 0.16.0 wrote still verifies, under the scheme that wrote it")
    func readsDirectoryWrittenBy016() async throws {
        let directory = try Self.copyOf016()
        let store = try FileCredentialStore(directory: directory)

        // pbkdf2-sha512-c1: one issued by 0.16.0, one upgraded on sign-in by it.
        for subject in ["kim", "ada"] {
            let answer = await store.resolveVerifying(Passphrase(subjectID: subject, secret: try Self.secret("\(subject)-passphrase.txt")))
            #expect(Self.isVerified(answer.0, as: subject))
            #expect(answer.algorithm == "pbkdf2-sha512-c1")
        }
        // pbkdf2-sha256-c1: written by 0.14.0, never upgraded; still verifies, and is still marked.
        let lin = await store.resolveVerifying(Passphrase(subjectID: "lin", secret: try Self.secret("lin-passphrase.txt")))
        #expect(Self.isVerified(lin.0, as: "lin"))
        #expect(lin.algorithm == "pbkdf2-sha256-c1")
        // A bearer key a 0.16.0 administrator minted.
        let key = await store.resolve(BearerKey(try Self.secret("svc-key.txt")))
        #expect(Self.isVerified(key, as: "svc"))
        // Attributes survive.
        let roster = try IdentityDirectory(path: directory).list()
        #expect(roster.contains { $0.id == "grace" && $0.attributes["site"] == "north-house" })
    }

    @Test("the usage file 0.16.0 wrote is read, and the lock file is the empty file it was")
    func readsUsageAndLock() throws {
        let usage = KeyUsageFile.parse(try String(contentsOf: Self.source.appendingPathComponent("keyusage"), encoding: .utf8))
        #expect(usage.count == 1)
        #expect(usage.values.first?.count == 1)
        #expect(usage.values.first?.lastFrom == "192.0.2.7")
        let lock = try Data(contentsOf: Self.source.appendingPathComponent("verifiers.lock"))
        #expect(lock.isEmpty)
    }

    @Test("an administrator running 1.x can change a directory 0.16.0 wrote")
    func administersDirectoryWrittenBy016() throws {
        let directory = try Self.copyOf016()
        var generator = FixedGenerator(seed: 1_000)
        let issued = try IdentityDirectory(path: directory).issuePassphrase(for: SubjectSpec(id: "noor", kind: .person), using: &generator)
        #expect(!issued.secret.isEmpty)
        let verifiers = try AdministrationTestSupport.read(directory + "/verifiers")
        // Everything that was there is still there, byte for byte, and one line is added.
        let before = try String(contentsOf: Self.source.appendingPathComponent("verifiers"), encoding: .utf8)
        #expect(verifiers.hasPrefix(before))
        #expect(verifiers.contains("noor passphrase pbkdf2-sha512-c1$"))
    }

    // MARK: - Identifiers and refusals

    @Test("the scheme identifiers are exactly these four, and none is ever reused")
    func schemeIdentifiersAreAppendOnly() {
        #expect(PBKDF2SHA256Legacy().identifier == "pbkdf2-sha256")
        #expect(PBKDF2SHA256C1().identifier == "pbkdf2-sha256-c1")
        #expect(PBKDF2SHA512C1().identifier == "pbkdf2-sha512-c1")
        #expect(Argon2idC1().identifier == "argon2id-c1")
        let standard = PassphraseSchemes.standard
        for identifier in ["pbkdf2-sha256", "pbkdf2-sha256-c1", "pbkdf2-sha512-c1"] { #expect(standard.accepts(identifier)) }
        #expect(!standard.accepts("pbkdf2-sha999-c1"))
    }

    @Test("a digest under an identifier this version does not know refuses the whole file, at startup")
    func unknownSchemeRefusesTheWholeFile() throws {
        let directory = try Self.copyOf016 { $0.replacingOccurrences(of: "pbkdf2-sha512-c1$", with: "pbkdf2-sha999-c1$") }
        #expect(throws: FileCredentialStore.Failure.self) { try FileCredentialStore(directory: directory) }
    }

    @Test("a throttle ledger of a version this code did not write is refused as malformed")
    func unknownLedgerVersionIsMalformed() throws {
        let directory = try AdministrationTestSupport.directory()
        let path = directory + "/ledger.json"
        try UpgradeFixtures.write(#"{"version":2,"entries":[]}"#, to: path)
        #expect(throws: FileThrottleLedger.Failure.malformed(path: path)) {
            _ = try FileThrottleLedger(url: URL(fileURLWithPath: path))
        }
        #expect(FileThrottleLedger.formatVersion == 1)
    }

    @Test("the lock file is created empty and owner-only by the first administrative write")
    func verifiersLockIsEmptyAndOwnerOnly() throws {
        let directory = try AdministrationTestSupport.absentDirectory()
        var generator = FixedGenerator(seed: 1_000)
        _ = try IdentityDirectory(path: directory).create(first: SubjectSpec(id: "ada", kind: .person), using: &generator)
        let lock = directory + "/" + FileCredentialStore.lockFile
        #expect(FileCredentialStore.lockFile == "verifiers.lock")
        #expect(try Data(contentsOf: URL(fileURLWithPath: lock)).isEmpty)
        #expect(AdministrationTestSupport.mode(of: lock) == 0o600)
    }

    // MARK: - The open lists

    /// Adding a case to one of these is allowed in a minor; it is never an accident. A change here is a change
    /// to the recorded list of public symbols as well, and a line in the CHANGELOG.
    @Test("the enums the policy calls open are the lists the inventory records")
    func openEnumsArePinned() {
        #expect(ConformanceSuite.Requirement.allCases.map { "\($0)" } == [
            "resolvesActiveSubject", "revokedNeverResolves", "honeypotNeverResolves", "expiredNeverResolves",
            "unknownResolvesToNil", "kindsDoNotCross", "failuresAreIndistinguishable", "externalIdentityMapsToLocalID",
            "attributesRoundTrip", "honeypotIsReportedToTheService", "throttlingAfterRepeatedFailure",
            "throttlingIsPerSubject", "canonicallyEquivalentPassphrasesMatch", "algorithmIsReported",
            "upgradeModeChangesNoAnswer", "outdatedPassphraseIsReported", "wrongPassphraseUpgradesNothing",
            "upgradedPassphraseVerifies",
        ])
        #expect(ThrottleLedgerConformance.Requirement.allCases.map { "\($0)" } == [
            "unseenKeyIsClear", "attemptsAreCountedBeforeChecking", "backoffRefusesWithoutCounting", "ceilingDisables",
            "disabledStaysDisabled", "successResetsBelowCeiling", "burstAtTheCeilingAdmitsOne",
            "concurrentAttemptsAreAllCounted", "consumedStepsAreAHighWaterMark", "disablesTogether", "survivesRestart",
        ])
        #expect(IdentityEvent.Outcome.allCases.map { "\($0)" } == [
            "verified", "unknown", "revoked", "honeypot", "expired", "throttled", "subjectMismatch",
        ])
    }

    // MARK: - Redaction

    @Test("what holds a secret does not print it")
    func redaction() throws {
        var generator = FixedGenerator(seed: 1_000)
        let minted = BearerKeyMinter().mint(using: &generator)
        let directory = try AdministrationTestSupport.absentDirectory()
        _ = try IdentityDirectory(path: directory).create(first: SubjectSpec(id: "ada", kind: .person), using: &generator)
        let issued = try IdentityDirectory(path: directory).issuePassphrase(for: SubjectSpec(id: "kim", kind: .person), using: &generator)
        let mode = PassphraseUpgradeMode.rewrite(using: &generator)

        for text in ["\(minted)", String(reflecting: minted)] { #expect(!text.contains(minted.key)) }
        for text in ["\(issued)", String(reflecting: issued)] { #expect(!text.contains(issued.secret)) }
        for text in ["\(mode)", String(reflecting: mode)] {
            for byte in (mode.salt ?? []).prefix(1) { #expect(!text.contains("\(byte),")) }
            #expect(text == "PassphraseUpgradeMode(rewrite)")
        }
    }
}

/// A seeded generator, so these tests draw the same bytes every run.
private struct FixedGenerator: RandomNumberGenerator {
    private var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}
