import Foundation
import SwiftDeterminism
import Testing
@testable import SwiftIdentity

/// Several factors: the passphrase's digest is upgraded only when every credential verified and
/// they agree, so a refusal never takes longer because the passphrase happened to be right.
@Suite("Upgrade on sign-in: several factors")
struct UpgradeOnSignInAuthenticatorTests {
    typealias Fixtures = UpgradeFixtures

    private static let adaKey = BearerKey("ada-device-key-0123456789abcdef")
    private static let linKey = BearerKey("lin-device-key-0123456789abcdef")
    private static let mark = PassphraseUpgrade.Mark(subjectID: "ada", from: "pbkdf2-sha256-c1", to: "pbkdf2-sha512-c1")

    /// The 0.14.0 directory with a device key each for ada and lin.
    private static func directory() throws -> String {
        let directory = try Fixtures.copyOf014()
        let adaDigest = try #require(FileCredentialStore.storedDigest(for: adaKey))
        let linDigest = try #require(FileCredentialStore.storedDigest(for: linKey))
        let verifiers = String(decoding: try Fixtures.verifiers(directory), as: UTF8.self)
            + "ada bearer \(adaDigest) -\nlin bearer \(linDigest) -\n"
        try Fixtures.write(verifiers, to: Fixtures.verifiersPath(directory))
        return directory
    }

    private static func counted(_ directory: String, audit: UpgradeAuditRecorder? = nil) throws -> (Authenticator, old: CountingScheme.Counter, new: CountingScheme.Counter) {
        let old = CountingScheme.Counter()
        let new = CountingScheme.Counter()
        let schemes = PassphraseSchemes(
            [CountingScheme(base: PBKDF2SHA256C1(), counter: old)], writing: CountingScheme(base: PBKDF2SHA512C1(), counter: new))
        let store = try FileCredentialStore(directory: directory, audit: audit, schemes: schemes)
        return (Authenticator(stores: [store], audit: audit, now: { Date() }), old, new)
    }

    @Test("a passphrase alone, verified, is upgraded")
    func passphraseAlone() async throws {
        let directory = try Self.directory()
        defer { AdministrationTestSupport.remove(directory) }
        let (authenticator, _, _) = try Self.counted(directory)

        let (resolution, upgrades) = await authenticator.authenticate([try Fixtures.passphrase("ada")], upgrading: try Fixtures.rewrite())
        guard case .authenticated(let authentication) = resolution else {
            Issue.record("refused: \(resolution)")
            return
        }
        #expect(authentication.subject.id == "ada")
        #expect(authentication.factors.map(\.algorithm) == ["pbkdf2-sha256-c1"])
        #expect(upgrades == [.upgraded(Self.mark)])
        #expect(try Fixtures.storedLines(for: "ada", in: directory) == [try Fixtures.upgraded("ada", to: .sha512)])
    }

    @Test("a passphrase and a device key for the same subject: multi-factor, one upgrade, one outcome per credential")
    func twoFactors() async throws {
        let directory = try Self.directory()
        defer { AdministrationTestSupport.remove(directory) }
        let (authenticator, _, _) = try Self.counted(directory)

        let (resolution, upgrades) = await authenticator.authenticate(
            [Self.adaKey, try Fixtures.passphrase("ada")], upgrading: try Fixtures.rewrite())
        guard case .authenticated(let authentication) = resolution else {
            Issue.record("refused: \(resolution)")
            return
        }
        #expect(authentication.assurance == .multiFactor)
        #expect(upgrades == [.notNeeded, .upgraded(Self.mark)])
        #expect(try Fixtures.storedLines(for: "ada", in: directory) == [try Fixtures.upgraded("ada", to: .sha512)])
    }

    @Test("a right passphrase beside a credential that is refused upgrades nothing and derives nothing more")
    func secondFactorRefused() async throws {
        let directory = try Self.directory()
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)
        let (authenticator, old, new) = try Self.counted(directory)

        let (resolution, upgrades) = await authenticator.authenticate(
            [try Fixtures.passphrase("ada"), BearerKey("never-issued-0123456789abcdef")], upgrading: try Fixtures.rewrite())
        #expect(resolution == .refused(.unknown))
        #expect(upgrades.isEmpty)
        #expect([old.value, new.value] == [1, 0] as [Int], "the same derivations as a wrong passphrase")
        #expect(try Fixtures.snapshot(directory) == before)
        #expect(!before.lockExists)
    }

    @Test("a right passphrase beside a valid credential for someone else is a mismatch, and upgrades nothing")
    func subjectMismatch() async throws {
        let directory = try Self.directory()
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)
        let (authenticator, old, new) = try Self.counted(directory)

        let (resolution, upgrades) = await authenticator.authenticate(
            [try Fixtures.passphrase("ada"), Self.linKey], upgrading: try Fixtures.rewrite())
        #expect(resolution == .refused(.subjectMismatch))
        #expect(upgrades.isEmpty)
        #expect([old.value, new.value] == [1, 0] as [Int])
        #expect(try Fixtures.snapshot(directory) == before)
    }

    @Test("asked only to report, the authenticator reports and writes nothing")
    func reportOnly() async throws {
        let directory = try Self.directory()
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)
        let audit = UpgradeAuditRecorder()
        let (authenticator, old, new) = try Self.counted(directory, audit: audit)

        let (resolution, upgrades) = await authenticator.authenticate([try Fixtures.passphrase("ada")], upgrading: .report)
        guard case .authenticated = resolution else {
            Issue.record("refused: \(resolution)")
            return
        }
        #expect(upgrades == [.needed(Self.mark)])
        #expect([old.value, new.value] == [1, 0] as [Int])
        #expect(await audit.lines == ["verified ada passphrase"])
        #expect(try Fixtures.snapshot(directory) == before)
    }

    @Test("the sign-in that upgrades derives twice, so the store writes only for what it verified itself, and is one verified event and one upgrade")
    func upgradeVerifiesTwice() async throws {
        let directory = try Self.directory()
        defer { AdministrationTestSupport.remove(directory) }
        let audit = UpgradeAuditRecorder()
        let (authenticator, old, new) = try Self.counted(directory, audit: audit)

        let (_, upgrades) = await authenticator.authenticate([try Fixtures.passphrase("ada")], upgrading: try Fixtures.rewrite())
        #expect(upgrades == [.upgraded(Self.mark)])
        #expect([old.value, new.value] == [2, 1] as [Int])
        #expect(await audit.lines == ["verified ada passphrase", "upgrade ada pbkdf2-sha256-c1 -> pbkdf2-sha512-c1"])
    }

    @Test("the audit's exact sequence through the authenticator: plain, upgraded, busy, failed, and with a second factor")
    func auditSequences() async throws {
        let verified = "verified ada passphrase"
        let upgrade = "upgrade ada pbkdf2-sha256-c1 -> pbkdf2-sha512-c1"
        let ada = try Fixtures.passphrase("ada")

        // A plain sign-in, through the call that existed before.
        var directory = try Self.directory()
        var audit = UpgradeAuditRecorder()
        var authenticator = try Self.counted(directory, audit: audit).0
        _ = await authenticator.authenticate([ada])
        #expect(await audit.lines == [verified])
        AdministrationTestSupport.remove(directory)

        // Busy: another writer holds the lock.
        directory = try Self.directory()
        audit = UpgradeAuditRecorder()
        authenticator = try Self.counted(directory, audit: audit).0
        let held = try Fixtures.HeldLock(path: Fixtures.lockPath(directory))
        let busy = await authenticator.authenticate([ada], upgrading: try Fixtures.rewrite())
        held.release()
        #expect(busy.upgrades == [.busy(Self.mark)])
        #expect(await audit.lines == [verified])
        AdministrationTestSupport.remove(directory)

        // Failed: the verifiers file is marked read-only.
        directory = try Self.directory()
        audit = UpgradeAuditRecorder()
        authenticator = try Self.counted(directory, audit: audit).0
        try FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: Fixtures.verifiersPath(directory))
        let failed = await authenticator.authenticate([ada], upgrading: try Fixtures.rewrite())
        #expect(failed.upgrades == [.failed(Self.mark, .readOnly)])
        #expect(await audit.lines == [verified])
        AdministrationTestSupport.remove(directory)

        // Upgraded, with a device key beside the passphrase: one event per credential, then the upgrade.
        directory = try Self.directory()
        audit = UpgradeAuditRecorder()
        authenticator = try Self.counted(directory, audit: audit).0
        let upgraded = await authenticator.authenticate([Self.adaKey, ada], upgrading: try Fixtures.rewrite())
        #expect(upgraded.upgrades == [.notNeeded, .upgraded(Self.mark)])
        #expect(await audit.lines == ["verified ada bearer", verified, upgrade])
        AdministrationTestSupport.remove(directory)
    }

    @Test("a wrong passphrase is refused as before, with nothing reported")
    func wrongPassphrase() async throws {
        let directory = try Self.directory()
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)
        let (authenticator, old, new) = try Self.counted(directory)

        let (resolution, upgrades) = await authenticator.authenticate(
            [Passphrase(subjectID: "ada", secret: "not it")], upgrading: try Fixtures.rewrite())
        #expect(resolution == .refused(.unknown))
        #expect(upgrades.isEmpty)
        #expect([old.value, new.value] == [1, 0] as [Int])
        #expect(try Fixtures.snapshot(directory) == before)
    }

    @Test("stores that don't upgrade answer `unsupported`, and the authentication is what it was")
    func unsupportingStores() async throws {
        let authenticator = AuthenticatorTests.authenticator()
        let passphrase = Passphrase(subjectID: "ada", secret: "right")
        let plain = await authenticator.authenticate([passphrase])
        var generator = SplitMix64(seed: 113)
        let (resolution, upgrades) = await authenticator.authenticate([passphrase], upgrading: .rewrite(using: &generator))
        guard case .authenticated(let authentication) = resolution, case .authenticated(let expected) = plain else {
            Issue.record("refused: \(resolution), \(plain)")
            return
        }
        #expect(authentication.subject == expected.subject)
        #expect(authentication.factors == expected.factors)
        #expect(upgrades == [.unsupported])
    }
}
