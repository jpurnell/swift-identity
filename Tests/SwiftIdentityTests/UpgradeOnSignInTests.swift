import Foundation
import SwiftDeterminism
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Testing
@testable import SwiftIdentity

/// A stored passphrase digest is brought up to the scheme the deployment writes when its owner
/// signs in, if the host asks, and only then.
///
/// Stored values and expected lines come from `Fixtures/`: see ``UpgradeFixtures``.
@Suite("Upgrade on sign-in")
struct UpgradeOnSignInTests {
    typealias Fixtures = UpgradeFixtures

    private static let sha256C1 = "pbkdf2-sha256-c1"
    private static let sha512C1 = "pbkdf2-sha512-c1"

    private static func mark(_ subject: String, from: String, to: String = sha512C1) -> PassphraseUpgrade.Mark {
        PassphraseUpgrade.Mark(subjectID: subject, from: from, to: to)
    }

    // MARK: - The 0.14.0 digest

    @Test("a digest 0.14.0 wrote verifies, is upgraded, verifies again under the new scheme and is no longer marked")
    func digestFrom014IsUpgraded() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let ada = try Fixtures.passphrase("ada")
        let before = String(decoding: try Fixtures.verifiers(directory), as: UTF8.self)
        #expect(before.contains("ada passphrase pbkdf2-sha256-c1$600000$"))

        let store = try FileCredentialStore(directory: directory)
        let first = await store.resolveVerifying(ada, upgrading: try Fixtures.rewrite())
        guard case .verified(let subject) = first.0 else {
            Issue.record("the 0.14.0 passphrase did not verify: \(first.0)")
            return
        }
        #expect(subject.id == "ada")
        #expect(first.algorithm == Self.sha256C1, "verified with the stored scheme")
        #expect(first.upgrade == .upgraded(Self.mark("ada", from: Self.sha256C1)))

        // The whole file, known before the code ran: 0.14.0's bytes with one field replaced by
        // what Python derives for this passphrase and salt.
        let entry = try Fixtures.entry("ada")
        let expected = before.replacingOccurrences(of: entry.stored, with: try Fixtures.upgraded("ada", to: .sha512))
        #expect(expected != before)
        #expect(String(decoding: try Fixtures.verifiers(directory), as: UTF8.self) == expected)

        let reopened = try FileCredentialStore(directory: directory)
        let second = await reopened.resolveVerifying(ada, upgrading: try Fixtures.rewrite())
        #expect(second.0 == .verified(subject))
        #expect(second.algorithm == Self.sha512C1)
        #expect(second.upgrade == .notNeeded)
        #expect(await reopened.resolve(Passphrase(subjectID: "ada", secret: ada.secret + "x")) == .refused(.unknown))
        #expect(String(decoding: try Fixtures.verifiers(directory), as: UTF8.self) == expected, "a current digest is left alone")
    }

    @Test("a wrong passphrase changes nothing, byte for byte")
    func wrongPassphraseChangesNothing() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)

        let store = try FileCredentialStore(directory: directory)
        let wrong = Passphrase(subjectID: "ada", secret: try Fixtures.entry("lin").secret)
        let answer = await store.resolveVerifying(wrong, upgrading: try Fixtures.rewrite())
        #expect(answer.0 == .refused(.unknown))
        #expect(answer.algorithm == nil)
        #expect(answer.upgrade == .notNeeded)
        #expect(try Fixtures.snapshot(directory) == before)
        #expect(!before.lockExists, "and the lock was never taken")

        // The right passphrase is still marked afterwards: the failed attempt upgraded nothing.
        let right = await store.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: .report)
        #expect(right.upgrade == .needed(Self.mark("ada", from: Self.sha256C1)))
    }

    @Test("other subjects' lines are byte-identical after an upgrade")
    func otherLinesUntouched() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.lines(directory)

        let store = try FileCredentialStore(directory: directory)
        let answer = await store.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: try Fixtures.rewrite())
        #expect(answer.upgrade == .upgraded(Self.mark("ada", from: Self.sha256C1)))

        let after = try Fixtures.lines(directory)
        #expect(after.count == before.count)
        var changed = 0
        for (old, new) in zip(before, after) where old != new {
            changed += 1
            #expect(old.hasPrefix("ada passphrase "))
            #expect(new == "ada passphrase \(try Fixtures.upgraded("ada", to: .sha512)) -")
        }
        #expect(changed == 1)
        // The comment, lin's passphrase and grace's key with its metadata, exactly as 0.14.0 left them.
        #expect(after.filter { !$0.hasPrefix("ada ") } == before.filter { !$0.hasPrefix("ada ") })
        #expect(after.contains { $0.hasPrefix("grace bearer ") && $0.contains("created=") })
        #expect(after.contains { $0.hasPrefix("lin passphrase pbkdf2-sha256-c1$600000$") })
    }

    // MARK: - Older forms

    @Test(
        "the 0.6.x form and digests below a write floor upgrade too",
        arguments: [("legacy", "pbkdf2-sha256"), ("floor256", "pbkdf2-sha256-c1"), ("floor512", "pbkdf2-sha512-c1")])
    func olderFormsUpgrade(subject: String, from: String) async throws {
        let directory = try Fixtures.directory(of: ["current", subject])
        defer { AdministrationTestSupport.remove(directory) }
        let passphrase = try Fixtures.passphrase(subject)

        let store = try FileCredentialStore(directory: directory)
        #expect(await store.resolveVerifying(passphrase, upgrading: .report).upgrade == .needed(Self.mark(subject, from: from)))
        let answer = await store.resolveVerifying(passphrase, upgrading: try Fixtures.rewrite())
        guard case .verified = answer.0 else {
            Issue.record("\(subject) did not verify: \(answer.0)")
            return
        }
        #expect(answer.upgrade == .upgraded(Self.mark(subject, from: from)))
        #expect(try Fixtures.storedLines(for: subject, in: directory) == [try Fixtures.upgraded(subject, to: .sha512)])
        #expect(try Fixtures.storedLines(for: "current", in: directory) == [try Fixtures.entry("current").stored])

        let reopened = try FileCredentialStore(directory: directory)
        let again = await reopened.resolveVerifying(passphrase, upgrading: .report)
        #expect(again.algorithm == Self.sha512C1)
        #expect(again.upgrade == .notNeeded)
    }

    @Test("a 0.6.x passphrase matches however it is encoded once it has been upgraded")
    func legacyBecomesCanonical() async throws {
        let directory = try Fixtures.directory(of: ["legacy"])
        defer { AdministrationTestSupport.remove(directory) }
        let composed = try Fixtures.passphrase("legacy")
        let decomposed = Passphrase(subjectID: "legacy", secret: composed.secret.decomposedStringWithCanonicalMapping)
        #expect(Array(composed.secret.unicodeScalars) != Array(decomposed.secret.unicodeScalars))

        let store = try FileCredentialStore(directory: directory)
        #expect(await store.resolve(decomposed) == .refused(.unknown), "0.6.x compared raw bytes")
        _ = await store.resolveVerifying(composed, upgrading: try Fixtures.rewrite())
        let reopened = try FileCredentialStore(directory: directory)
        #expect(await reopened.subject(for: decomposed)?.id == "legacy")
        #expect(await reopened.subject(for: composed)?.id == "legacy")
    }

    @Test("a 0.6.x passphrase the current scheme can't canonicalize still signs in, and says why it stays")
    func uncanonicalizableLegacyStays() async throws {
        // Derived here because no fixture can be upgraded to compare against: the point is that it is not.
        let passphrase = Passphrase(subjectID: "tab", secret: "a tab\tin the middle")
        let legacy = try PassphraseVerifier(
            for: passphrase, scheme: PBKDF2SHA256Legacy(), parameters: "600000", salt: [UInt8](repeating: 7, count: 16))
        let directory = try Fixtures.makeDirectory(
            subjects: "tab person active\n", verifiers: "tab passphrase \(legacy.encoded) -\n")
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)

        let store = try FileCredentialStore(directory: directory)
        let answer = await store.resolveVerifying(passphrase, upgrading: try Fixtures.rewrite())
        #expect(await store.subject(for: passphrase)?.id == "tab")
        guard case .verified = answer.0 else {
            Issue.record("did not verify: \(answer.0)")
            return
        }
        #expect(answer.upgrade == .failed(Self.mark("tab", from: "pbkdf2-sha256"), .notCanonicalizable))
        #expect(try Fixtures.snapshot(directory) == before)
    }

    // MARK: - Nothing to do, or nothing allowed

    @Test("an already-current digest is not rewritten: same bytes, same inode, same modification time")
    func currentDigestIsNotRewritten() async throws {
        let directory = try Fixtures.directory(of: ["current", "floor256"])
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)

        let store = try FileCredentialStore(directory: directory)
        let answer = await store.resolveVerifying(try Fixtures.passphrase("current"), upgrading: try Fixtures.rewrite())
        #expect(answer.0 == .verified(Subject(id: "current", kind: .person, status: .active)))
        #expect(answer.algorithm == Self.sha512C1)
        #expect(answer.upgrade == .notNeeded)
        #expect(try Fixtures.snapshot(directory) == before)
        #expect(!before.lockExists)
    }

    @Test("a credential that is not a passphrase is resolved as ever and never upgraded")
    func otherKindsAreNotUpgraded() async throws {
        let key = "an-existing-bearer-key-0123456789"
        let digest = try #require(FileCredentialStore.storedDigest(for: BearerKey(key)))
        let directory = try Fixtures.directory(of: ["floor256"], extraVerifiers: "floor256 bearer \(digest) -\n")
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)

        let store = try FileCredentialStore(directory: directory)
        let answer = await store.resolveVerifying(BearerKey(key), upgrading: try Fixtures.rewrite())
        #expect(answer.0 == .verified(Subject(id: "floor256", kind: .person, status: .active)))
        #expect(answer.algorithm == "sha256")
        #expect(answer.upgrade == .notNeeded)
        #expect(try Fixtures.snapshot(directory) == before)
    }

    @Test("asked only to report, a store says the digest needs upgrading, writes nothing, and the sign-in succeeds")
    func reportOnlyWritesNothing() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)

        let store = try FileCredentialStore(directory: directory)
        for _ in 0..<2 {
            let answer = await store.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: .report)
            #expect(answer.0 == .verified(Subject(id: "ada", kind: .person, status: .active)))
            #expect(answer.upgrade == .needed(Self.mark("ada", from: Self.sha256C1)))
        }
        #expect(try Fixtures.snapshot(directory) == before)
        #expect(!before.lockExists)
    }

    @Test("the calls that existed before neither report nor write")
    func existingCallsAreUnchanged() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)
        let ada = try Fixtures.passphrase("ada")

        let store = try FileCredentialStore(directory: directory)
        #expect(await store.resolve(ada) == .verified(Subject(id: "ada", kind: .person, status: .active)))
        #expect(await store.resolveVerifying(ada).algorithm == Self.sha256C1)
        #expect(await store.subject(for: ada)?.id == "ada")
        let reloading = try ReloadingCredentialStore(directory: directory)
        #expect(await reloading.resolve(ada) == .verified(Subject(id: "ada", kind: .person, status: .active)))
        let authenticator = Authenticator(stores: [store], audit: nil, now: { Date() })
        #expect(await authenticator.authentication(for: [ada])?.subject.id == "ada")
        #expect(try Fixtures.snapshot(directory) == before)
    }

    @Test("a directory the process can't write to: the sign-in succeeds and the upgrade is reported as not written")
    func readOnlyDirectory() async throws {
        let directory = try Fixtures.copyOf014()
        defer {
            chmod(directory, 0o700)
            AdministrationTestSupport.remove(directory)
        }
        let store = try FileCredentialStore(directory: directory)
        #expect(chmod(directory, 0o500) == 0)
        let before = try Fixtures.snapshot(directory)

        let answer = await store.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: try Fixtures.rewrite())
        #expect(answer.0 == .verified(Subject(id: "ada", kind: .person, status: .active)))
        #expect(answer.upgrade == .failed(Self.mark("ada", from: Self.sha256C1), .readOnly))
        #expect(try Fixtures.snapshot(directory) == before)
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory).sorted() == ["subjects", "verifiers"])
    }

    @Test("a verifiers file marked read-only is not replaced by renaming over it")
    func readOnlyFile() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        #expect(chmod(Fixtures.verifiersPath(directory), 0o400) == 0)
        let before = try Fixtures.snapshot(directory)

        let store = try FileCredentialStore(directory: directory)
        let answer = await store.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: try Fixtures.rewrite())
        #expect(answer.0 == .verified(Subject(id: "ada", kind: .person, status: .active)))
        #expect(answer.upgrade == .failed(Self.mark("ada", from: Self.sha256C1), .readOnly))
        #expect(try Fixtures.snapshot(directory) == before)
    }

    @Test("files a service reads under its own rule (group-readable) are never written: the upgrade is refused, the sign-in is not")
    func groupReadableFilesAreNotWritten() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        #expect(chmod(Fixtures.verifiersPath(directory), 0o640) == 0)
        let before = try Fixtures.snapshot(directory)

        let store = try FileCredentialStore(
            subjects: try AdministrationTestSupport.read(directory + "/subjects"),
            verifiers: try AdministrationTestSupport.read(directory + "/verifiers"), directory: directory)
        let answer = await store.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: try Fixtures.rewrite())
        #expect(answer.0 == .verified(Subject(id: "ada", kind: .person, status: .active)))
        #expect(answer.upgrade == .failed(
            Self.mark("ada", from: Self.sha256C1), .files(.permissive(Fixtures.verifiersPath(directory)))))
        #expect(try Fixtures.snapshot(directory) == before)
    }

    @Test("a write that fails leaves the old digest valid, and the sign-in succeeds")
    func injectedWriteFailure() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.verifiers(directory)
        let ada = try Fixtures.passphrase("ada")

        var seams = VerifiersUpgrade.Seams()
        seams.replace = { path, _ throws(SecureIdentityFiles.Failure) in throw .unreadable(path) }
        let store = try FileCredentialStore(directory: directory).with(upgradeSeams: seams)
        let answer = await store.resolveVerifying(ada, upgrading: try Fixtures.rewrite())
        #expect(answer.0 == .verified(Subject(id: "ada", kind: .person, status: .active)))
        #expect(answer.upgrade == .failed(
            Self.mark("ada", from: Self.sha256C1), .files(.unreadable(Fixtures.verifiersPath(directory)))))
        #expect(try Fixtures.verifiers(directory) == before)
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory).sorted() == ["subjects", "verifiers", "verifiers.lock"])

        // The old digest still verifies, in this store and in one opened afterwards.
        #expect(await store.subject(for: ada)?.id == "ada")
        let reopened = try FileCredentialStore(directory: directory)
        #expect(await reopened.resolveVerifying(ada).algorithm == Self.sha256C1)
    }

    @Test("a lock another writer holds is not waited for: the sign-in succeeds at once and the upgrade is reported as busy")
    func lockContention() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.verifiers(directory)
        let held = try Fixtures.HeldLock(path: Fixtures.lockPath(directory))
        defer { held.release() }

        let store = try FileCredentialStore(directory: directory)
        let answer = await store.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: try Fixtures.rewrite())
        #expect(answer.0 == .verified(Subject(id: "ada", kind: .person, status: .active)))
        #expect(answer.upgrade == .busy(Self.mark("ada", from: Self.sha256C1)))
        #expect(try Fixtures.verifiers(directory) == before)

        // Later, with the lock free, the same passphrase upgrades.
        held.release()
        let later = await store.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: try Fixtures.rewrite())
        #expect(later.upgrade == .upgraded(Self.mark("ada", from: Self.sha256C1)))
    }

    @Test("a file replaced by a writer that takes no lock, between the read and the write, is not written over")
    func unlockedWriterIsNotOverwritten() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let path = Fixtures.verifiersPath(directory)
        let edited = String(decoding: try Fixtures.verifiers(directory), as: UTF8.self) + "# an operator's edit\n"

        var seams = VerifiersUpgrade.Seams()
        seams.beforeReplace = {
            do {
                try SecureIdentityFiles.replace(path, with: edited)
            } catch {
                Issue.record("the stand-in for an unlocked writer could not write: \(error)")
            }
        }
        let store = try FileCredentialStore(directory: directory).with(upgradeSeams: seams)
        let answer = await store.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: try Fixtures.rewrite())
        #expect(answer.0 == .verified(Subject(id: "ada", kind: .person, status: .active)))
        #expect(answer.upgrade == .failed(Self.mark("ada", from: Self.sha256C1), .changedDuringUpgrade))
        #expect(String(decoding: try Fixtures.verifiers(directory), as: UTF8.self) == edited)
    }

    @Test("files that would not load are never written over")
    func brokenFilesAreNotWrittenOver() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let store = try FileCredentialStore(directory: directory)
        // After the store read them, an edit leaves a line naming a subject the roster doesn't have.
        let broken = String(decoding: try Fixtures.verifiers(directory), as: UTF8.self) + "nobody bearer \(String(repeating: "ab", count: 32)) -\n"
        try Fixtures.write(broken, to: Fixtures.verifiersPath(directory))

        let answer = await store.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: try Fixtures.rewrite())
        #expect(answer.0 == .verified(Subject(id: "ada", kind: .person, status: .active)))
        #expect(answer.upgrade == .failed(Self.mark("ada", from: Self.sha256C1), .wouldNotLoad))
        #expect(String(decoding: try Fixtures.verifiers(directory), as: UTF8.self) == broken)
    }

    @Test("line terminators, a missing final one and everything between survive an upgrade exactly")
    func terminatorsSurvive() async throws {
        let entry = try Fixtures.entry("floor256")
        let other = try Fixtures.entry("current")
        // Carriage returns and line feeds, a tab between fields, a blank line, trailing spaces, and no terminator at the end.
        let before = "# verifiers\r\n\r\ncurrent passphrase \(other.stored) -  \r\nfloor256\tpassphrase  \(entry.stored) -\r\n# end"
        let directory = try Fixtures.makeDirectory(subjects: "current person active\nfloor256 person active\n", verifiers: before)
        defer { AdministrationTestSupport.remove(directory) }

        let store = try FileCredentialStore(directory: directory)
        let answer = await store.resolveVerifying(try Fixtures.passphrase("floor256"), upgrading: try Fixtures.rewrite())
        #expect(answer.upgrade == .upgraded(Self.mark("floor256", from: Self.sha256C1)))
        let expected = before.replacingOccurrences(of: entry.stored, with: try Fixtures.upgraded("floor256", to: .sha512))
        #expect(try Fixtures.verifiers(directory) == Data(expected.utf8))
    }

    // MARK: - A right passphrase that is refused anyway

    @Test(
        "a correct passphrase for a subject that is refused upgrades nothing, so the refusal takes no longer",
        arguments: [("revoked", IdentityEvent.Outcome.revoked), ("honeypot", IdentityEvent.Outcome.honeypot)])
    func refusedSubjectsAreNotUpgraded(status: String, outcome: IdentityEvent.Outcome) async throws {
        let entry = try Fixtures.entry("floor256")
        let directory = try Fixtures.makeDirectory(
            subjects: "floor256 person \(status)\n", verifiers: "floor256 passphrase \(entry.stored) -\n")
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)

        let store = try FileCredentialStore(directory: directory)
        let answer = await store.resolveVerifying(try Fixtures.passphrase("floor256"), upgrading: try Fixtures.rewrite())
        #expect(answer.0 == .refused(outcome))
        #expect(answer.upgrade == .notNeeded)
        #expect(try Fixtures.snapshot(directory) == before)
        #expect(!before.lockExists)
    }

    @Test("an expired passphrase line is refused and not upgraded; an unexpired one keeps its expiry when it is")
    func expiryIsRespectedAndKept() async throws {
        let entry = try Fixtures.entry("floor256")
        let directory = try Fixtures.makeDirectory(
            subjects: "floor256 person active\n", verifiers: "floor256 passphrase \(entry.stored) 2027-01-01T00:00:00Z\n")
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)
        let passphrase = try Fixtures.passphrase("floor256")

        let after = try #require(ISO8601DateFormatter().date(from: "2027-06-01T00:00:00Z"))
        let expired = try FileCredentialStore(directory: directory, now: { after })
        let refused = await expired.resolveVerifying(passphrase, upgrading: try Fixtures.rewrite())
        #expect(refused.0 == .refused(.expired))
        #expect(refused.upgrade == .notNeeded)
        #expect(try Fixtures.snapshot(directory) == before)

        let earlier = try #require(ISO8601DateFormatter().date(from: "2026-12-08T00:00:00Z"))
        let live = try FileCredentialStore(directory: directory, now: { earlier })
        let answer = await live.resolveVerifying(passphrase, upgrading: try Fixtures.rewrite())
        #expect(answer.upgrade == .upgraded(Self.mark("floor256", from: Self.sha256C1)))
        #expect(try Fixtures.lines(directory) == [
            "floor256 passphrase \(try Fixtures.upgraded("floor256", to: .sha512)) 2027-01-01T00:00:00Z", "",
        ])
    }

    @Test("an attempt the throttle refuses unchecked upgrades nothing, even with the right passphrase")
    func throttledAttemptIsNotUpgraded() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let throttle = FailureThrottle(policy: ThrottlePolicy(threshold: 2, backoff: 600), now: { now })
        let store = try FileCredentialStore(directory: directory, now: { now }, throttle: throttle)

        for _ in 0..<2 {
            _ = await store.resolveVerifying(Passphrase(subjectID: "ada", secret: "not it"), upgrading: try Fixtures.rewrite())
        }
        let answer = await store.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: try Fixtures.rewrite())
        #expect(answer.0 == .refused(.throttled))
        #expect(answer.upgrade == .notNeeded)
        #expect(try Fixtures.snapshot(directory) == before)
    }

    // MARK: - A store behind its files

    @Test("a store that read its files once answers `superseded` after the upgrade, and does not write again")
    func staleStoreIsSuperseded() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let ada = try Fixtures.passphrase("ada")
        let store = try FileCredentialStore(directory: directory)

        #expect(await store.resolveVerifying(ada, upgrading: try Fixtures.rewrite()).upgrade == .upgraded(Self.mark("ada", from: Self.sha256C1)))
        let afterFirst = try Fixtures.snapshot(directory)
        var generator = SplitMix64(seed: 102)
        let second = await store.resolveVerifying(ada, upgrading: .rewrite(using: &generator))
        #expect(second.0 == .verified(Subject(id: "ada", kind: .person, status: .active)))
        #expect(second.upgrade == .superseded(Self.mark("ada", from: Self.sha256C1)))
        #expect(try Fixtures.snapshot(directory) == afterFirst)
    }

    @Test("a passphrase reissued behind a stale store is never overwritten with the old one")
    func reissueIsNotOverwritten() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let old = try Fixtures.passphrase("ada")
        let stale = try FileCredentialStore(directory: directory)

        var generator = SplitMix64(seed: 103)
        let issued = try IdentityDirectory(path: directory).issuePassphrase(for: SubjectSpec(id: "ada", kind: .person), using: &generator)
        let reissued = try Fixtures.snapshot(directory)

        let answer = await stale.resolveVerifying(old, upgrading: try Fixtures.rewrite())
        #expect(answer.upgrade == .superseded(Self.mark("ada", from: Self.sha256C1)))
        #expect(try Fixtures.snapshot(directory).bytes == reissued.bytes)
        let fresh = try FileCredentialStore(directory: directory)
        #expect(await fresh.subject(for: Passphrase(subjectID: "ada", secret: issued.secret))?.id == "ada")
        #expect(await fresh.subject(for: old) == nil)
    }

    @Test("a reloading store upgrades, and the next sign-in already sees the new digest")
    func reloadingStoreAdoptsTheUpgrade() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let ada = try Fixtures.passphrase("ada")
        // An interval no test will outlast: only the upgrade's own look can adopt the new file.
        let store = try ReloadingCredentialStore(directory: directory, interval: 3_600)

        #expect(await store.resolveVerifying(ada, upgrading: .report).upgrade == .needed(Self.mark("ada", from: Self.sha256C1)))
        let first = await store.resolveVerifying(ada, upgrading: try Fixtures.rewrite())
        #expect(first.upgrade == .upgraded(Self.mark("ada", from: Self.sha256C1)))
        #expect(try Fixtures.storedLines(for: "ada", in: directory) == [try Fixtures.upgraded("ada", to: .sha512)])

        let second = await store.resolveVerifying(ada, upgrading: try Fixtures.rewrite())
        #expect(second.0 == .verified(Subject(id: "ada", kind: .person, status: .active)))
        #expect(second.algorithm == Self.sha512C1)
        #expect(second.upgrade == .notNeeded)
        #expect(await store.resolveVerifying(ada).algorithm == Self.sha512C1)
    }

    // MARK: - The audit

    @Test(
        "the audit's exact sequence: one verified event per sign-in, and one upgrade event only when the line was replaced",
        arguments: ["plain", "report", "upgraded", "busy", "failed", "wrong"])
    func auditSequence(scenario: String) async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let audit = UpgradeAuditRecorder()
        let store = try FileCredentialStore(directory: directory, audit: audit)
        let ada = try Fixtures.passphrase("ada")
        let mark = Self.mark("ada", from: Self.sha256C1)
        let verified = "verified ada passphrase"

        switch scenario {
        case "plain":
            _ = await store.resolveVerifying(ada)
            #expect(await audit.lines == [verified])
        case "report":
            #expect(await store.resolveVerifying(ada, upgrading: .report).upgrade == .needed(mark))
            #expect(await audit.lines == [verified])
        case "upgraded":
            #expect(await store.resolveVerifying(ada, upgrading: try Fixtures.rewrite()).upgrade == .upgraded(mark))
            #expect(await audit.lines == [verified, "upgrade ada pbkdf2-sha256-c1 -> pbkdf2-sha512-c1"])
        case "busy":
            let held = try Fixtures.HeldLock(path: Fixtures.lockPath(directory))
            defer { held.release() }
            #expect(await store.resolveVerifying(ada, upgrading: try Fixtures.rewrite()).upgrade == .busy(mark))
            #expect(await audit.lines == [verified])
        case "failed":
            #expect(chmod(Fixtures.verifiersPath(directory), 0o400) == 0)
            #expect(await store.resolveVerifying(ada, upgrading: try Fixtures.rewrite()).upgrade == .failed(mark, .readOnly))
            #expect(await audit.lines == [verified])
        default:
            _ = await store.resolveVerifying(Passphrase(subjectID: "ada", secret: "not it"), upgrading: try Fixtures.rewrite())
            #expect(await audit.lines == ["unknown - passphrase"])
        }
    }

    @Test("an audit written before upgrades existed compiles unchanged and is told what it was told before")
    func olderAuditIsUnaffected() async throws {
        actor Older: IdentityAudit {
            private(set) var outcomes: [IdentityEvent.Outcome] = []
            func record(_ event: IdentityEvent) async { outcomes.append(event.outcome) }
        }
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let audit = Older()
        let store = try FileCredentialStore(directory: directory, audit: audit)
        let answer = await store.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: try Fixtures.rewrite())
        #expect(answer.upgrade == .upgraded(Self.mark("ada", from: Self.sha256C1)))
        #expect(await audit.outcomes == [.verified])
    }

    @Test("an upgrade restarts the subject's failed-attempt count under a new throttle key, and leaves the old entry behind")
    func upgradeRebindsTheThrottle() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let ada = try Fixtures.passphrase("ada")
        let before = try FileCredentialStore(directory: directory).throttleKey(forPassphraseOf: "ada")
        _ = try await FileCredentialStore(directory: directory).resolveVerifying(ada, upgrading: try Fixtures.rewrite())
        let after = try FileCredentialStore(directory: directory).throttleKey(forPassphraseOf: "ada")
        #expect(before.subjectID == after.subjectID)
        #expect(before != after, "a fresh salt is a new binding")
        #expect(try FileCredentialStore(directory: directory).throttleKey(forPassphraseOf: "lin")
            == FileCredentialStore(directory: directory).throttleKey(forPassphraseOf: "lin"))
    }

    // MARK: - Work done, as a stand-in for time

    @Test("a wrong passphrase, and a right one already current, each cost exactly one derivation and no file access")
    func noExtraWorkWithoutAnUpgrade() async throws {
        let counter = CountingScheme.Counter()
        let current = CountingScheme(base: PBKDF2SHA512C1(), counter: counter)
        let schemes = PassphraseSchemes([PBKDF2SHA256C1()], writing: current)
        let directory = try Fixtures.directory(of: ["current"])
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)
        let store = try FileCredentialStore(directory: directory, schemes: schemes)

        _ = await store.resolveVerifying(Passphrase(subjectID: "current", secret: "not it"), upgrading: try Fixtures.rewrite())
        #expect(counter.value == 1)
        _ = await store.resolveVerifying(try Fixtures.passphrase("current"), upgrading: try Fixtures.rewrite())
        #expect(counter.value == 2)
        _ = await store.resolve(try Fixtures.passphrase("current"))
        #expect(counter.value == 3, "the same as a call that never upgrades")
        #expect(try Fixtures.snapshot(directory) == before)
        #expect(!before.lockExists)
    }

    @Test("an upgrade costs one derivation under the old scheme and one under the new, and a refusal costs one")
    func upgradeCostsOneMoreDerivation() async throws {
        let old = CountingScheme.Counter()
        let new = CountingScheme.Counter()
        let schemes = PassphraseSchemes(
            [CountingScheme(base: PBKDF2SHA256C1(), counter: old)], writing: CountingScheme(base: PBKDF2SHA512C1(), counter: new))
        let directory = try Fixtures.directory(of: ["floor256"])
        defer { AdministrationTestSupport.remove(directory) }
        let store = try FileCredentialStore(directory: directory, schemes: schemes)

        _ = await store.resolveVerifying(Passphrase(subjectID: "floor256", secret: "not it"), upgrading: try Fixtures.rewrite())
        #expect([old.value, new.value] == [1, 0] as [Int])
        _ = await store.resolveVerifying(try Fixtures.passphrase("floor256"), upgrading: .report)
        #expect([old.value, new.value] == [2, 0] as [Int], "reporting derives nothing more")
        let answer = await store.resolveVerifying(try Fixtures.passphrase("floor256"), upgrading: try Fixtures.rewrite())
        #expect(answer.upgrade == .upgraded(Self.mark("floor256", from: Self.sha256C1)))
        #expect([old.value, new.value] == [3, 1] as [Int])
        // Superseded: found before deriving, so a store behind its file doesn't pay for a digest it will throw away.
        _ = await store.resolveVerifying(try Fixtures.passphrase("floor256"), upgrading: try Fixtures.rewrite())
        #expect([old.value, new.value] == [4, 1] as [Int])
    }

    // MARK: - The values

    @Test("a mode draws its salt from the caller's generator, and neither description prints it")
    func modeKeepsItsSaltOutOfDescriptions() {
        var generator = SplitMix64(seed: 104)
        let mode = PassphraseUpgradeMode.rewrite(using: &generator, parameters: "400000")
        let other = PassphraseUpgradeMode.rewrite(using: &generator)
        #expect(mode.writes)
        #expect(mode.salt?.count == 16)
        #expect(mode.salt != other.salt)
        #expect(mode.parameters == "400000")
        #expect(other.parameters == nil)
        #expect(!PassphraseUpgradeMode.report.writes)
        #expect(PassphraseUpgradeMode.report.salt == nil)
        #expect(!mode.isFollowUp)
        #expect(mode.followingUp().isFollowUp)
        #expect(mode.followingUp().salt == mode.salt)
        #expect(String(describing: mode) == "PassphraseUpgradeMode(rewrite)")
        #expect(String(reflecting: mode) == "PassphraseUpgradeMode(rewrite)")
        #expect(String(describing: PassphraseUpgradeMode.report) == "PassphraseUpgradeMode(report)")
    }

    @Test("an outcome describes itself with the subject and the scheme identifiers, and nothing else")
    func outcomeHoldsNoSecret() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let ada = try Fixtures.passphrase("ada")
        let entry = try Fixtures.entry("ada")
        let store = try FileCredentialStore(directory: directory)
        let mode = try Fixtures.rewrite()
        let answer = await store.resolveVerifying(ada, upgrading: mode)

        let text = String(reflecting: answer.upgrade)
        #expect(text.contains("ada") && text.contains(Self.sha256C1) && text.contains(Self.sha512C1))
        let stored = entry.stored.split(separator: "$").map(String.init)
        let written = try Fixtures.upgraded("ada", to: .sha512).split(separator: "$").map(String.init)
        for secret in [ada.secret, stored[2], stored[3], written[2], written[3]] {
            #expect(!text.contains(secret))
        }
    }

    @Test("a rewrite at a named cost writes that cost; one the scheme would refuse or mark is reported, not written")
    func namedParameters() async throws {
        let directory = try Fixtures.directory(of: ["floor256"])
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)
        let passphrase = try Fixtures.passphrase("floor256")
        let store = try FileCredentialStore(directory: directory)

        for refused in ["210000", "100", "m=19456,t=2,p=1", ""] {
            let answer = await store.resolveVerifying(passphrase, upgrading: try Fixtures.rewrite(parameters: refused))
            #expect(answer.upgrade == .failed(Self.mark("floor256", from: Self.sha256C1), .invalidParameters), "\(refused)")
        }
        #expect(try Fixtures.snapshot(directory).bytes == before.bytes)

        let answer = await store.resolveVerifying(passphrase, upgrading: try Fixtures.rewrite(parameters: "400000"))
        #expect(answer.upgrade == .upgraded(Self.mark("floor256", from: Self.sha256C1)))
        let stored = try #require(try Fixtures.storedLines(for: "floor256", in: directory).first)
        #expect(stored.hasPrefix("pbkdf2-sha512-c1$400000$"))
        #expect(try await FileCredentialStore(directory: directory).subject(for: passphrase)?.id == "floor256")
    }

    @Test("a store that doesn't implement upgrading resolves as before and says it is unsupported")
    func defaultIsUnsupported() async throws {
        struct Plain: CredentialStore {
            func resolve(_ credential: any Credential) async -> Resolution {
                (credential as? BearerKey)?.value == "yes" ? .verified(Subject(id: "ada", kind: .person, status: .active)) : .refused(.unknown)
            }
        }
        var generator = SplitMix64(seed: 105)
        let accepted = await Plain().resolveVerifying(BearerKey("yes"), upgrading: .rewrite(using: &generator))
        #expect(accepted.0 == .verified(Subject(id: "ada", kind: .person, status: .active)))
        #expect(accepted.algorithm == nil)
        #expect(accepted.upgrade == .unsupported)
        let refused = await Plain().resolveVerifying(BearerKey("no"), upgrading: .report)
        #expect(refused.0 == .refused(.unknown))
        #expect(refused.upgrade == .unsupported)
    }

    @Test("each scheme names the cost a new digest gets when none is named")
    func defaultParameters() throws {
        #expect(PBKDF2SHA512C1().defaultParameters == "300000")
        #expect(PBKDF2SHA256C1().defaultParameters == "600000")
        #expect(PBKDF2SHA256Legacy().defaultParameters == "600000")
        #expect(Argon2idC1().defaultParameters == "m=19456,t=2,p=1")
        #expect(Argon2idC1().defaultParameters == PassphrasePolicy.owasp.parameters)
        #expect(PepperedScheme(PBKDF2SHA512C1(), pepper: try Fixtures.pepper()).defaultParameters == "300000")
        #expect(PepperedScheme(Argon2idC1(), pepper: try Fixtures.pepper()).defaultParameters == "m=19456,t=2,p=1")
        struct NoPolicy: PassphraseScheme {
            let identifier = "none"
            let canonicalization: PassphraseCanonicalization? = nil
            func isValid(parameters: String) -> Bool { true }
            func derive(_ material: [UInt8], parameters: String, salt: [UInt8]) throws -> [UInt8] { material }
        }
        #expect(NoPolicy().defaultParameters == nil)
    }
}
