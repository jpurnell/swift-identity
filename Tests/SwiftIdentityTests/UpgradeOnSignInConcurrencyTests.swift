import Foundation
import SwiftDeterminism
import Testing
@testable import SwiftIdentity

/// Upgrades racing each other, a reader, an administrator and a second process.
@Suite("Upgrade on sign-in: concurrency")
struct UpgradeOnSignInConcurrencyTests {
    typealias Fixtures = UpgradeFixtures

    /// The single passphrase line a subject must end with: current, and verifying.
    private static func expectOneCurrentDigest(for subject: String, in directory: String) async throws {
        let stored = try Fixtures.storedLines(for: subject, in: directory)
        #expect(stored.count == 1)
        #expect(stored.first?.hasPrefix("pbkdf2-sha512-c1$300000$") == true)
        let store = try FileCredentialStore(directory: directory)
        let answer = await store.resolveVerifying(try Fixtures.passphrase(subject), upgrading: .report)
        #expect(answer.0 == .verified(Subject(id: subject, kind: .person, status: .active)))
        #expect(answer.upgrade == .notNeeded)
    }

    /// Signs a subject in, asking for a rewrite, until the answer is something other than `busy`: what a person
    /// signing in again later amounts to. Bounded; yields between attempts so the lock's holder can finish.
    private static func signInUntilSettled(
        _ subject: String, in directory: String, seed: UInt64
    ) async throws -> PassphraseUpgrade {
        var generator = SplitMix64(seed: seed)
        for _ in 0..<200 {
            let store = try FileCredentialStore(directory: directory)
            let answer = await store.resolveVerifying(try Fixtures.passphrase(subject), upgrading: .rewrite(using: &generator))
            guard case .verified = answer.0 else { throw CocoaError(.userCancelled) }
            if case .busy = answer.upgrade {
                await Task.yield()
                continue
            }
            return answer.upgrade
        }
        throw CocoaError(.fileLocking)
    }

    private static func isBusy(_ upgrade: PassphraseUpgrade) -> Bool {
        if case .busy = upgrade { return true }
        return false
    }

    @Test("concurrent sign-ins for one subject, with a concurrent reader: every one succeeds, exactly one upgrades, one valid current digest")
    func concurrentSignIns() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let ada = try Fixtures.passphrase("ada")
        let lin = try Fixtures.passphrase("lin")
        // Each sign-in on a store of its own, as separate requests against a store that has not reloaded would be.
        let stores = try (0..<6).map { _ in try FileCredentialStore(directory: directory) }
        let linBefore = try Fixtures.storedLines(for: "lin", in: directory)

        let outcomes = await withTaskGroup(of: [PassphraseUpgrade].self) { group in
            for (index, store) in stores.enumerated() {
                group.addTask {
                    // A salt of its own for each sign-in, as separate requests would draw.
                    var generator = SplitMix64(seed: 600 + UInt64(index))
                    let answer = await store.resolveVerifying(ada, upgrading: .rewrite(using: &generator))
                    guard case .verified = answer.0 else { return [] }
                    return [answer.upgrade]
                }
            }
            // A reader opening the files over and over while they change: it must never find a torn file,
            // and whichever line it finds must verify.
            group.addTask {
                for _ in 0..<40 {
                    do {
                        let reader = try FileCredentialStore(directory: directory)
                        guard await reader.subject(for: lin)?.id == "lin" else { return [.failed(.init(subjectID: "reader", from: "", to: ""), .wouldNotLoad)] }
                    } catch {
                        return [.failed(.init(subjectID: "reader", from: "\(error)", to: ""), .wouldNotLoad)]
                    }
                }
                return []
            }
            var collected: [PassphraseUpgrade] = []
            for await outcome in group { collected += outcome }
            return collected
        }

        // The invariant, whatever the scheduling: nobody waited, so each sign-in either took the lock first (one of
        // them), found it held, or found the line already replaced.
        let mark = PassphraseUpgrade.Mark(subjectID: "ada", from: "pbkdf2-sha256-c1", to: "pbkdf2-sha512-c1")
        #expect(outcomes.count == stores.count, "every sign-in succeeded and the reader never failed: \(outcomes)")
        #expect(outcomes.filter { $0 == .upgraded(mark) }.count == 1, "\(outcomes)")
        #expect(outcomes.allSatisfy { $0 == .upgraded(mark) || $0 == .busy(mark) || $0 == .superseded(mark) }, "\(outcomes)")
        try await Self.expectOneCurrentDigest(for: "ada", in: directory)
        #expect(try Fixtures.storedLines(for: "lin", in: directory) == linBefore)
    }

    @Test("concurrent sign-ins for two subjects: neither write loses the other's, and one that found the lock held upgrades at its next sign-in")
    func twoSubjectsAtOnce() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let store = try FileCredentialStore(directory: directory)
        let ada = try Fixtures.passphrase("ada")
        let lin = try Fixtures.passphrase("lin")

        var generator = SplitMix64(seed: 107)
        let adaMode = PassphraseUpgradeMode.rewrite(using: &generator)
        let linMode = PassphraseUpgradeMode.rewrite(using: &generator)
        async let adaAnswer = store.resolveVerifying(ada, upgrading: adaMode)
        async let linAnswer = store.resolveVerifying(lin, upgrading: linMode)
        let adaMark = PassphraseUpgrade.Mark(subjectID: "ada", from: "pbkdf2-sha256-c1", to: "pbkdf2-sha512-c1")
        let linMark = PassphraseUpgrade.Mark(subjectID: "lin", from: "pbkdf2-sha256-c1", to: "pbkdf2-sha512-c1")
        let first = await [adaAnswer.upgrade, linAnswer.upgrade]
        #expect(first[0] == .upgraded(adaMark) || first[0] == .busy(adaMark), "\(first)")
        #expect(first[1] == .upgraded(linMark) || first[1] == .busy(linMark), "\(first)")
        #expect(first.contains { !Self.isBusy($0) }, "the lock was free, so one of them took it: \(first)")

        if Self.isBusy(first[0]) { #expect(try await Self.signInUntilSettled("ada", in: directory, seed: 801) == .upgraded(adaMark)) }
        if Self.isBusy(first[1]) { #expect(try await Self.signInUntilSettled("lin", in: directory, seed: 802) == .upgraded(linMark)) }
        try await Self.expectOneCurrentDigest(for: "ada", in: directory)
        try await Self.expectOneCurrentDigest(for: "lin", in: directory)
        #expect(try Fixtures.lines(directory).contains { $0.hasPrefix("grace bearer ") })
    }

    @Test("an administrator adding keys while sign-ins upgrade, in a directory nothing has locked before, loses nothing on either side")
    func administratorAndUpgradesInterleave() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        #expect(!FileManager.default.fileExists(atPath: Fixtures.lockPath(directory)), "the first writer of all makes the lock")
        let administrator = IdentityDirectory(path: directory)
        let keys = 12

        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask {
                var generator = SplitMix64(seed: 108)
                for _ in 0..<keys { _ = try administrator.addKey(for: "grace", expires: nil, using: &generator) }
            }
            for (index, subject) in ["ada", "lin"].enumerated() {
                group.addTask {
                    let mark = PassphraseUpgrade.Mark(subjectID: subject, from: "pbkdf2-sha256-c1", to: "pbkdf2-sha512-c1")
                    let outcome = try await Self.signInUntilSettled(subject, in: directory, seed: 700 + UInt64(index))
                    #expect(outcome == .upgraded(mark))
                }
            }
            try await group.waitForAll()
        }

        #expect(try Fixtures.lines(directory).filter { $0.hasPrefix("grace bearer ") }.count == keys + 1)
        try await Self.expectOneCurrentDigest(for: "ada", in: directory)
        try await Self.expectOneCurrentDigest(for: "lin", in: directory)
    }

    @Test("a first-ever upgrade and an administrative change started together cannot interleave: whichever holds the lock, the other is kept out")
    func firstUpgradeAndAdministratorExclude() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        #expect(!FileManager.default.fileExists(atPath: Fixtures.lockPath(directory)))
        let impatient = IdentityDirectory(path: directory, minter: BearerKeyMinter(), now: { Date() }, lockTimeout: .milliseconds(50))
        let lockPath = Fixtures.lockPath(directory)

        // The upgrade is stopped between reading the file and replacing it, holding the lock it made. An administrator
        // arriving then is kept out, and has changed nothing.
        var seams = VerifiersUpgrade.Seams()
        seams.beforeReplace = {
            var generator = SplitMix64(seed: 901)
            #expect(throws: AdministrationFailure.files(.unreadable(lockPath))) {
                _ = try impatient.addKey(for: "grace", expires: nil, using: &generator)
            }
        }
        let store = try FileCredentialStore(directory: directory).with(upgradeSeams: seams)
        let answer = await store.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: try Fixtures.rewrite())
        #expect(answer.upgrade == .upgraded(.init(subjectID: "ada", from: "pbkdf2-sha256-c1", to: "pbkdf2-sha512-c1")))
        #expect(try Fixtures.lines(directory).filter { $0.hasPrefix("grace bearer ") }.count == 1)

        // The other way round: while an administrator holds the lock, a sign-in's upgrade finds it busy and writes nothing.
        let second = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(second) }
        let administratorsLock = try Fixtures.HeldLock(path: Fixtures.lockPath(second))
        let before = try Fixtures.verifiers(second)
        let secondStore = try FileCredentialStore(directory: second)
        let during = await secondStore.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: try Fixtures.rewrite())
        #expect(during.upgrade == .busy(.init(subjectID: "ada", from: "pbkdf2-sha256-c1", to: "pbkdf2-sha512-c1")))
        #expect(try Fixtures.verifiers(second) == before)
        administratorsLock.release()

        // Released, both go through, and each keeps the other's change.
        var generator = SplitMix64(seed: 902)
        _ = try IdentityDirectory(path: directory).addKey(for: "grace", expires: nil, using: &generator)
        #expect(try Fixtures.lines(directory).filter { $0.hasPrefix("grace bearer ") }.count == 2)
        try await Self.expectOneCurrentDigest(for: "ada", in: directory)
    }

    @Test("an administrator's change waits for the lock, and is refused, having written nothing, if it can't have it")
    func administratorTakesTheLock() throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.verifiers(directory)
        let held = try Fixtures.HeldLock(path: Fixtures.lockPath(directory))
        let administrator = IdentityDirectory(path: directory, minter: BearerKeyMinter(), now: { Date() }, lockTimeout: .milliseconds(50))
        var generator = SplitMix64(seed: 110)

        #expect(throws: AdministrationFailure.files(.unreadable(Fixtures.lockPath(directory)))) {
            _ = try administrator.addKey(for: "grace", expires: nil, using: &generator)
        }
        #expect(throws: AdministrationFailure.files(.unreadable(Fixtures.lockPath(directory)))) {
            _ = try administrator.issuePassphrase(for: SubjectSpec(id: "ada", kind: .person), using: &generator)
        }
        #expect(throws: AdministrationFailure.files(.unreadable(Fixtures.lockPath(directory)))) {
            try administrator.revoke(subject: "lin")
        }
        #expect(try Fixtures.verifiers(directory) == before)

        held.release()
        _ = try administrator.addKey(for: "grace", expires: nil, using: &generator)
        let listed = try administrator.list()
        #expect(listed.first { $0.id == "grace" }?.keys.count == 2)
        let prefix = try #require(listed.first { $0.id == "grace" }?.keys.first?.digestPrefix)
        try administrator.revokeKey(digestPrefix: prefix)
    }

    @Test("revoking a passphrase line, which is a removal inside a revocation, takes the lock once and not twice")
    func revokingAPassphraseLineDoesNotDeadlock() throws {
        let directory = try Fixtures.directory(of: ["current"], extraSubjects: "grace service active\n")
        defer { AdministrationTestSupport.remove(directory) }
        let administrator = IdentityDirectory(path: directory, minter: BearerKeyMinter(), now: { Date() }, lockTimeout: .milliseconds(200))
        let prefix = try #require(try administrator.list().first { $0.id == "current" }?.keys.first?.digestPrefix)
        try administrator.revokeKey(digestPrefix: prefix)
        #expect(try Fixtures.storedLines(for: "current", in: directory).isEmpty)
    }

    @Test("every administrative change takes the lock, and the first one makes the lock file")
    func administratorMakesTheLockFile() throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let administrator = IdentityDirectory(path: directory)
        var generator = SplitMix64(seed: 111)
        _ = try administrator.addKey(for: "grace", expires: nil, using: &generator)
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory).sorted() == ["subjects", "verifiers", "verifiers.lock"])
        #expect(AdministrationTestSupport.mode(of: Fixtures.lockPath(directory)) == 0o600)
        try administrator.setStatus(.honeypot, of: "lin")
        _ = try administrator.issuePassphrase(for: SubjectSpec(id: "ada", kind: .person), using: &generator)
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory).sorted() == ["subjects", "verifiers", "verifiers.lock"])

        // A directory made from nothing has one from its first subject on.
        let fresh = try AdministrationTestSupport.absentDirectory()
        defer { AdministrationTestSupport.remove((fresh as NSString).deletingLastPathComponent) }
        _ = try IdentityDirectory(path: fresh).create(first: SubjectSpec(id: "ada", kind: .person), using: &generator)
        #expect(try FileManager.default.contentsOfDirectory(atPath: fresh).sorted() == ["subjects", "verifiers", "verifiers.lock"])
    }

    // MARK: - Two processes

    @Test("two processes upgrading one subject at once leave one valid current digest", .enabled(if: UpgradeWorker.canRelaunch))
    func twoProcesses() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let url = URL(fileURLWithPath: directory, isDirectory: true)
        let store = try FileCredentialStore(directory: directory)
        let linBefore = try Fixtures.storedLines(for: "lin", in: directory)

        async let first = UpgradeWorker.launch(directory: directory)
        async let second = UpgradeWorker.launch(directory: directory)
        // A barrier, so the three writers overlap rather than running one after another while the children start.
        try await RaceWorker.waitForReady(directory: url, count: 2)
        try Data().write(to: url.appendingPathComponent(RaceWorker.goMarker))
        let own = try await UpgradeWorker.signIn(store)

        let statuses = try await [first, second]
        #expect(statuses == [0, 0], "a worker process failed to sign in")
        let names = try FileManager.default.contentsOfDirectory(atPath: directory)
        let outcomes = names.filter { $0.hasPrefix("outcome-") }.map { String($0.split(separator: "-")[1]) } + [own]
        // Three writers, none of which waits: exactly one upgrades; each of the others found the lock held or the line gone.
        #expect(outcomes.count == 3)
        #expect(outcomes.filter { $0 == "upgraded" }.count == 1, "\(outcomes)")
        #expect(outcomes.allSatisfy { ["upgraded", "busy", "superseded"].contains($0) }, "\(outcomes)")
        try await Self.expectOneCurrentDigest(for: "ada", in: directory)
        #expect(try Fixtures.storedLines(for: "lin", in: directory) == linBefore)
    }

    /// The other side of ``twoProcesses()``: runs only in a child process the parent launched.
    @Test("worker for the two-process upgrade", .enabled(if: UpgradeWorker.isChild))
    func upgradeWorker() async throws {
        let directory = try #require(ProcessInfo.processInfo.environment[UpgradeWorker.directoryVariable])
        let url = URL(fileURLWithPath: directory, isDirectory: true)
        let store = try FileCredentialStore(directory: directory)
        try Data().write(to: url.appendingPathComponent("ready-\(getpid())"))
        try await RaceWorker.waitFor(url.appendingPathComponent(RaceWorker.goMarker))
        let outcome = try await UpgradeWorker.signIn(store)
        try Data().write(to: url.appendingPathComponent("outcome-\(outcome)-\(getpid())"))
    }
}

/// Launches this test binary again, filtered to ``UpgradeOnSignInConcurrencyTests/upgradeWorker()``,
/// the way ``RaceWorker`` does for the throttle ledger: a real second process, because a lock that
/// excludes within one process can do so for the wrong reasons.
enum UpgradeWorker {
    static let directoryVariable = "SWIFTIDENTITY_UPGRADE_DIRECTORY"

    static var isChild: Bool { ProcessInfo.processInfo.environment[directoryVariable] != nil }

    static var canRelaunch: Bool {
        guard !isChild, !RaceWorker.isChild, let runner = ProcessInfo.processInfo.arguments.first else { return false }
        return FileManager.default.isExecutableFile(atPath: runner)
    }

    static func launch(directory: String) async throws -> Int32 {
        var environment = ProcessInfo.processInfo.environment
        environment[directoryVariable] = directory
        let arguments = RaceWorker.relaunchArguments().dropLast(2) + ["--filter", "upgradeWorker"]
        return try await ProcessRunner.run(
            ProcessInfo.processInfo.arguments[0], arguments: Array(arguments), environment: environment, timeout: .seconds(120))
    }

    /// Signs ada in, asking for a rewrite, and names what happened.
    static func signIn(_ store: FileCredentialStore) async throws -> String {
        // Seeded by the process, so the three writers draw three salts.
        var generator = SplitMix64(seed: UInt64(getpid()))
        let answer = await store.resolveVerifying(try UpgradeFixtures.passphrase("ada"), upgrading: .rewrite(using: &generator))
        guard case .verified = answer.0 else { throw CocoaError(.userCancelled) }
        switch answer.upgrade {
        case .upgraded: return "upgraded"
        case .superseded: return "superseded"
        case .busy: return "busy"
        default: return "other"
        }
    }
}
