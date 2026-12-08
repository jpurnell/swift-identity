import Foundation
import SwiftDeterminism
import Testing
@testable import SwiftIdentity
import SwiftIdentityConformance

/// The conformance suite's upgrade requirements: the stores here pass them, a store that doesn't
/// claim them is unaffected, and a store broken in each specific way fails the requirement that
/// names that way.
@Suite("Conformance: upgrade on sign-in")
struct UpgradeConformanceTests {
    typealias Fixtures = UpgradeFixtures
    typealias Requirement = ConformanceSuite.Requirement

    private static let upgradeRequirements: [Requirement] = [
        .outdatedPassphraseIsReported, .wrongPassphraseUpgradesNothing, .upgradedPassphraseVerifies,
    ]

    private static func verdicts(_ report: ConformanceSuite.Report) -> [Requirement: ConformanceSuite.Verdict] {
        Dictionary(uniqueKeysWithValues: report.results.map { ($0.requirement, $0.verdict) })
    }

    // MARK: - A store in memory, correct unless told otherwise

    /// A passphrase store that upgrades correctly, and one way at a time, doesn't.
    actor MemoryStore: CredentialStore {
        enum Defect: Sendable {
            case none
            /// Writes even when asked only to report.
            case writesWhenReporting
            /// Says an outdated digest needs upgrading even when the passphrase was wrong.
            case reportsOnRefusal
            /// Replaces the digest with one derived from whatever was presented, right or wrong.
            case upgradesFromAWrongPassphrase
            /// Answers `upgraded` and stores nothing.
            case claimsWithoutWriting
            /// Stores a replacement bound to another subject, which the passphrase no longer matches.
            case storesAnUnusableDigest
            /// Refuses a correct passphrase when asked about upgrading.
            case refusesWhenAsked
        }

        private let schemes = PassphraseSchemes.standard
        private let defect: Defect
        private var verifiers: [String: PassphraseVerifier]

        init(_ lines: [String: String], defect: Defect = .none) {
            self.defect = defect
            self.verifiers = lines.compactMapValues { PassphraseVerifier(encoded: $0) }
        }

        func resolve(_ credential: any Credential) async -> Resolution {
            guard let passphrase = credential as? Passphrase, let verifier = verifiers[passphrase.subjectID],
                  verifier.matches(passphrase) else { return .refused(.unknown) }
            return .verified(Subject(id: passphrase.subjectID, kind: .person, status: .active))
        }

        func resolveVerifying(_ credential: any Credential) async -> (Resolution, algorithm: String?) {
            let resolution = await resolve(credential)
            guard case .verified(let subject) = resolution else { return (resolution, algorithm: nil) }
            return (resolution, algorithm: verifiers[subject.id]?.scheme.identifier)
        }

        func resolveVerifying(
            _ credential: any Credential, upgrading mode: PassphraseUpgradeMode
        ) async -> (Resolution, algorithm: String?, upgrade: PassphraseUpgrade) {
            if defect == .refusesWhenAsked { return (.refused(.unknown), nil, .notNeeded) }
            let (resolution, algorithm) = await resolveVerifying(credential)
            guard let passphrase = credential as? Passphrase, let stored = verifiers[passphrase.subjectID],
                  stored.needsUpgrade(to: schemes) else { return (resolution, algorithm, .notNeeded) }
            let mark = PassphraseUpgrade.Mark(
                subjectID: passphrase.subjectID, from: stored.scheme.identifier, to: schemes.writing.identifier)
            guard case .verified = resolution else {
                if defect == .upgradesFromAWrongPassphrase, mode.writes { store(passphrase, mode) }
                return (resolution, algorithm, defect == .reportsOnRefusal ? .needed(mark) : .notNeeded)
            }
            guard mode.writes else {
                if defect == .writesWhenReporting { store(passphrase, PassphraseUpgradeMode(salt: [UInt8](repeating: 9, count: 16), parameters: nil)) }
                return (resolution, algorithm, .needed(mark))
            }
            switch defect {
            case .claimsWithoutWriting: break
            case .storesAnUnusableDigest: store(Passphrase(subjectID: "someone-else", secret: passphrase.secret), mode, as: passphrase.subjectID)
            default: store(passphrase, mode)
            }
            return (resolution, algorithm, .upgraded(mark))
        }

        private func store(_ passphrase: Passphrase, _ mode: PassphraseUpgradeMode, as subject: String? = nil) {
            do {
                verifiers[subject ?? passphrase.subjectID] = try mode.replacement(for: passphrase, under: schemes)
            } catch {
                Issue.record("the in-memory store could not derive a replacement: \(error)")
            }
        }
    }

    /// A memory store holding one outdated passphrase and one current one, and the fixtures that describe it.
    private static func memory(_ defect: MemoryStore.Defect = .none) throws -> (MemoryStore, ConformanceSuite.Fixtures) {
        let store = MemoryStore(
            ["floor256": try Fixtures.entry("floor256").stored, "current": try Fixtures.entry("current").stored], defect: defect)
        var generator = SplitMix64(seed: 41)
        let fixtures = ConformanceSuite.Fixtures(
            capabilities: [.algorithmRecords, .passphraseUpgrade],
            active: .init(id: "current", credential: try Fixtures.passphrase("current"), algorithm: "pbkdf2-sha512-c1"),
            refusals: .init(
                revoked: BearerKey("unused"), honeypot: BearerKey("unused"), expired: BearerKey("unused"),
                unknown: Passphrase(subjectID: "current", secret: "never issued")),
            activeAsAnotherKind: BearerKey(try Fixtures.entry("current").secret),
            passphraseUpgrades: .init(
                outdated: try Fixtures.passphrase("floor256"),
                wrong: Passphrase(subjectID: "floor256", secret: "not the passphrase"),
                writtenAlgorithm: "pbkdf2-sha512-c1", using: &generator))
        return (store, fixtures)
    }

    // MARK: - Stores that pass

    @Test("a correct store passes every upgrade requirement")
    func correctStorePasses() async throws {
        let (store, fixtures) = try Self.memory()
        let report = await ConformanceSuite(store: store, fixtures: fixtures).run()
        let verdicts = Self.verdicts(report)
        for requirement in Self.upgradeRequirements + [.upgradeModeChangesNoAnswer] {
            #expect(verdicts[requirement] == .passed, "\(requirement.rawValue)\n\(report.summary)")
        }
        #expect(report.isConformant, "\(report.summary)")
    }

    @Test("the reloading file store passes them, against a digest 0.14.0 wrote")
    func reloadingStorePasses() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let store = try ReloadingCredentialStore(directory: directory, interval: 3_600)
        let report = await ConformanceSuite(store: store, fixtures: try Self.fileFixtures(reopen: nil)).run()
        let verdicts = Self.verdicts(report)
        for requirement in Self.upgradeRequirements + [.upgradeModeChangesNoAnswer] {
            #expect(verdicts[requirement] == .passed, "\(requirement.rawValue)\n\(report.summary)")
        }
        #expect(report.isConformant, "\(report.summary)")
        #expect(try Fixtures.storedLines(for: "ada", in: directory).first?.hasPrefix("pbkdf2-sha512-c1$300000$") == true)
    }

    @Test("the file store that reads once passes them when the suite is given a way to open it again")
    func fileStorePassesReopened() async throws {
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }
        let store = try FileCredentialStore(directory: directory)
        let reopen: @Sendable () async -> any CredentialStore = {
            do {
                return try FileCredentialStore(directory: directory)
            } catch {
                Issue.record("the upgraded files did not load: \(error)")
                return store
            }
        }
        let report = await ConformanceSuite(store: store, fixtures: try Self.fileFixtures(reopen: reopen)).run()
        #expect(report.isConformant, "\(report.summary)")
        #expect(Self.verdicts(report)[.upgradedPassphraseVerifies] == .passed)

        // Without one, its own view is behind the file it wrote, and the suite says so.
        let second = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(second) }
        let behind = await ConformanceSuite(
            store: try FileCredentialStore(directory: second), fixtures: try Self.fileFixtures(reopen: nil)).run()
        #expect(Self.verdicts(behind)[.upgradedPassphraseVerifies] == .failed)
    }

    private static func fileFixtures(reopen: (@Sendable () async -> any CredentialStore)?) throws -> ConformanceSuite.Fixtures {
        var generator = SplitMix64(seed: 42)
        return ConformanceSuite.Fixtures(
            capabilities: [.algorithmRecords, .passphraseUpgrade],
            active: .init(id: "lin", credential: try Fixtures.passphrase("lin"), algorithm: "pbkdf2-sha256-c1"),
            refusals: .init(
                revoked: BearerKey("unused"), honeypot: BearerKey("unused"), expired: BearerKey("unused"),
                unknown: Passphrase(subjectID: "lin", secret: "never issued")),
            activeAsAnotherKind: BearerKey(try Fixtures.entry("lin").secret),
            passphraseUpgrades: .init(
                outdated: try Fixtures.passphrase("ada"), wrong: Passphrase(subjectID: "ada", secret: "not the passphrase"),
                writtenAlgorithm: "pbkdf2-sha512-c1", reopen: reopen, using: &generator))
    }

    // MARK: - Stores that don't claim it

    @Test("a store that doesn't claim upgrading is judged as before: three requirements not claimed, and still conformant")
    func unclaimedIsUnaffected() async throws {
        let (store, claimed) = try Self.memory()
        let fixtures = ConformanceSuite.Fixtures(
            capabilities: [.algorithmRecords], active: claimed.active, refusals: claimed.refusals,
            activeAsAnotherKind: claimed.activeAsAnotherKind)
        let report = await ConformanceSuite(store: store, fixtures: fixtures).run()
        let verdicts = Self.verdicts(report)
        for requirement in Self.upgradeRequirements { #expect(verdicts[requirement] == .notClaimed) }
        #expect(verdicts[.upgradeModeChangesNoAnswer] == .passed)
        #expect(report.isConformant, "\(report.summary)")
        #expect(!ConformanceSuite.Capabilities.all.contains(.passphraseUpgrade), "a store that passed before passes unchanged")
    }

    @Test("claiming upgrades without the fixture that tests them is inconclusive, never a pass")
    func claimedWithoutFixture() async throws {
        let (store, claimed) = try Self.memory()
        let fixtures = ConformanceSuite.Fixtures(
            capabilities: [.algorithmRecords, .passphraseUpgrade], active: claimed.active, refusals: claimed.refusals,
            activeAsAnotherKind: claimed.activeAsAnotherKind)
        let report = await ConformanceSuite(store: store, fixtures: fixtures).run()
        for requirement in Self.upgradeRequirements { #expect(Self.verdicts(report)[requirement] == .inconclusive) }
        #expect(!report.isConformant)
    }

    @Test("a fixture passphrase that isn't outdated can't show anything, and the suite says so")
    func fixtureNotOutdated() async throws {
        let (store, claimed) = try Self.memory()
        var generator = SplitMix64(seed: 43)
        let fixtures = ConformanceSuite.Fixtures(
            capabilities: [.algorithmRecords, .passphraseUpgrade], active: claimed.active, refusals: claimed.refusals,
            activeAsAnotherKind: claimed.activeAsAnotherKind,
            passphraseUpgrades: .init(
                outdated: try Fixtures.passphrase("current"), wrong: Passphrase(subjectID: "current", secret: "no"),
                writtenAlgorithm: "pbkdf2-sha512-c1", using: &generator))
        let report = await ConformanceSuite(store: store, fixtures: fixtures).run()
        #expect(Self.verdicts(report)[.outdatedPassphraseIsReported] == .failed)
        #expect(Self.verdicts(report)[.wrongPassphraseUpgradesNothing] == .inconclusive)
        #expect(Self.verdicts(report)[.upgradedPassphraseVerifies] == .inconclusive)
    }

    // MARK: - Mutants the suite must catch

    @Test(
        "each broken store fails the requirement that names its defect",
        arguments: [
            (MemoryStore.Defect.writesWhenReporting, Requirement.outdatedPassphraseIsReported),
            (.reportsOnRefusal, .wrongPassphraseUpgradesNothing),
            (.upgradesFromAWrongPassphrase, .wrongPassphraseUpgradesNothing),
            (.claimsWithoutWriting, .upgradedPassphraseVerifies),
            (.storesAnUnusableDigest, .upgradedPassphraseVerifies),
            (.refusesWhenAsked, .upgradeModeChangesNoAnswer),
        ])
    func mutantIsCaught(defect: MemoryStore.Defect, requirement: Requirement) async throws {
        let (store, fixtures) = try Self.memory(defect)
        let report = await ConformanceSuite(store: store, fixtures: fixtures).run()
        #expect(Self.verdicts(report)[requirement] == .failed, "\(report.summary)")
        #expect(!report.isConformant)
    }

    @Test("the reference store, which doesn't upgrade, answers `unsupported` and stays conformant")
    func referenceStoreIsUnsupported() async throws {
        let ada = Subject(id: "ada", kind: .person, status: .active)
        let store = ReferenceCredentialStore(subjects: [ada], credentials: [(BearerKey("active-secret"), "ada", nil)], throttle: nil)
        var generator = SplitMix64(seed: 101)
        let answer = await store.resolveVerifying(BearerKey("active-secret"), upgrading: .rewrite(using: &generator))
        #expect(answer.0 == .verified(ada))
        #expect(answer.algorithm == ReferenceCredentialStore.algorithm)
        #expect(answer.upgrade == .unsupported)
    }
}
