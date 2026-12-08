import Foundation
import Testing
@testable import SwiftIdentity

/// The target of an upgrade is whatever the host's policy writes: a pepper if it writes one, and
/// Argon2id only if it chose Argon2id. Stored values and expected lines come from `Fixtures/`.
@Suite("Upgrade on sign-in: peppers and Argon2id")
struct UpgradeOnSignInSchemeTests {
    typealias Fixtures = UpgradeFixtures

    private static func upgrade(
        _ subject: String, in directory: String, schemes: PassphraseSchemes, parameters: String? = nil
    ) async throws -> (Resolution, algorithm: String?, upgrade: PassphraseUpgrade) {
        let store = try FileCredentialStore(directory: directory, schemes: schemes)
        return await store.resolveVerifying(
            try Fixtures.passphrase(subject), upgrading: try Fixtures.rewrite(parameters: parameters))
    }

    private static func verified(_ subject: String) -> Resolution {
        .verified(Subject(id: subject, kind: .person, status: .active))
    }

    // MARK: - Peppers

    @Test("an unpeppered digest upgrades to the pepper the policy writes")
    func pepperIsAdded() async throws {
        let pepper = try Fixtures.pepper()
        let writing = PepperedScheme(PBKDF2SHA512C1(), pepper: pepper)
        let schemes = PassphraseSchemes([PBKDF2SHA256Legacy(), PBKDF2SHA256C1(), PBKDF2SHA512C1()], writing: writing)
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }

        let answer = try await Self.upgrade("ada", in: directory, schemes: schemes)
        #expect(answer.0 == Self.verified("ada"))
        #expect(answer.upgrade == .upgraded(.init(subjectID: "ada", from: "pbkdf2-sha256-c1", to: writing.identifier)))
        #expect(try Fixtures.storedLines(for: "ada", in: directory) == [try Fixtures.upgraded("ada", to: .sha512Peppered)])

        let again = try FileCredentialStore(directory: directory, schemes: schemes)
        let second = await again.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: .report)
        #expect(second.0 == Self.verified("ada"))
        #expect(second.algorithm == writing.identifier)
        #expect(second.upgrade == .notNeeded)
    }

    @Test("a digest under the pepper on an older base scheme upgrades under the same pepper")
    func samePepperNewBase() async throws {
        let pepper = try Fixtures.pepper()
        let older = PepperedScheme(PBKDF2SHA256C1(), pepper: pepper)
        let writing = PepperedScheme(PBKDF2SHA512C1(), pepper: pepper)
        let schemes = PassphraseSchemes([older], writing: writing)
        let directory = try Fixtures.directory(of: ["peppered"])
        defer { AdministrationTestSupport.remove(directory) }
        #expect(try Fixtures.entry("peppered").stored.hasPrefix(older.identifier + "$600000$"))

        let answer = try await Self.upgrade("peppered", in: directory, schemes: schemes)
        #expect(answer.0 == Self.verified("peppered"))
        #expect(answer.algorithm == older.identifier)
        #expect(answer.upgrade == .upgraded(.init(subjectID: "peppered", from: older.identifier, to: writing.identifier)))
        #expect(try Fixtures.storedLines(for: "peppered", in: directory) == [try Fixtures.upgraded("peppered", to: .sha512Peppered)])
        #expect(try await FileCredentialStore(directory: directory, schemes: schemes).subject(for: try Fixtures.passphrase("peppered"))?.id == "peppered")
    }

    @Test("a peppered digest already under what the policy writes is left alone")
    func currentPepperedDigestIsNotRewritten() async throws {
        let retired = try Fixtures.retiredPepper()
        let writing = PepperedScheme(PBKDF2SHA512C1(), pepper: retired)
        let schemes = PassphraseSchemes([], writing: writing)
        let directory = try Fixtures.directory(of: ["retired"])
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)

        let answer = try await Self.upgrade("retired", in: directory, schemes: schemes)
        #expect(answer.0 == Self.verified("retired"))
        #expect(answer.upgrade == .notNeeded)
        #expect(try Fixtures.snapshot(directory) == before)
    }

    @Test("during a rotation, a digest under the retired pepper upgrades to the new one while both are listed")
    func retiredPepperStillListed() async throws {
        let retired = PepperedScheme(PBKDF2SHA512C1(), pepper: try Fixtures.retiredPepper())
        let writing = PepperedScheme(PBKDF2SHA512C1(), pepper: try Fixtures.pepper())
        let schemes = PassphraseSchemes([retired, writing], writing: writing)
        let directory = try Fixtures.directory(of: ["retired"])
        defer { AdministrationTestSupport.remove(directory) }

        let answer = try await Self.upgrade("retired", in: directory, schemes: schemes)
        #expect(answer.0 == Self.verified("retired"))
        #expect(answer.upgrade == .upgraded(.init(subjectID: "retired", from: retired.identifier, to: writing.identifier)))
        #expect(try Fixtures.storedLines(for: "retired", in: directory) == [try Fixtures.upgraded("retired", to: .sha512Peppered)])

        // Once every digest has moved, the retired pepper can come off the list and the file still loads.
        let afterRotation = PassphraseSchemes([], writing: writing)
        #expect(try await FileCredentialStore(directory: directory, schemes: afterRotation).subject(for: try Fixtures.passphrase("retired"))?.id == "retired")
    }

    @Test("a digest under a pepper that is no longer listed fails closed at startup, as before: there is nothing to upgrade from")
    func retiredPepperUnlisted() throws {
        let writing = PepperedScheme(PBKDF2SHA512C1(), pepper: try Fixtures.pepper())
        let directory = try Fixtures.directory(of: ["retired"])
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)

        #expect(throws: FileCredentialStore.Failure.malformedPassphraseVerifier(line: 2)) {
            _ = try FileCredentialStore(directory: directory, schemes: PassphraseSchemes([PBKDF2SHA512C1()], writing: writing))
        }
        #expect(try Fixtures.snapshot(directory) == before)
    }

    // MARK: - Argon2id

    @Test("under the opt-in Argon2id profile, a PBKDF2 digest upgrades to Argon2id at the profile's cost")
    func pbkdf2BecomesArgon2idOnlyUnderItsProfile() async throws {
        let policy = PassphrasePolicy.owasp
        let directory = try Fixtures.copyOf014()
        defer { AdministrationTestSupport.remove(directory) }

        let answer = try await Self.upgrade("ada", in: directory, schemes: policy.schemes, parameters: policy.parameters)
        #expect(answer.0 == Self.verified("ada"))
        #expect(answer.upgrade == .upgraded(.init(subjectID: "ada", from: "pbkdf2-sha256-c1", to: "argon2id-c1")))
        #expect(try Fixtures.storedLines(for: "ada", in: directory) == [try Fixtures.upgraded("ada", to: .argon2id)])

        // The scheme's own default is the profile's cost, so naming none writes the same line.
        let lin = try await Self.upgrade("lin", in: directory, schemes: policy.schemes)
        #expect(lin.upgrade == .upgraded(.init(subjectID: "lin", from: "pbkdf2-sha256-c1", to: "argon2id-c1")))
        #expect(try Fixtures.storedLines(for: "lin", in: directory) == [try Fixtures.upgraded("lin", to: .argon2id)])

        let again = try FileCredentialStore(directory: directory, schemes: policy.schemes)
        let second = await again.resolveVerifying(try Fixtures.passphrase("ada"), upgrading: .report)
        #expect(second.0 == Self.verified("ada"))
        #expect(second.algorithm == "argon2id-c1")
        #expect(second.upgrade == .notNeeded)
    }

    @Test("an Argon2id digest at the profile's cost is not rewritten under that profile")
    func currentArgon2idIsNotRewritten() async throws {
        let directory = try Fixtures.directory(of: ["argon"])
        defer { AdministrationTestSupport.remove(directory) }
        let before = try Fixtures.snapshot(directory)

        let answer = try await Self.upgrade("argon", in: directory, schemes: PassphrasePolicy.owasp.schemes)
        #expect(answer.0 == Self.verified("argon"))
        #expect(answer.algorithm == "argon2id-c1")
        #expect(answer.upgrade == .notNeeded)
        #expect(try Fixtures.snapshot(directory) == before)
    }

    @Test("under the standard schemes nothing becomes Argon2id, and a PBKDF2-HMAC-SHA512 digest is not moved")
    func standardSchemesNeverWriteArgon2id() async throws {
        let directory = try Fixtures.directory(of: ["current", "floor256"])
        defer { AdministrationTestSupport.remove(directory) }

        let current = try await Self.upgrade("current", in: directory, schemes: .standard)
        #expect(current.upgrade == .notNeeded)
        let older = try await Self.upgrade("floor256", in: directory, schemes: PassphrasePolicy.nist80063B4.schemes)
        #expect(older.upgrade == .upgraded(.init(subjectID: "floor256", from: "pbkdf2-sha256-c1", to: "pbkdf2-sha512-c1")))
        #expect(try Fixtures.lines(directory).allSatisfy { !$0.contains("argon2id") })
    }

    @Test("an Argon2id digest moves to PBKDF2 only when the host's own schemes list Argon2id and write PBKDF2")
    func argon2idBecomesPBKDF2OnlyWhenThePolicyWritesIt() async throws {
        let directory = try Fixtures.directory(of: ["argon"])
        defer { AdministrationTestSupport.remove(directory) }

        // The standard schemes don't accept Argon2id at all: the file is refused, not converted.
        #expect(throws: FileCredentialStore.Failure.malformedPassphraseVerifier(line: 2)) {
            _ = try FileCredentialStore(directory: directory)
        }

        let leaving = PassphraseSchemes([Argon2idC1()], writing: PBKDF2SHA512C1())
        let answer = try await Self.upgrade("argon", in: directory, schemes: leaving)
        #expect(answer.0 == Self.verified("argon"))
        #expect(answer.algorithm == "argon2id-c1")
        #expect(answer.upgrade == .upgraded(.init(subjectID: "argon", from: "argon2id-c1", to: "pbkdf2-sha512-c1")))
        #expect(try Fixtures.storedLines(for: "argon", in: directory) == [try Fixtures.upgraded("argon", to: .sha512)])
    }
}
