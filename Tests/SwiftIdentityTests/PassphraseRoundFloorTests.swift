import Foundation
import SwiftDeterminism
import Testing
@testable import SwiftIdentity

/// Two floors, not one: what may be written, and what may still be read.
///
/// The write floor is OWASP's figure for the hash, so nothing new is stored below it. The decode
/// floor is lower and never rises with it, so a digest written before the write floor moved still
/// verifies; it is marked for upgrade instead of refused.
///
/// The stored digests below were computed outside this package, with Python's
/// `hashlib.pbkdf2_hmac(<hash>, b"ada|correct horse battery staple", bytes(range(16)), <rounds>)`
/// (CPython 3, OpenSSL 4.1.0). The SHA-512 ones were reproduced with `openssl kdf … PBKDF2`.
@Suite("Passphrase round floors")
struct PassphraseRoundFloorTests {

    static let ada = Passphrase(subjectID: "ada", secret: "correct horse battery staple")
    static let salt: [UInt8] = Array(0..<16)

    /// `hashlib.pbkdf2_hmac("sha256", …, 210000)`.
    static let sha256At210000 = "3991180f83bd5e655f8f46393481603cc61fcb41cb1760f4e35dfc99beb3a64d"
    /// `hashlib.pbkdf2_hmac("sha256", …, 600000)`.
    static let sha256At600000 = "3ae64d22a64eeff919eda5026ff16769cfa79edcf676281d59af743cc423243b"

    static let sha256Only = PassphraseSchemes([PBKDF2SHA256Legacy()], writing: PBKDF2SHA256C1())
    static let sha512Only = PassphraseSchemes([], writing: PBKDF2SHA512C1())

    static func stored(_ scheme: String, rounds: Int, hex: String) throws -> String {
        let digest = try #require(VectorFiles.bytes(hex: hex))
        return "\(scheme)$\(rounds)$\(Base64URL.encode(salt))$\(Base64URL.encode(digest))"
    }

    // MARK: - The figures

    @Test("P14b: pbkdf2-sha256-c1 writes at OWASP's 600,000 or above, and still reads from 210,000")
    func sha256Figures() throws {
        let policy = try #require(PBKDF2SHA256C1().roundPolicy)
        #expect(policy == .pbkdf2SHA256)
        #expect(policy.writeFloor == 600_000)
        #expect(policy.decodeFloor == 210_000)
        #expect(policy.defaultRounds == 600_000)
        #expect(PBKDF2SHA256Legacy().roundPolicy == .pbkdf2SHA256)
    }

    @Test("P14b: pbkdf2-sha512-c1 writes at OWASP's 220,000 or above, defaults above that, and reads from 210,000")
    func sha512Figures() throws {
        let policy = try #require(PBKDF2SHA512C1().roundPolicy)
        #expect(policy == .pbkdf2SHA512)
        #expect(policy.writeFloor == 220_000)
        #expect(policy.decodeFloor == 210_000)
        #expect(policy.defaultRounds == 300_000)
        #expect(policy.defaultRounds >= policy.writeFloor)
    }

    @Test("a scheme that names no round policy has none, and Argon2id's cost isn't a round count")
    func schemesWithoutRounds() {
        #expect(PassphraseSchemeTests.Reversed().roundPolicy == nil)
        #expect(Argon2idC1().roundPolicy == nil)
    }

    // MARK: - Writing

    @Test("P14b: SHA-256 is not written one round below its write floor, by round count or by parameters")
    func sha256IsNotWrittenBelowItsFloor() {
        var generator = SplitMix64(seed: 1)
        let refusal = PassphraseVerifier.Failure.roundsBelowFloor(requested: 599_999, floor: 600_000)
        #expect(throws: refusal) {
            try PassphraseVerifier(for: Self.ada, using: &generator, rounds: 599_999, scheme: PBKDF2SHA256C1())
        }
        #expect(throws: refusal) {
            try PassphraseVerifier(for: Self.ada, using: &generator, parameters: "599999", schemes: Self.sha256Only)
        }
        #expect(throws: refusal) {
            try PassphraseVerifier(for: Self.ada, scheme: PBKDF2SHA256C1(), parameters: "599999", salt: Self.salt)
        }
        // What used to be the only floor is refused the same way: it reads, it doesn't write.
        #expect(throws: PassphraseVerifier.Failure.roundsBelowFloor(requested: 210_000, floor: 600_000)) {
            try PassphraseVerifier(for: Self.ada, using: &generator, rounds: 210_000, scheme: PBKDF2SHA256C1())
        }
    }

    @Test("and is written at the floor exactly, to another implementation's digest")
    func sha256IsWrittenAtItsFloor() throws {
        let verifier = try PassphraseVerifier(
            for: Self.ada, scheme: PBKDF2SHA256C1(), parameters: "600000", salt: Self.salt
        )
        #expect(verifier.digest.map(Hex.byte).joined() == Self.sha256At600000)
        #expect(!verifier.needsUpgrade(to: Self.sha256Only))
    }

    @Test("the legacy scheme has the same write floor, where a deployment still writes it")
    func legacyHasTheSameWriteFloor() {
        var generator = SplitMix64(seed: 2)
        #expect(throws: PassphraseVerifier.Failure.roundsBelowFloor(requested: 599_999, floor: 600_000)) {
            try PassphraseVerifier(for: Self.ada, using: &generator, rounds: 599_999, scheme: PBKDF2SHA256Legacy())
        }
    }

    @Test("P14b: SHA-512 is not written one round below its write floor, and is written at it")
    func sha512WriteFloor() throws {
        var generator = SplitMix64(seed: 3)
        let refusal = PassphraseVerifier.Failure.roundsBelowFloor(requested: 219_999, floor: 220_000)
        #expect(throws: refusal) {
            try PassphraseVerifier(for: Self.ada, using: &generator, rounds: 219_999, scheme: PBKDF2SHA512C1())
        }
        #expect(throws: refusal) {
            try PassphraseVerifier(for: Self.ada, using: &generator, parameters: "219999", schemes: Self.sha512Only)
        }
        let atFloor = try PassphraseVerifier(
            for: Self.ada, scheme: PBKDF2SHA512C1(), parameters: "220000", salt: Self.salt
        )
        #expect(atFloor.digest.map(Hex.byte).joined() == PBKDF2SHA512C1Tests.at220000)
        #expect(!atFloor.needsUpgrade(to: Self.sha512Only))
    }

    @Test("with no round count given, a verifier is written at its own scheme's default")
    func theDefaultIsTheSchemes() throws {
        var generator = SplitMix64(seed: 4)
        let sha256 = try PassphraseVerifier(for: Self.ada, using: &generator, scheme: PBKDF2SHA256C1())
        #expect(sha256.rounds == 600_000)
        let sha512 = try PassphraseVerifier(for: Self.ada, using: &generator, scheme: PBKDF2SHA512C1())
        #expect(sha512.rounds == 300_000)
        #expect(sha512.matches(Self.ada))
    }

    @Test("a round count can't be defaulted for a scheme whose cost isn't one")
    func noDefaultWithoutARoundPolicy() {
        var generator = SplitMix64(seed: 5)
        #expect(throws: PassphraseVerifier.Failure.invalidParameters) {
            try PassphraseVerifier(for: Self.ada, using: &generator, scheme: Argon2idC1())
        }
    }

    @Test("parameters that aren't a round count are invalid, not below a floor")
    func nonNumericParametersAreInvalid() {
        var generator = SplitMix64(seed: 6)
        #expect(throws: PassphraseVerifier.Failure.invalidParameters) {
            try PassphraseVerifier(for: Self.ada, using: &generator, parameters: "many", schemes: Self.sha512Only)
        }
        #expect(throws: PassphraseVerifier.Failure.invalidParameters) {
            try PassphraseVerifier(for: Self.ada, using: &generator, parameters: "0600000", schemes: Self.sha256Only)
        }
    }

    @Test("a peppered scheme keeps its base's floors: a pepper doesn't make a cheap digest writable")
    func aPepperKeepsTheFloors() throws {
        let pepper = try Pepper(data: Data(repeating: 7, count: 32))
        let peppered = PepperedScheme(PBKDF2SHA512C1(), pepper: pepper)
        #expect(peppered.roundPolicy == .pbkdf2SHA512)
        var generator = SplitMix64(seed: 7)
        #expect(throws: PassphraseVerifier.Failure.roundsBelowFloor(requested: 210_000, floor: 220_000)) {
            try PassphraseVerifier(for: Self.ada, using: &generator, rounds: 210_000, scheme: peppered)
        }
        let written = try PassphraseVerifier(for: Self.ada, using: &generator, rounds: 220_000, scheme: peppered)
        #expect(written.digest.count == 32, "the pepper's HMAC-SHA-256 is what's stored")
        #expect(written.matches(Self.ada))
    }

    // MARK: - Reading

    @Test("P14b: a SHA-256 digest stored at 210,000 still verifies, and is marked for upgrade")
    func anOldSHA256DigestVerifiesAndIsMarked() throws {
        let verifier = try #require(PassphraseVerifier(
            encoded: Self.stored("pbkdf2-sha256-c1", rounds: 210_000, hex: Self.sha256At210000),
            schemes: Self.sha256Only
        ))
        #expect(verifier.matches(Self.ada))
        #expect(!verifier.matches(Passphrase(subjectID: "ada", secret: "wrong")))
        // Marked even where SHA-256 is what's written, so the scheme can't be the reason.
        #expect(verifier.needsUpgrade(to: Self.sha256Only))
        #expect(verifier.needsUpgrade(to: .standard))
    }

    @Test("P14b: the mark is drawn at the write floor: one round below is marked, the floor is not")
    func theMarkIsAtTheWriteFloor() throws {
        // Decoded, never matched: the digests are placeholders, and the answer doesn't need them.
        func decoded(_ scheme: String, _ rounds: Int, _ schemes: PassphraseSchemes) throws -> PassphraseVerifier {
            try #require(PassphraseVerifier(
                encoded: "\(scheme)$\(rounds)$c2FsdA$ZGlnZXN0", schemes: schemes
            ))
        }
        #expect(try decoded("pbkdf2-sha256-c1", 599_999, Self.sha256Only).needsUpgrade(to: Self.sha256Only))
        #expect(try !decoded("pbkdf2-sha256-c1", 600_000, Self.sha256Only).needsUpgrade(to: Self.sha256Only))
        #expect(try decoded("pbkdf2-sha512-c1", 219_999, Self.sha512Only).needsUpgrade(to: Self.sha512Only))
        #expect(try !decoded("pbkdf2-sha512-c1", 220_000, Self.sha512Only).needsUpgrade(to: Self.sha512Only))
        #expect(PBKDF2SHA256C1().isBelowCurrentCost("not a number"))
        #expect(PBKDF2SHA512C1().isBelowCurrentCost("not a number"))
    }

    @Test("P14b: a SHA-512 digest stored between its two floors verifies, and is marked for upgrade")
    func aSHA512DigestBetweenTheFloors() throws {
        let verifier = try #require(PassphraseVerifier(
            encoded: Self.stored("pbkdf2-sha512-c1", rounds: 210_000, hex: PBKDF2SHA512C1Tests.at210000),
            schemes: Self.sha512Only
        ))
        #expect(verifier.matches(Self.ada))
        #expect(verifier.needsUpgrade(to: Self.sha512Only))
    }

    @Test("below the decode floor nothing decodes, so a stored value can't choose a trivial cost")
    func belowTheDecodeFloorNothingDecodes() {
        #expect(PassphraseVerifier(encoded: "pbkdf2-sha256-c1$209999$c2FsdA$ZGlnZXN0", schemes: Self.sha256Only) == nil)
        #expect(PassphraseVerifier(encoded: "pbkdf2-sha256$209999$c2FsdA$ZGlnZXN0", schemes: Self.sha256Only) == nil)
        #expect(PassphraseVerifier(encoded: "pbkdf2-sha512-c1$209999$c2FsdA$ZGlnZXN0", schemes: Self.sha512Only) == nil)
        // And at it, the value decodes to exactly what was stored.
        let sha256 = PassphraseVerifier(encoded: "pbkdf2-sha256-c1$210000$c2FsdA$ZGlnZXN0", schemes: Self.sha256Only)
        let sha512 = PassphraseVerifier(encoded: "pbkdf2-sha512-c1$210000$c2FsdA$ZGlnZXN0", schemes: Self.sha512Only)
        #expect(sha256?.rounds == 210_000)
        #expect(sha256?.encoded == "pbkdf2-sha256-c1$210000$c2FsdA$ZGlnZXN0")
        #expect(sha512?.rounds == 210_000)
        #expect(sha512?.encoded == "pbkdf2-sha512-c1$210000$c2FsdA$ZGlnZXN0")
    }

    // MARK: - Issuing

    @Test("the floor a caller is told about is the one for what the standard schemes write")
    func theVerifiersWriteFloor() throws {
        let policy = try #require(PassphraseSchemes.standard.writing.roundPolicy)
        #expect(PassphraseVerifier.writeRoundFloor == policy.writeFloor)
        #expect(PassphraseVerifier.defaultRounds == policy.defaultRounds)
        #expect(PassphraseVerifier.roundFloor == policy.decodeFloor)
    }
}
