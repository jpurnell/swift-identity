import SwiftDeterminism
import Testing
@testable import SwiftIdentity

/// `pbkdf2-sha512-c1`: PBKDF2-HMAC-SHA512 over the canonical secret.
///
/// Every expected digest here was computed outside this package, with Python's
/// `hashlib.pbkdf2_hmac("sha512", b"ada|correct horse battery staple", bytes(range(16)), <rounds>)`
/// (CPython 3, OpenSSL 4.1.0), and each was reproduced with
/// `openssl kdf -keylen 64 -kdfopt digest:SHA2-512 -kdfopt pass:'ada|correct horse battery staple'
/// -kdfopt hexsalt:000102030405060708090a0b0c0d0e0f -kdfopt iter:<rounds> PBKDF2`. None was
/// produced by the code under test.
@Suite("PBKDF2SHA512C1")
struct PBKDF2SHA512C1Tests {

    static let ada = Passphrase(subjectID: "ada", secret: "correct horse battery staple")
    static let salt: [UInt8] = Array(0..<16)

    /// `hashlib.pbkdf2_hmac("sha512", …, 210000)`.
    static let at210000 = "55acf2d4afb3ac431db38ba7fa83da51e0643cb9919664e9d996c0d0cf9c9bd1"
        + "f24f5d78a19d1a62a9e4fdf0b8a3611afabcc5f712602db51605835eb76d5289"
    /// `hashlib.pbkdf2_hmac("sha512", …, 220000)`.
    static let at220000 = "d892d75e1af0771b839a310b14ddb5c6881be6f8626a51eeaea9874f288140b1"
        + "10360b636643dce4a2bf876750e60aef887c855d8688127b1325897fec1c284c"
    /// `hashlib.pbkdf2_hmac("sha512", …, 300000)`.
    static let at300000 = "a36bde2a6725da3a2e6ba9ebd50fad5db13e57500dc2c373476c3f3f87d7fe02"
        + "93b6bad81a825970ad20cadb8cb94b463c0b660a47ab0ec1dbc569bcce18280b"

    /// A set that accepts the scheme and writes it, whatever the standard set does.
    static let schemes = PassphraseSchemes([PBKDF2SHA512C1()], writing: PBKDF2SHA512C1())

    /// The stored form of an externally computed digest.
    static func stored(rounds: Int, hex: String) throws -> String {
        let digest = try #require(VectorFiles.bytes(hex: hex))
        return "pbkdf2-sha512-c1$\(rounds)$\(Base64URL.encode(salt))$\(Base64URL.encode(digest))"
    }

    @Test("it is named pbkdf2-sha512-c1 and canonicalizes like every c1 scheme")
    func identity() {
        #expect(PBKDF2SHA512C1().identifier == "pbkdf2-sha512-c1")
        #expect(PBKDF2SHA512C1().canonicalization == .c1)
    }

    @Test("P14b: it derives PBKDF2-HMAC-SHA512's own 64 bytes: known answers from outside the package",
          arguments: [(220_000, at220000), (300_000, at300000)])
    func knownAnswers(rounds: Int, expected: String) throws {
        let derived = try PBKDF2SHA512C1().derive(
            Array("ada|correct horse battery staple".utf8), parameters: "\(rounds)", salt: Self.salt
        )
        #expect(derived.count == 64)
        #expect(derived.map(Hex.byte).joined() == expected)
    }

    @Test("a digest another implementation stored verifies here, and only for its own passphrase")
    func anExternallyStoredDigestVerifies() throws {
        let verifier = try #require(
            PassphraseVerifier(encoded: Self.stored(rounds: 220_000, hex: Self.at220000), schemes: Self.schemes)
        )
        #expect(verifier.scheme.identifier == "pbkdf2-sha512-c1")
        #expect(verifier.digest.count == 64)
        #expect(verifier.matches(Self.ada))
        #expect(!verifier.matches(Passphrase(subjectID: "ada", secret: "correct horse battery stapler")))
        #expect(!verifier.matches(Passphrase(subjectID: "grace", secret: Self.ada.secret)))
    }

    @Test("it is not SHA-256 under another name: the same inputs give a different, longer digest")
    func itIsNotSHA256() throws {
        let material = Array("ada|correct horse battery staple".utf8)
        let sha512 = try PBKDF2SHA512C1().derive(material, parameters: "220000", salt: Self.salt)
        let sha256 = try PBKDF2SHA256C1().derive(material, parameters: "220000", salt: Self.salt)
        #expect(sha512.count == 64)
        #expect(sha256.count == 32)
        #expect(Array(sha512.prefix(32)) != sha256)
    }

    @Test("a verifier written under it round-trips through the stored form, salted with 128 bits")
    func roundTrip() throws {
        var generator = SplitMix64(seed: 1)
        let verifier = try PassphraseVerifier(
            for: Self.ada, using: &generator, parameters: "220000", schemes: Self.schemes
        )
        #expect(verifier.encoded.hasPrefix("pbkdf2-sha512-c1$220000$"))
        #expect(verifier.salt.count == 16)
        #expect(verifier.digest.count == 64)
        let decoded = try #require(PassphraseVerifier(encoded: verifier.encoded, schemes: Self.schemes))
        #expect(decoded == verifier)
        #expect(decoded.matches(Self.ada))
    }

    @Test("its cost field is a canonical decimal round count, and nothing else decodes")
    func parametersAreStrict() {
        let scheme = PBKDF2SHA512C1()
        #expect(scheme.isValid(parameters: "220000"))
        #expect(scheme.isValid(parameters: "1000000"))
        #expect(!scheme.isValid(parameters: ""))
        #expect(!scheme.isValid(parameters: "0220000"))
        #expect(!scheme.isValid(parameters: "+220000"))
        #expect(!scheme.isValid(parameters: "220000 "))
        #expect(!scheme.isValid(parameters: "m=19456,t=2,p=1"))
        #expect(!scheme.isValid(parameters: "1000"))
    }

    @Test("a derivation asked for with parameters that aren't a round count fails; it never guesses")
    func aNonNumericCostDoesNotDerive() {
        #expect(throws: PassphraseVerifier.Failure.derivationFailed) {
            try PBKDF2SHA512C1().derive([1, 2, 3], parameters: "many", salt: Self.salt)
        }
    }

    // MARK: - The default

    @Test("P14b: the standard schemes write it, at 300,000 rounds, and keep reading both SHA-256 forms")
    func theStandardSchemesWriteIt() {
        let standard = PassphraseSchemes.standard
        #expect(standard.writing.identifier == "pbkdf2-sha512-c1")
        #expect(standard.accepts("pbkdf2-sha512-c1"))
        #expect(standard.accepts("pbkdf2-sha256-c1"))
        #expect(standard.accepts("pbkdf2-sha256"))
        #expect(!standard.accepts("argon2id-c1"))
        #expect(PassphraseVerifier.defaultRounds == 300_000)
        #expect(PassphraseVerifier.writeRoundFloor == 220_000)
        #expect(PassphraseVerifier.roundFloor == 210_000)
    }

    @Test("P14b: the NIST, FIPS and PCI profiles write it at 300,000 rounds and read what they wrote before")
    func theProfilesWriteIt() {
        for policy in [PassphrasePolicy.nist80063B4, .fips, .pciDSS4] {
            #expect(policy.schemes.writing.identifier == "pbkdf2-sha512-c1")
            #expect(policy.parameters == "300000")
            #expect(policy.schemes.accepts("pbkdf2-sha256-c1"))
            #expect(policy.schemes.accepts("pbkdf2-sha256"))
            #expect(!policy.schemes.accepts("argon2id-c1"))
        }
    }

    @Test("the OWASP profile still writes Argon2id at the same cost, and reads a SHA-512 digest")
    func theOWASPProfileIsUnchangedInWhatItWrites() {
        let owasp = PassphrasePolicy.owasp
        #expect(owasp.schemes.writing.identifier == "argon2id-c1")
        #expect(owasp.parameters == "m=19456,t=2,p=1")
        #expect(owasp.schemes.accepts("pbkdf2-sha512-c1"))
    }

    @Test("a verifier made with every default is this scheme's, to another implementation's digest")
    func theDefaultPathDerivesTheKnownAnswer() throws {
        let nist = PassphrasePolicy.nist80063B4
        let verifier = try PassphraseVerifier(
            for: Self.ada, scheme: nist.schemes.writing, parameters: nist.parameters, salt: Self.salt
        )
        #expect(verifier.encoded == (try Self.stored(rounds: 300_000, hex: Self.at300000)))
        #expect(!verifier.needsUpgrade(to: nist.schemes))

        var generator = SplitMix64(seed: 2)
        let byDefault = try PassphraseVerifier(for: Self.ada, using: &generator)
        #expect(byDefault.encoded.hasPrefix("pbkdf2-sha512-c1$300000$"))
        #expect(byDefault.matches(Self.ada))
    }

    @Test("P14b: a pbkdf2-sha256-c1 digest still verifies under the standard schemes, and is marked for upgrade")
    func sha256DigestsVerifyAndAreMarked() throws {
        // `hashlib.pbkdf2_hmac("sha256", b"ada|correct horse battery staple", bytes(range(16)), 600000)`:
        // at full cost, so the only reason to upgrade it is the scheme.
        let digest = try #require(
            VectorFiles.bytes(hex: "3ae64d22a64eeff919eda5026ff16769cfa79edcf676281d59af743cc423243b")
        )
        let stored = "pbkdf2-sha256-c1$600000$\(Base64URL.encode(Self.salt))$\(Base64URL.encode(digest))"
        for schemes in [PassphraseSchemes.standard, PassphrasePolicy.nist80063B4.schemes, PassphrasePolicy.fips.schemes] {
            let verifier = try #require(PassphraseVerifier(encoded: stored, schemes: schemes))
            #expect(verifier.scheme.identifier == "pbkdf2-sha256-c1")
            #expect(verifier.matches(Self.ada))
            #expect(!verifier.matches(Passphrase(subjectID: "ada", secret: "wrong")))
            #expect(verifier.needsUpgrade(to: schemes))
        }
        // Where SHA-256 is still what a deployment writes, the same digest is current.
        let sha256 = PassphraseSchemes([], writing: PBKDF2SHA256C1())
        let unchanged = try #require(PassphraseVerifier(encoded: stored, schemes: sha256))
        #expect(!unchanged.needsUpgrade(to: sha256))
    }
}
