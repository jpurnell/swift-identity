import Crypto
import Foundation
import _CryptoExtras

/// One way of deriving a passphrase digest, named by the first field of the stored form.
///
/// A scheme derives bytes and never compares them: the comparison stays in
/// ``PassphraseVerifier``, in constant time, so a scheme written outside this package can't skip
/// it. An identifier is never reused for a different derivation; a changed derivation is a new
/// identifier, which is how a stored digest says exactly what produced it.
///
/// Schemes are values rather than types, so a set of them is an ordinary `Sendable` array.
public protocol PassphraseScheme: Sendable {
    /// The stored form's first field, such as `pbkdf2-sha512-c1`.
    var identifier: String { get }
    /// The canonicalization applied to the secret before derivation, or nil for none (only the
    /// legacy 0.6.x scheme has none).
    var canonicalization: PassphraseCanonicalization? { get }
    /// Whether a stored cost field is one this scheme will derive with. Checked on decoding, so
    /// a stored value can't choose a cost the deployment never would.
    func isValid(parameters: String) -> Bool
    /// The digest of `material` (the subject ID, a separator and the secret, as bytes).
    func derive(_ material: [UInt8], parameters: String, salt: [UInt8]) throws -> [UInt8]
    /// Whether a digest at `parameters` costs less than this scheme now asks for.
    func isBelowCurrentCost(_ parameters: String) -> Bool
    /// The round counts this scheme writes and reads at, when its cost field is a round count;
    /// nil when it isn't, as for Argon2id.
    var roundPolicy: RoundPolicy? { get }
    /// The cost field a new digest gets when the caller names none, or nil if this scheme has no
    /// default. What an upgrade at sign-in writes with (``PassphraseUpgradeMode``).
    var defaultParameters: String? { get }
}

extension PassphraseScheme {
    /// The round policy's default rounds, for a scheme that has one; otherwise none.
    public var defaultParameters: String? { roundPolicy.map { "\($0.defaultRounds)" } }
    /// Never, unless a scheme says otherwise.
    public func isBelowCurrentCost(_ parameters: String) -> Bool { false }
    /// None, unless a scheme says otherwise: its ``isValid(parameters:)`` is then its only floor.
    public var roundPolicy: RoundPolicy? { nil }
}

/// A round-counted scheme's three figures: what it writes by default, the fewest rounds it will
/// write, and the fewest it will still read.
///
/// **Two floors, because they answer different questions.** ``writeFloor`` is today's guidance
/// for the hash, so nothing new is stored below it; it rises when the guidance does.
/// ``decodeFloor`` is what a stored digest may name and still be derived, and it stays where it
/// is, so raising the write floor ages existing digests into an upgrade
/// (``PassphraseVerifier/needsUpgrade(to:)``) and never into a sign-in that stops working. A
/// policy is expected to keep `decodeFloor <= writeFloor <= defaultRounds`.
///
/// ```swift
/// let policy = RoundPolicy.pbkdf2SHA512
/// print(policy.defaultRounds, policy.writeFloor, policy.decodeFloor)
/// // 300000 220000 210000
/// ```
public struct RoundPolicy: Sendable, Hashable {
    /// The rounds a new digest gets when the caller names none.
    public let defaultRounds: Int
    /// The fewest rounds a new digest is written with.
    public let writeFloor: Int
    /// The fewest rounds a stored digest may name and still decode.
    public let decodeFloor: Int

    /// A policy.
    ///
    /// - Parameters:
    ///   - defaultRounds: The rounds a new digest gets when the caller names none.
    ///   - writeFloor: The fewest rounds a new digest is written with.
    ///   - decodeFloor: The fewest rounds a stored digest may name and still decode.
    public init(defaultRounds: Int, writeFloor: Int, decodeFloor: Int) {
        self.defaultRounds = defaultRounds
        self.writeFloor = writeFloor
        self.decodeFloor = decodeFloor
    }

    /// PBKDF2-HMAC-SHA256: written at 600,000 or above, OWASP's figure for this hash, and read
    /// from 210,000, the fewest rounds swift-crypto derives with and what 0.6.x to 0.14.0 allowed.
    public static let pbkdf2SHA256 = RoundPolicy(defaultRounds: 600_000, writeFloor: 600_000, decodeFloor: 210_000)

    /// PBKDF2-HMAC-SHA512: written at 220,000 or above, OWASP's figure for this hash, at 300,000
    /// by default, and read from 210,000, the fewest rounds swift-crypto derives with.
    ///
    /// **Why 300,000 and not the floor.** OWASP pairs 220,000 rounds of SHA-512 with 600,000 of
    /// SHA-256 as costing an attacker about the same. On a 64-bit processor with SHA-2
    /// instructions, though, 220,000 of SHA-512 took 58 ms where 600,000 of SHA-256 took 69 ms
    /// (OpenSSL 4.1.0, arm64, 2026-12-08), so adopting the floor as the default would have made
    /// each guess cheaper for the verifier than the default it replaces. 300,000 took 79 ms: no
    /// less work than before, a third above OWASP's figure, and still tens of milliseconds.
    public static let pbkdf2SHA512 = RoundPolicy(defaultRounds: 300_000, writeFloor: 220_000, decodeFloor: 210_000)
}

/// PBKDF2-HMAC-SHA256 over the canonical secret: what this package wrote by default from 0.7.0
/// to 0.14.0.
///
/// Still accepted by ``PassphraseSchemes/standard``, so those digests keep verifying, and no
/// longer what it writes: ``PassphraseVerifier/needsUpgrade(to:)`` marks each one for
/// re-derivation under ``PBKDF2SHA512C1`` at the next successful sign-in. A deployment that must
/// stay on SHA-256 builds its own ``PassphraseSchemes`` with this as `writing`; it is then
/// written at 600,000 rounds or above. The cost is the round count, stored.
public struct PBKDF2SHA256C1: PassphraseScheme {
    /// `pbkdf2-sha256-c1`.
    public let identifier = "pbkdf2-sha256-c1"
    /// ``PassphraseCanonicalization/c1``.
    public let canonicalization: PassphraseCanonicalization? = .c1

    /// The scheme, with no state of its own.
    public init() {}

    /// ``RoundPolicy/pbkdf2SHA256``.
    public let roundPolicy: RoundPolicy? = .pbkdf2SHA256

    /// A decimal round count at or above the decode floor, 210,000.
    public func isValid(parameters: String) -> Bool {
        PBKDF2.isValid(parameters, floor: RoundPolicy.pbkdf2SHA256.decodeFloor)
    }

    /// PBKDF2-HMAC-SHA256, 32 bytes, at the stored round count.
    public func derive(_ material: [UInt8], parameters: String, salt: [UInt8]) throws -> [UInt8] {
        try PBKDF2.derive(material, parameters: parameters, salt: salt, hash: .sha256, outputByteCount: 32)
    }

    /// Below the write floor, 600,000: a digest that still reads and would no longer be written.
    public func isBelowCurrentCost(_ parameters: String) -> Bool {
        (Int(parameters) ?? 0) < RoundPolicy.pbkdf2SHA256.writeFloor
    }
}

/// PBKDF2-HMAC-SHA256 over the raw secret, as 0.6.x wrote it.
///
/// Accepted so that existing digests keep verifying; ``PassphraseSchemes/standard`` never writes
/// it. A digest under it always needs upgrading, because it compares the secret byte for byte.
public struct PBKDF2SHA256Legacy: PassphraseScheme {
    /// `pbkdf2-sha256`.
    public let identifier = "pbkdf2-sha256"
    /// None: the raw secret, byte for byte.
    public let canonicalization: PassphraseCanonicalization? = nil

    /// The scheme, with no state of its own.
    public init() {}

    /// ``RoundPolicy/pbkdf2SHA256``: the same hash, so the same floors.
    public let roundPolicy: RoundPolicy? = .pbkdf2SHA256

    /// A decimal round count at or above the decode floor, 210,000.
    public func isValid(parameters: String) -> Bool {
        PBKDF2.isValid(parameters, floor: RoundPolicy.pbkdf2SHA256.decodeFloor)
    }

    /// PBKDF2-HMAC-SHA256, 32 bytes, at the stored round count.
    public func derive(_ material: [UInt8], parameters: String, salt: [UInt8]) throws -> [UInt8] {
        try PBKDF2.derive(material, parameters: parameters, salt: salt, hash: .sha256, outputByteCount: 32)
    }

    /// Always: a legacy digest is upgraded whatever its cost, because it isn't canonicalized.
    public func isBelowCurrentCost(_ parameters: String) -> Bool { true }
}

/// PBKDF2-HMAC-SHA512 over the canonical secret: what this package writes.
///
/// NIST SP 800-63B-4 §3.1.1.2 asks for "an approved password hashing scheme published in the
/// latest revision of [SP800-132]", which is PBKDF2, and SP 800-132 approves it over any
/// approved hash. Nothing outside this package fixes the hash, so it is SHA-512 and not SHA-256.
/// The digest is 64 bytes, SHA-512's own output, under a 128-bit salt; the cost is the round
/// count, stored, 300,000 by default (``RoundPolicy/pbkdf2SHA512`` says why).
///
/// **Versions before 0.15.0 can't read it.** They don't know the identifier and fail closed, so
/// once a deployment has written digests under this scheme it can't go back to an older version
/// without reissuing those passphrases.
public struct PBKDF2SHA512C1: PassphraseScheme {
    /// `pbkdf2-sha512-c1`.
    public let identifier = "pbkdf2-sha512-c1"
    /// ``PassphraseCanonicalization/c1``.
    public let canonicalization: PassphraseCanonicalization? = .c1

    /// The scheme, with no state of its own.
    public init() {}

    /// ``RoundPolicy/pbkdf2SHA512``.
    public let roundPolicy: RoundPolicy? = .pbkdf2SHA512

    /// A decimal round count at or above the decode floor, 210,000.
    public func isValid(parameters: String) -> Bool {
        PBKDF2.isValid(parameters, floor: RoundPolicy.pbkdf2SHA512.decodeFloor)
    }

    /// PBKDF2-HMAC-SHA512, 64 bytes, at the stored round count.
    public func derive(_ material: [UInt8], parameters: String, salt: [UInt8]) throws -> [UInt8] {
        try PBKDF2.derive(material, parameters: parameters, salt: salt, hash: .sha512, outputByteCount: 64)
    }

    /// Below the write floor, 220,000: a digest that still reads and would no longer be written.
    public func isBelowCurrentCost(_ parameters: String) -> Bool {
        (Int(parameters) ?? 0) < RoundPolicy.pbkdf2SHA512.writeFloor
    }
}

/// The derivation the PBKDF2 schemes share.
enum PBKDF2 {

    /// Whether `parameters` is a canonical decimal round count at or above `floor`.
    static func isValid(_ parameters: String, floor: Int) -> Bool {
        guard let rounds = Int(parameters) else { return false }
        return rounds >= floor && "\(rounds)" == parameters
    }

    /// PBKDF2 over `hash`, `outputByteCount` bytes, at the round count `parameters` names.
    static func derive(
        _ material: [UInt8], parameters: String, salt: [UInt8],
        hash: KDF.Insecure.PBKDF2.HashFunction, outputByteCount: Int
    ) throws -> [UInt8] {
        guard let rounds = Int(parameters) else { throw PassphraseVerifier.Failure.derivationFailed }
        do {
            let key = try KDF.Insecure.PBKDF2.deriveKey(
                from: material, salt: salt, using: hash, outputByteCount: outputByteCount, rounds: rounds
            )

            // Copied into a buffer that already exists, rather than returned out of the block.
            // `Array($0)` is a copy too and is safe, but it is indistinguishable to a reader —
            // and to the checker — from returning the pointer itself. This form says which one
            // it is. `SymmetricKey` offers no way to reach its bytes without a with-block.
            var derived = [UInt8](repeating: 0, count: outputByteCount)
            key.withUnsafeBytes { buffer in
                for (offset, byte) in buffer.enumerated() where offset < derived.count {
                    derived[offset] = byte
                }
            }
            return derived
        } catch {
            throw PassphraseVerifier.Failure.derivationFailed
        }
    }
}

/// The schemes a deployment accepts, and the one it writes.
///
/// Passed in, never global, so two stores in one process can differ and a test can't leak a
/// scheme into another test.
public struct PassphraseSchemes: Sendable {
    /// Accepted for verification, by identifier.
    let accepted: [String: any PassphraseScheme]
    /// The scheme new digests are written under.
    public let writing: any PassphraseScheme

    /// `pbkdf2-sha512-c1`, which is written, with the two forms earlier versions wrote, verify
    /// only: `pbkdf2-sha256-c1` (0.7.0 to 0.14.0) and the legacy 0.6.x scheme. Either of those is
    /// marked for upgrade when it next verifies.
    public static let standard = PassphraseSchemes(
        [PBKDF2SHA256Legacy(), PBKDF2SHA256C1(), PBKDF2SHA512C1()], writing: PBKDF2SHA512C1()
    )

    /// A set of schemes. `writing` is accepted too, whether or not it's listed.
    public init(_ schemes: [any PassphraseScheme], writing: any PassphraseScheme) {
        var accepted: [String: any PassphraseScheme] = [:]
        for scheme in schemes { accepted[scheme.identifier] = scheme }
        accepted[writing.identifier] = writing
        self.accepted = accepted
        self.writing = writing
    }

    /// Whether a digest under `identifier` can be verified.
    public func accepts(_ identifier: String) -> Bool { accepted[identifier] != nil }

    /// The scheme named `identifier`, or nil: an unknown scheme fails closed.
    func scheme(named identifier: String) -> (any PassphraseScheme)? { accepted[identifier] }
}
