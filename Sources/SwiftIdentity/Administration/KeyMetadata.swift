import Foundation

/// Who did something to a key: a subject and, if known, the credential or passkey it acted with.
public struct KeyActor: Sendable, Equatable {
    /// The subject's id.
    public let subject: String
    /// The credential or passkey id the subject acted with, if known.
    public let credentialID: String?

    /// Creates an actor.
    /// - Parameters:
    ///   - subject: The subject's id: 1 to 64 letters, digits, `.`, `_` or `-`.
    ///   - credentialID: The credential or passkey id, 1 to 256 visible ASCII characters.
    public init(subject: String, credentialID: String? = nil) {
        self.subject = subject
        self.credentialID = credentialID
    }
}

/// Whether a key may authenticate.
public enum KeyStatus: String, Sendable, Equatable {
    /// The key authenticates, subject to its expiry and its subject's status.
    case active
    /// The key was revoked: marked, not deleted, and refused from that moment.
    case revoked
}

/// What a caller says about a key it is about to make. Every field is optional, and none of it is the key.
public struct KeyDetails: Sendable, Equatable {
    /// The longest label, in characters.
    public static let labelLimit = 80

    /// Who asked for the key.
    public var createdBy: KeyActor?
    /// Free text naming what the key is for: 1 to ``labelLimit`` characters, no control characters, and never the key. A label that
    /// contains the key being adopted, or that holds a long run of what looks like a key or a digest, is refused.
    public var label: String?
    /// A class the caller defines, such as `app`, `internal` or `development`: 1 to 64 letters, digits, `.`, `_` or `-`. This package
    /// does not interpret it.
    public var keyClass: String?
    /// The id (see ``KeyMetadata/id``) of the key this one replaces: 8 to 64 lowercase hexadecimal characters.
    public var rotatedFrom: String?

    /// Creates details.
    public init(createdBy: KeyActor? = nil, label: String? = nil, keyClass: String? = nil, rotatedFrom: String? = nil) {
        self.createdBy = createdBy
        self.label = label
        self.keyClass = keyClass
        self.rotatedFrom = rotatedFrom
    }

    /// Checks every field and returns what a line records, stamped with `createdAt`.
    /// - Parameters:
    ///   - createdAt: When the key is being made.
    ///   - secrets: Text a label must not contain (the key being adopted).
    /// - Throws: ``AdministrationFailure/invalidMetadata(_:)`` naming the field and never its value.
    func attributes(createdAt: Date, secrets: [String]) throws(AdministrationFailure) -> KeyAttributes {
        var attributes = KeyAttributes()
        attributes.created = createdAt
        if let createdBy {
            guard KeyDetails.isValid(createdBy) else { throw .invalidMetadata("createdBy") }
            attributes.createdBy = createdBy
        }
        if let label {
            guard let clean = KeyDetails.cleaned(label: label, secrets: secrets) else { throw .invalidMetadata("label") }
            attributes.label = clean
        }
        if let keyClass {
            guard KeyDetails.isName(keyClass) else { throw .invalidMetadata("class") }
            attributes.keyClass = keyClass
        }
        if let rotatedFrom {
            guard KeyDetails.isKeyID(rotatedFrom) else { throw .invalidMetadata("rotatedFrom") }
            attributes.rotatedFrom = rotatedFrom
        }
        return attributes
    }

    static func isValid(_ actor: KeyActor) -> Bool {
        guard isName(actor.subject) else { return false }
        guard let credential = actor.credentialID else { return true }
        return (1...256).contains(credential.utf8.count) && credential.utf8.allSatisfy { $0 > 0x20 && $0 < 0x7F }
    }

    static func isName(_ text: String) -> Bool {
        guard (1...64).contains(text.utf8.count) else { return false }
        return text.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) || (byte >= 0x41 && byte <= 0x5A) || (byte >= 0x61 && byte <= 0x7A)
                || byte == 0x2E || byte == 0x5F || byte == 0x2D
        }
    }

    static func isKeyID(_ text: String) -> Bool {
        (8...64).contains(text.utf8.count) && text.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
    }

    /// The label trimmed of surrounding space, or `nil` if it may not be recorded.
    private static func cleaned(label: String, secrets: [String]) -> String? {
        let trimmed = label.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, trimmed.count <= labelLimit else { return nil }
        for scalar in trimmed.unicodeScalars {
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned: return nil
            default: continue
            }
        }
        for secret in secrets where !secret.isEmpty && trimmed.contains(secret) { return nil }
        for token in trimmed.split(whereSeparator: \.isWhitespace) where looksLikeSecret(token) { return nil }
        return trimmed
    }

    /// A run of 32 or more characters that is all hexadecimal (a digest), or all of the base64url alphabet with a lower-case letter,
    /// an upper-case letter and a digit (a key). A label that names what a key is for does not look like either.
    private static func looksLikeSecret(_ token: Substring) -> Bool {
        let bytes = token.utf8
        guard bytes.count >= 32 else { return false }
        if bytes.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) || ($0 >= 0x41 && $0 <= 0x46) }) { return true }
        var lower = false, upper = false, digit = false
        for byte in bytes {
            switch byte {
            case 0x61...0x7A: lower = true
            case 0x41...0x5A: upper = true
            case 0x30...0x39: digit = true
            case 0x2D, 0x5F: continue
            default: return false
            }
        }
        return lower && upper && digit
    }
}

/// Everything known about one key, and nothing that would let it be used.
///
/// The key itself and its whole digest are never here: ``id`` is the first eight characters of the digest, which names the key to
/// ``IdentityDirectory/revokeKey(digestPrefix:by:)`` and nothing more.
public struct KeyMetadata: Sendable, Equatable {
    /// The first eight hexadecimal characters of the key's digest.
    public let id: String
    /// The subject the key belongs to.
    public let subject: String
    /// When the key was made; `nil` for a key made before metadata was kept.
    public let createdAt: Date?
    /// Who made it.
    public let createdBy: KeyActor?
    /// Its label.
    public let label: String?
    /// Its class, as the caller named it.
    public let keyClass: String?
    /// The id of the key it replaced.
    public let rotatedFrom: String?
    /// Whether it may authenticate.
    public let status: KeyStatus
    /// When it was revoked.
    public let revokedAt: Date?
    /// Who revoked it.
    public let revokedBy: KeyActor?
    /// When it expires, if it does. For a revoked key, the expiry it had when it was revoked.
    public let expiresAt: Date?
    /// When it last authenticated, as of the last flush of ``KeyUsageRecorder``. `nil` if never, or if no recorder runs.
    public let lastUsedAt: Date?
    /// The source address of its last use, as of the last flush.
    public let lastUsedFrom: String?
    /// How many times it has authenticated, as of the last flush.
    public let useCount: Int
}

/// What a verifiers line carries after its expiry: the key's metadata, as `name=value` pairs joined by commas.
///
/// Values are percent-encoded outside letters, digits and `. _ ~ -`, so a label may hold spaces, commas or `=` and a line stays
/// one line of whitespace-separated fields, which is the shape every older reader splits on. A reader that does not know a name
/// ignores it; a value it does know and cannot read is refused, like any malformed line.
struct KeyAttributes: Equatable, Sendable {
    var created: Date?
    var createdBy: KeyActor?
    var label: String?
    var keyClass: String?
    var rotatedFrom: String?
    var status: KeyStatus = .active
    var revokedAt: Date?
    var revokedBy: KeyActor?
    /// The expiry field as it stood before a revocation overwrote it (`-` for none), so a listing can still report it.
    var expiresWas: String?

    struct Malformed: Error {}

    init() {}

    /// Reads a field written by ``encoded``.
    /// - Throws: ``Malformed`` for a pair without `=`, a value that cannot be decoded, a date that is not one, or a status that is neither
    ///   `active` nor `revoked`.
    init(parsing field: String) throws(Malformed) {
        let formatter = ISO8601DateFormatter()
        for pair in field.split(separator: ",", omittingEmptySubsequences: false) {
            let halves = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard halves.count == 2, !halves[0].isEmpty else { throw Malformed() }
            let value = String(halves[1])
            switch halves[0] {
            case "created":
                guard let text = Self.unescape(value), let date = formatter.date(from: text) else { throw Malformed() }
                created = date
            case "revokedAt":
                guard let text = Self.unescape(value), let date = formatter.date(from: text) else { throw Malformed() }
                revokedAt = date
            case "by":
                guard let actor = Self.decodeActor(value) else { throw Malformed() }
                createdBy = actor
            case "revokedBy":
                guard let actor = Self.decodeActor(value) else { throw Malformed() }
                revokedBy = actor
            case "label":
                guard let text = Self.unescape(value) else { throw Malformed() }
                label = text
            case "class":
                guard let text = Self.unescape(value) else { throw Malformed() }
                keyClass = text
            case "rotatedFrom":
                guard let text = Self.unescape(value) else { throw Malformed() }
                rotatedFrom = text
            case "expiresWas":
                guard let text = Self.unescape(value) else { throw Malformed() }
                expiresWas = text
            case "status":
                guard let parsed = KeyStatus(rawValue: value) else { throw Malformed() }
                status = parsed
            default:
                continue
            }
        }
    }

    /// The field to append to a line, or `nil` when there is nothing to say.
    var encoded: String? {
        let formatter = ISO8601DateFormatter()
        var pairs: [String] = []
        if let created { pairs.append("created=" + formatter.string(from: created)) }
        if let createdBy { pairs.append("by=" + Self.encode(createdBy)) }
        if let label { pairs.append("label=" + Self.escape(label)) }
        if let keyClass { pairs.append("class=" + Self.escape(keyClass)) }
        if let rotatedFrom { pairs.append("rotatedFrom=" + Self.escape(rotatedFrom)) }
        if status == .revoked { pairs.append("status=revoked") }
        if let revokedAt { pairs.append("revokedAt=" + formatter.string(from: revokedAt)) }
        if let revokedBy { pairs.append("revokedBy=" + Self.encode(revokedBy)) }
        if let expiresWas { pairs.append("expiresWas=" + Self.escape(expiresWas)) }
        return pairs.isEmpty ? nil : pairs.joined(separator: ",")
    }

    private static func encode(_ actor: KeyActor) -> String {
        escape(actor.subject) + (actor.credentialID.map { "/" + escape($0) } ?? "")
    }

    private static func decodeActor(_ raw: String) -> KeyActor? {
        let halves = raw.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard let first = halves.first, let subject = unescape(String(first)), !subject.isEmpty else { return nil }
        guard halves.count == 2 else { return KeyActor(subject: subject) }
        guard let credential = unescape(String(halves[1])), !credential.isEmpty else { return nil }
        return KeyActor(subject: subject, credentialID: credential)
    }

    /// Percent-encodes every UTF-8 byte but letters, digits and `. _ ~ -`. Also used for the usage file.
    static func escape(_ text: String) -> String {
        var out = ""
        for byte in text.utf8 {
            if (byte >= 0x30 && byte <= 0x39) || (byte >= 0x41 && byte <= 0x5A) || (byte >= 0x61 && byte <= 0x7A)
                || byte == 0x2E || byte == 0x5F || byte == 0x7E || byte == 0x2D {
                out.unicodeScalars.append(Unicode.Scalar(byte))
            } else {
                out += "%" + Hex.byte(byte).uppercased()
            }
        }
        return out
    }

    /// The inverse of ``escape(_:)``, or `nil` for a truncated or non-hexadecimal escape or bytes that are not UTF-8.
    static func unescape(_ text: String) -> String? {
        let source = Array(text.utf8)
        var bytes: [UInt8] = []
        bytes.reserveCapacity(source.count)
        var index = 0
        while index < source.count {
            guard source[index] == 0x25 else {
                bytes.append(source[index])
                index += 1
                continue
            }
            guard index + 2 < source.count, let high = hexValue(source[index + 1]), let low = hexValue(source[index + 2]) else { return nil }
            bytes.append(high << 4 | low)
            index += 3
        }
        return String(bytes: bytes, encoding: .utf8)
    }

    private static func hexValue(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30...0x39: byte - 0x30
        case 0x41...0x46: byte - 0x41 + 10
        case 0x61...0x66: byte - 0x61 + 10
        default: nil
        }
    }
}
