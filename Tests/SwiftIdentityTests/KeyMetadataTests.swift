import Foundation
import SwiftDeterminism
import Testing
@testable import SwiftIdentity

/// Per-key metadata in the verifiers file, the revocation mark, and the read API.
@Suite("Key metadata")
struct KeyMetadataTests {
    private typealias Support = AdministrationTestSupport

    private struct Rig {
        let path: String
        let cleanup: String
        let clock: Support.Clock
        let directory: IdentityDirectory
        let first: MintedKey
    }

    private func rig(details: KeyDetails = KeyDetails()) throws -> Rig {
        let path = try Support.absentDirectory()
        let clock = Support.Clock()
        let directory = IdentityDirectory(path: path, now: { clock.now })
        var generator = SplitMix64(seed: 1)
        let first = try directory.create(
            first: SubjectSpec(id: "spinner", kind: .service, keyDetails: details), using: &generator)
        return Rig(path: path, cleanup: (path as NSString).deletingLastPathComponent, clock: clock, directory: directory, first: first)
    }

    private func resolution(_ path: String, _ key: String, at date: Date) async throws -> Resolution {
        await (try FileCredentialStore(directory: path, now: { date })).resolve(BearerKey(key))
    }

    private func dumped<T>(_ value: T) -> String {
        var out = ""
        dump(value, to: &out)
        return out
    }

    private func id(_ key: MintedKey) -> String { String(key.digest.prefix(8)) }

    // MARK: Migration

    @Test("An old-format directory still loads, authenticates, lists with empty metadata, and is not rewritten by reading")
    func migration() async throws {
        let path = try Support.absentDirectory()
        defer { Support.remove((path as NSString).deletingLastPathComponent) }
        let key = "an-old-app-key-0123456789-abcdefghijklmnop"
        try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: false, attributes: [FileAttributeKey.posixPermissions: 0o700])
        let digest = BearerKeyMinter.digest(of: key)
        let subjects = "# subject kind status attributes (written by IdentityDirectory)\nspinner service active owner=justin\n"
        let verifiers = "# subject kind sha256-of-key expiry-or-dash (digests only; the keys are not stored)\nspinner bearer \(digest) -\n"
        try SecureIdentityFiles.replace(path + "/subjects", with: subjects)
        try SecureIdentityFiles.replace(path + "/verifiers", with: verifiers)

        let instant = Date(timeIntervalSince1970: 1_800_000_000)
        guard case .verified = try await resolution(path, key, at: instant) else {
            Issue.record("the old-format key should verify")
            return
        }
        let listed = try IdentityDirectory(path: path).keyMetadata()
        #expect(listed.count == 1)
        let meta = try #require(listed.first)
        #expect(meta.id == String(digest.prefix(8)))
        #expect(meta.subject == "spinner")
        #expect(meta.status == .active)
        #expect(meta.createdAt == nil && meta.createdBy == nil && meta.label == nil && meta.keyClass == nil)
        #expect(meta.rotatedFrom == nil && meta.revokedAt == nil && meta.revokedBy == nil)
        #expect(meta.lastUsedAt == nil && meta.lastUsedFrom == nil && meta.useCount == 0)
        #expect(try Support.read(path + "/verifiers") == verifiers)

        // A new key beside the old line: the old line is kept byte for byte, and the new one carries metadata.
        var g = SplitMix64(seed: 5)
        let clock = Support.Clock()
        let directory = IdentityDirectory(path: path, now: { clock.now })
        let added = try directory.addKey(for: "spinner", expires: nil, details: KeyDetails(label: "second"), using: &g)
        let text = try Support.read(path + "/verifiers")
        #expect(text.hasPrefix(verifiers))
        let all = try directory.keyMetadata()
        #expect(all.count == 2)
        #expect(all.first { $0.id == id(added) }?.label == "second")
        #expect(all.first { $0.id == String(digest.prefix(8)) }?.label == nil)
    }

    // MARK: Writing and reading metadata

    @Test("A new key records when, by whom, its label, class and predecessor, and the read API returns them")
    func recordsMetadata() throws {
        let details = KeyDetails(
            createdBy: KeyActor(subject: "justin", credentialID: "cred_AbC-123"), label: "Spinner nightly build",
            keyClass: "internal", rotatedFrom: "0123abcd")
        let r = try rig(details: details)
        defer { Support.remove(r.cleanup) }
        let listed = try r.directory.keyMetadata()
        let meta = try #require(listed.first)
        #expect(listed.count == 1)
        #expect(meta.id == id(r.first))
        #expect(meta.subject == "spinner")
        #expect(meta.createdAt == r.clock.now)
        #expect(meta.createdBy == KeyActor(subject: "justin", credentialID: "cred_AbC-123"))
        #expect(meta.label == "Spinner nightly build")
        #expect(meta.keyClass == "internal")
        #expect(meta.rotatedFrom == "0123abcd")
        #expect(meta.status == .active)
        #expect(meta.expiresAt == nil)
        #expect(try r.directory.keyMetadata(for: "spinner") == listed)
        #expect(try r.directory.keyMetadata(for: "nobody").isEmpty)
    }

    @Test("A key made with no details still records when it was made, and a creator without a credential round-trips")
    func defaultsAndCreatorWithoutCredential() throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        var g = SplitMix64(seed: 2)
        r.clock.advance(60)
        let later = try r.directory.addKey(
            for: "spinner", expires: r.clock.now.addingTimeInterval(3_600),
            details: KeyDetails(createdBy: KeyActor(subject: "justin")), using: &g)
        let meta = try #require(try r.directory.keyMetadata().first { $0.id == id(later) })
        #expect(meta.createdAt == r.clock.now)
        #expect(meta.createdBy == KeyActor(subject: "justin", credentialID: nil))
        #expect(meta.expiresAt == r.clock.now.addingTimeInterval(3_600))
        let firstMeta = try #require(try r.directory.keyMetadata().first { $0.id == id(r.first) })
        #expect(firstMeta.createdAt == Date(timeIntervalSince1970: 1_800_000_000))
        #expect(firstMeta.label == nil)
    }

    @Test("A label with spaces, punctuation, quotes and non-ASCII text survives the file unchanged")
    func labelRoundTrip() throws {
        let label = "Café = nightly, \"build\" #7 100%"
        let r = try rig(details: KeyDetails(label: label))
        defer { Support.remove(r.cleanup) }
        #expect(try r.directory.keyMetadata().first?.label == label)
    }

    @Test("add and adopt carry the details of the subject's first key")
    func addAndAdopt() throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        var g = SplitMix64(seed: 3)
        let added = try r.directory.add(
            SubjectSpec(id: "winetaster", kind: .service, keyDetails: KeyDetails(label: "added", keyClass: "app")), using: &g)
        try r.directory.adopt(
            SubjectSpec(id: "legacy", kind: .service, keyDetails: KeyDetails(label: "adopted", keyClass: "development")),
            key: "an-app-key-0123456789-abcdefghijklmnop")
        let all = try r.directory.keyMetadata()
        #expect(all.first { $0.id == id(added) }?.keyClass == "app")
        #expect(all.first { $0.subject == "legacy" }?.label == "adopted")
        #expect(all.first { $0.subject == "legacy" }?.keyClass == "development")
    }

    @Test("Invalid metadata is refused, names only the field, and writes nothing")
    func validation() throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        let before = try Support.read(r.path + "/verifiers")
        var g = SplitMix64(seed: 4)
        let bad: [(KeyDetails, String)] = [
            (KeyDetails(label: String(repeating: "a", count: 81)), "label"),
            (KeyDetails(label: ""), "label"),
            (KeyDetails(label: "   "), "label"),
            (KeyDetails(label: "line one\nline two"), "label"),
            (KeyDetails(label: "tab\there"), "label"),
            (KeyDetails(label: "key is Zm9vYmFyQmF6UXV4MTIzNDU2Nzg5MEFCQ0RFRkdISUpL"), "label"),
            (KeyDetails(label: "digest " + String(repeating: "ab12", count: 16)), "label"),
            (KeyDetails(keyClass: "has space"), "class"),
            (KeyDetails(keyClass: ""), "class"),
            (KeyDetails(keyClass: String(repeating: "c", count: 65)), "class"),
            (KeyDetails(createdBy: KeyActor(subject: "bad subject")), "createdBy"),
            (KeyDetails(createdBy: KeyActor(subject: "justin", credentialID: "")), "createdBy"),
            (KeyDetails(createdBy: KeyActor(subject: "justin", credentialID: "a\nb")), "createdBy"),
            (KeyDetails(rotatedFrom: "not hex!"), "rotatedFrom"),
            (KeyDetails(rotatedFrom: "abc"), "rotatedFrom"),
        ]
        for (details, field) in bad {
            #expect(throws: AdministrationFailure.invalidMetadata(field), "\(field): \(details)") {
                try r.directory.addKey(for: "spinner", expires: nil, details: details, using: &g)
            }
        }
        #expect(try Support.read(r.path + "/verifiers") == before)
    }

    @Test("A label that contains the adopted key itself is refused, and the key is not written")
    func labelNeverHoldsTheAdoptedKey() throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        let key = "short-secret-key-0123456789"
        #expect(throws: AdministrationFailure.invalidMetadata("label")) {
            try r.directory.adopt(
                SubjectSpec(id: "legacy", kind: .service, keyDetails: KeyDetails(label: "for \(key)")), key: key)
        }
        for name in ["subjects", "verifiers"] { #expect(!(try Support.read(r.path + "/" + name)).contains(key)) }
    }

    @Test("The read API, and every description of it, hold neither the key nor the whole digest")
    func neverTheSecret() throws {
        let r = try rig(details: KeyDetails(createdBy: KeyActor(subject: "justin", credentialID: "cred1"), label: "ci", keyClass: "app"))
        defer { Support.remove(r.cleanup) }
        let metas = try r.directory.keyMetadata()
        let listings = try r.directory.list()
        let rendered = [
            String(describing: metas), String(reflecting: metas), "\(metas)", dumped(metas),
            String(describing: listings), String(reflecting: listings), dumped(listings),
        ]
        for text in rendered {
            #expect(!text.contains(r.first.key))
            #expect(!text.contains(r.first.digest))
            #expect(!text.contains(String(r.first.digest.prefix(16))))
        }
        #expect(metas.first?.id == id(r.first))
    }

    // MARK: Revocation mark

    @Test("Revoking a key stops it at once, keeps it listed with its mark, and leaves the other key verifying")
    func revokeMarks() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        var g = SplitMix64(seed: 9)
        let second = try r.directory.addKey(for: "spinner", expires: nil, using: &g)
        r.clock.advance(120)
        let revokedAt = r.clock.now
        try r.directory.revokeKey(digestPrefix: id(r.first), by: KeyActor(subject: "justin", credentialID: "cred9"))

        #expect(try await resolution(r.path, r.first.key, at: revokedAt) == .refused(.unknown))
        guard case .verified = try await resolution(r.path, second.key, at: revokedAt) else {
            Issue.record("the other key should still verify")
            return
        }
        let all = try r.directory.keyMetadata()
        #expect(all.count == 2)
        let marked = try #require(all.first { $0.id == id(r.first) })
        #expect(marked.status == .revoked)
        #expect(marked.revokedAt == revokedAt)
        #expect(marked.revokedBy == KeyActor(subject: "justin", credentialID: "cred9"))
        #expect(all.first { $0.id == id(second) }?.status == .active)
        let listing = try #require(try r.directory.list().first?.keys.first { $0.digestPrefix == id(r.first) })
        #expect(listing.metadata.status == .revoked)
        #expect(listing.metadata.revokedAt == revokedAt)
    }

    @Test("A revoked key refuses even when its expiry has not passed, and even a long time later")
    func revokedStaysRevoked() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        var g = SplitMix64(seed: 9)
        let far = r.clock.now.addingTimeInterval(86_400 * 365)
        let keyed = try r.directory.addKey(for: "spinner", expires: far, using: &g)
        try r.directory.revokeKey(digestPrefix: id(keyed))
        #expect(try await resolution(r.path, keyed.key, at: r.clock.now) == .refused(.unknown))
        #expect(try await resolution(r.path, keyed.key, at: r.clock.now.addingTimeInterval(86_400 * 30)) == .refused(.unknown))
        let meta = try #require(try r.directory.keyMetadata().first { $0.id == id(keyed) })
        #expect(meta.expiresAt == far, "the original expiry is still reported")
        #expect(meta.revokedBy == nil)
    }

    @Test("A key revoked in a file is still refused by a reader that knows nothing of the mark: its expiry is no later than the revocation")
    func olderReaderStillRefuses() throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        r.clock.advance(300)
        try r.directory.revokeKey(digestPrefix: id(r.first))
        let line = try #require(try Support.read(r.path + "/verifiers").split(whereSeparator: \.isNewline).first { $0.contains(r.first.digest) })
        let fields = line.split(separator: " ")
        let expiry = try #require(ISO8601DateFormatter().date(from: String(fields[3])))
        #expect(expiry <= r.clock.now)
    }

    @Test("Revoking twice keeps the first mark; a missing or short prefix is refused as before")
    func revokeTwice() throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        let t0 = r.clock.now
        try r.directory.revokeKey(digestPrefix: id(r.first), by: KeyActor(subject: "justin"))
        r.clock.advance(500)
        try r.directory.revokeKey(digestPrefix: id(r.first), by: KeyActor(subject: "someone-else"))
        let meta = try #require(try r.directory.keyMetadata().first)
        #expect(meta.revokedAt == t0)
        #expect(meta.revokedBy == KeyActor(subject: "justin"))
        #expect(throws: AdministrationFailure.prefixTooShort) { try r.directory.revokeKey(digestPrefix: "abcd") }
        #expect(throws: AdministrationFailure.keyNotFound) { try r.directory.revokeKey(digestPrefix: "00000000") }
    }

    @Test("A revocation survives being read again from disk by a new directory value")
    func revocationPersists() throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        try r.directory.revokeKey(digestPrefix: id(r.first))
        #expect(try IdentityDirectory(path: r.path).keyMetadata().first?.status == .revoked)
    }

    @Test("removeKey deletes the line, as revokeKey used to")
    func removeKey() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        var g = SplitMix64(seed: 9)
        let second = try r.directory.addKey(for: "spinner", expires: nil, using: &g)
        try r.directory.removeKey(digestPrefix: id(r.first))
        #expect(try await resolution(r.path, r.first.key, at: r.clock.now) == .refused(.unknown))
        #expect(try r.directory.keyMetadata().map(\.id) == [id(second)])
        #expect(!(try Support.read(r.path + "/verifiers")).contains(r.first.digest))
        #expect(throws: AdministrationFailure.keyNotFound) { try r.directory.removeKey(digestPrefix: id(r.first)) }
        #expect(throws: AdministrationFailure.prefixTooShort) { try r.directory.removeKey(digestPrefix: "abc") }
    }

    @Test("Setting a subject revoked still refuses all its keys and the keys' own marks are untouched")
    func subjectRevocationUnchanged() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        try r.directory.revoke(subject: "spinner")
        #expect(try await resolution(r.path, r.first.key, at: r.clock.now) == .refused(.revoked))
        #expect(try r.directory.keyMetadata().first?.status == .active)
    }

    @Test("The files keep their permissions, and no file holds a key")
    func filesStayPrivate() throws {
        let r = try rig(details: KeyDetails(label: "ci"))
        defer { Support.remove(r.cleanup) }
        try r.directory.revokeKey(digestPrefix: id(r.first))
        #expect(Support.mode(of: r.path + "/verifiers") == 0o600)
        #expect(Support.mode(of: r.path + "/subjects") == 0o600)
        for name in ["subjects", "verifiers"] { #expect(!(try Support.read(r.path + "/" + name)).contains(r.first.key)) }
    }

    @Test("A malformed metadata field in the verifiers file is startup-fatal, like any malformed line")
    func malformedMetadataIsFatal() throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        let good = try Support.read(r.path + "/verifiers")
        for broken in ["created=notadate", "status=maybe", "label", "label=%zz", "revokedAt=garbage"] {
            let lines = good.split(whereSeparator: \.isNewline).map { $0.contains(r.first.digest) ? "\($0.split(separator: " ").prefix(4).joined(separator: " ")) \(broken)" : String($0) }
            try SecureIdentityFiles.replace(r.path + "/verifiers", with: lines.joined(separator: "\n") + "\n")
            #expect(throws: FileCredentialStore.Failure.self, "\(broken)") { try FileCredentialStore(directory: r.path) }
        }
    }

    @Test("Revoking by the prefix of a passphrase line removes it, as before: marks belong to bearer keys")
    func revokingAPassphraseLineRemovesIt() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        var g = SplitMix64(seed: 6)
        let issued = try r.directory.issuePassphrase(
            for: SubjectSpec(id: "owner", kind: .person), rounds: PassphraseVerifier.writeRoundFloor, using: &g)
        let listed = try #require(try r.directory.list().first { $0.id == "owner" }?.keys.first)
        try r.directory.revokeKey(digestPrefix: listed.digestPrefix)
        #expect(!(try Support.read(r.path + "/verifiers")).contains("owner passphrase"))
        let store = try FileCredentialStore(directory: r.path, now: { r.clock.now })
        #expect(await store.resolve(Passphrase(subjectID: "owner", secret: issued.secret)) == .refused(.unknown))
    }

    @Test("Metadata keys a later version adds are ignored, not refused")
    func unknownKeysIgnored() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        let good = try Support.read(r.path + "/verifiers")
        let lines = good.split(whereSeparator: \.isNewline).map { $0.contains(r.first.digest) ? "\($0.split(separator: " ").prefix(4).joined(separator: " ")) future=1,created=2026-01-01T00:00:00Z" : String($0) }
        try SecureIdentityFiles.replace(r.path + "/verifiers", with: lines.joined(separator: "\n") + "\n")
        guard case .verified(let subject) = try await resolution(r.path, r.first.key, at: r.clock.now) else {
            Issue.record("a line with an unknown metadata key should still verify")
            return
        }
        #expect(subject.id == "spinner")
        #expect(try r.directory.keyMetadata().first?.createdAt == Date(timeIntervalSince1970: 1_767_225_600))
    }
}
