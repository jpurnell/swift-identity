import Foundation
import SwiftDeterminism
import Testing
@testable import SwiftIdentity

/// Last-used data: counted in memory on the authentication path, written out on a timer or on request.
@Suite("Key usage")
struct KeyUsageTests {
    private typealias Support = AdministrationTestSupport

    /// Counts every write the recorder makes, and still performs it.
    // Justification: every access to `count` and `paths` is serialised by `lock`, so the mutable state is never reached concurrently.
    private final class WriteCounter: @unchecked Sendable {
        private let lock = NSLock()
        private var writes = 0
        private var targets: [String] = []
        var count: Int { lock.lock(); defer { lock.unlock() }; return writes }
        var paths: [String] { lock.lock(); defer { lock.unlock() }; return targets }
        func note(_ path: String) { lock.lock(); defer { lock.unlock() }; writes += 1; targets.append(path) }
    }

    private struct Rig {
        let path: String
        let cleanup: String
        let clock: Support.Clock
        let directory: IdentityDirectory
        let counter: WriteCounter
        let recorder: KeyUsageRecorder
        let store: FileCredentialStore
        let key: MintedKey
        var id: String { String(key.digest.prefix(8)) }
    }

    private func rig(interval: TimeInterval = 60, promptSpacing: TimeInterval = 5) throws -> Rig {
        let path = try Support.absentDirectory()
        let clock = Support.Clock()
        let directory = IdentityDirectory(path: path, now: { clock.now })
        var generator = SplitMix64(seed: 1)
        let key = try directory.create(first: SubjectSpec(id: "spinner", kind: .service), using: &generator)
        let counter = WriteCounter()
        let recorder = KeyUsageRecorder(
            directory: path, flushInterval: interval, promptSpacing: promptSpacing, now: { clock.now },
            writer: { target, text in
                counter.note(target)
                try SecureIdentityFiles.replace(target, with: text)
            })
        let store = try FileCredentialStore(directory: path, now: { clock.now }, usage: recorder)
        return Rig(path: path, cleanup: (path as NSString).deletingLastPathComponent, clock: clock, directory: directory,
                   counter: counter, recorder: recorder, store: store, key: key)
    }

    // MARK: No write per request

    @Test("A thousand authenticated requests with no source address make no disk write")
    func noWritePerRequest() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        for _ in 0..<1_000 {
            guard case .verified = await r.store.resolve(BearerKey(r.key.key)) else {
                Issue.record("should verify")
                return
            }
        }
        #expect(r.counter.count == 0)
        #expect(!FileManager.default.fileExists(atPath: r.path + "/keyusage"))
    }

    @Test("A thousand requests from one address make one write (the first sighting of the address), not a thousand")
    func oneWriteForOneAddress() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        for _ in 0..<1_000 { _ = await r.store.resolve(BearerKey(r.key.key), from: "203.0.113.7") }
        #expect(r.counter.count == 1)
        r.clock.advance(61)
        for _ in 0..<1_000 { _ = await r.store.resolve(BearerKey(r.key.key), from: "203.0.113.7") }
        #expect(r.counter.count == 2, "the next write waits for the interval, then is made by the first request after it")
        #expect(Set(r.counter.paths) == [r.path + "/keyusage"])
    }

    @Test("The real files are untouched across many requests: the usage file's identity does not change")
    func realFileStampStable() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        _ = await r.store.resolve(BearerKey(r.key.key), from: "203.0.113.7")
        let before = try #require(SecureIdentityFiles.stamp(of: r.path + "/keyusage"))
        let verifiers = try #require(SecureIdentityFiles.stamp(of: r.path + "/verifiers"))
        for _ in 0..<300 { _ = await r.store.resolve(BearerKey(r.key.key), from: "203.0.113.7") }
        #expect(SecureIdentityFiles.stamp(of: r.path + "/keyusage") == before)
        #expect(SecureIdentityFiles.stamp(of: r.path + "/verifiers") == verifiers)
    }

    @Test("A refused credential records nothing")
    func refusalsAreNotUses() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        _ = await r.store.resolve(BearerKey("a-key-nobody-ever-issued-0123456789"), from: "203.0.113.7")
        try r.directory.revokeKey(digestPrefix: r.id)
        let revokedStore = try FileCredentialStore(directory: r.path, now: { r.clock.now }, usage: r.recorder)
        #expect(await revokedStore.resolve(BearerKey(r.key.key), from: "203.0.113.7") == .refused(.unknown))
        try await r.recorder.flush()
        #expect(r.counter.count == 0, "nothing was used, so nothing is written")
        #expect(try r.directory.keyMetadata().first?.useCount == 0)
        #expect(try r.directory.keyMetadata().first?.lastUsedAt == nil)
    }

    // MARK: Prompt flush of the address

    @Test("A change of source address is written promptly, without waiting for the interval")
    func addressChangeIsPrompt() async throws {
        let r = try rig(promptSpacing: 5)
        defer { Support.remove(r.cleanup) }
        _ = await r.store.resolve(BearerKey(r.key.key), from: "203.0.113.7")
        #expect(r.counter.count == 1)
        r.clock.advance(10)
        _ = await r.store.resolve(BearerKey(r.key.key), from: "198.51.100.2")
        #expect(r.counter.count == 2)
        let meta = try #require(try r.directory.keyMetadata().first)
        #expect(meta.lastUsedFrom == "198.51.100.2")
        #expect(meta.lastUsedAt == r.clock.now)
        #expect(meta.useCount == 2)
    }

    @Test("Prompt writes are spaced, so an address that flips on every request cannot force a write per request")
    func promptWritesAreSpaced() async throws {
        let r = try rig(promptSpacing: 5)
        defer { Support.remove(r.cleanup) }
        for index in 0..<200 {
            _ = await r.store.resolve(BearerKey(r.key.key), from: index.isMultiple(of: 2) ? "203.0.113.7" : "198.51.100.2")
        }
        #expect(r.counter.count == 1)
        r.clock.advance(6)
        _ = await r.store.resolve(BearerKey(r.key.key), from: "192.0.2.9")
        #expect(r.counter.count == 2)
        try await r.recorder.flush()
        #expect(try r.directory.keyMetadata().first?.lastUsedFrom == "192.0.2.9")
    }

    // MARK: Flush and the read API

    @Test("Until a flush, the file lags the memory; after one, the read API shows the last use and the count")
    func flushPublishes() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        for _ in 0..<5 { _ = await r.store.resolve(BearerKey(r.key.key)) }
        #expect(try r.directory.keyMetadata().first?.useCount == 0)
        r.clock.advance(7)
        try await r.recorder.flush()
        let meta = try #require(try r.directory.keyMetadata().first)
        #expect(meta.useCount == 5)
        #expect(meta.lastUsedAt == Date(timeIntervalSince1970: 1_800_000_000))
        #expect(meta.lastUsedFrom == nil)
        _ = await r.store.resolve(BearerKey(r.key.key))
        try await r.recorder.flush()
        #expect(try r.directory.keyMetadata().first?.lastUsedAt == r.clock.now)
        #expect(try r.directory.keyMetadata().first?.useCount == 6)
    }

    @Test("The usage file is owner-only, written atomically (no temporary left), and holds no key")
    func usageFileIsPrivate() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        _ = await r.store.resolve(BearerKey(r.key.key), from: "203.0.113.7")
        try await r.recorder.flush()
        #expect(Support.mode(of: r.path + "/keyusage") == 0o600)
        let names = try FileManager.default.contentsOfDirectory(atPath: r.path).sorted()
        // `verifiers.lock` since 0.16.0: the directory's lock, made by the first administrative change.
        #expect(names == ["keyusage", "subjects", "verifiers", "verifiers.lock"])
        let text = try Support.read(r.path + "/keyusage")
        #expect(!text.contains(r.key.key))
        #expect(!text.contains("<redacted>"))
    }

    @Test("A recorder started over an existing usage file carries its counts on")
    func countsSurviveARestart() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        for _ in 0..<3 { _ = await r.store.resolve(BearerKey(r.key.key), from: "203.0.113.7") }
        try await r.recorder.flush()
        let again = KeyUsageRecorder(directory: r.path, now: { r.clock.now })
        let store = try FileCredentialStore(directory: r.path, now: { r.clock.now }, usage: again)
        _ = await store.resolve(BearerKey(r.key.key), from: "203.0.113.7")
        try await again.flush()
        #expect(try r.directory.keyMetadata().first?.useCount == 4)
    }

    @Test("A usage file that is damaged is ignored, not fatal, and is replaced by the next flush")
    func damagedUsageFile() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        try SecureIdentityFiles.replace(r.path + "/keyusage", with: "not a usage file\n\u{0}\u{1}garbage garbage garbage\n")
        let again = KeyUsageRecorder(directory: r.path, now: { r.clock.now })
        let store = try FileCredentialStore(directory: r.path, now: { r.clock.now }, usage: again)
        #expect(try r.directory.keyMetadata().first?.useCount == 0)
        _ = await store.resolve(BearerKey(r.key.key))
        try await again.flush()
        #expect(try r.directory.keyMetadata().first?.useCount == 1)
    }

    @Test("A source address is bounded and cannot inject lines or fields into the file")
    func sourceIsSanitised() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        let hostile = "192.0.2.1\nabc 99 1 evil " + String(repeating: "x", count: 500)
        _ = await r.store.resolve(BearerKey(r.key.key), from: hostile)
        try await r.recorder.flush()
        let text = try Support.read(r.path + "/keyusage")
        #expect(text.split(whereSeparator: \.isNewline).filter { !$0.hasPrefix("#") }.count == 1)
        let shown = try #require(try r.directory.keyMetadata().first?.lastUsedFrom)
        #expect(shown.utf8.count <= 64)
        #expect(!shown.contains("\n"))
    }

    // MARK: Concurrency, timer, and the reloading store

    @Test("Two hundred concurrent requests are counted exactly")
    func concurrentCount() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        await withTaskGroup(of: Void.self) { group in
            for _ in 0..<200 { group.addTask { _ = await r.store.resolve(BearerKey(r.key.key), from: "203.0.113.7") } }
        }
        try await r.recorder.flush()
        #expect(try r.directory.keyMetadata().first?.useCount == 200)
    }

    @Test("The background timer flushes recorded use without anyone asking, and stops when told")
    func timerFlushes() async throws {
        let path = try Support.absentDirectory()
        defer { Support.remove((path as NSString).deletingLastPathComponent) }
        var generator = SplitMix64(seed: 1)
        let directory = IdentityDirectory(path: path)
        let key = try directory.create(first: SubjectSpec(id: "spinner", kind: .service), using: &generator)
        // A real clock and a short interval; the timer is what notices the interval has passed, with no request to do so.
        let recorder = KeyUsageRecorder(directory: path, flushInterval: 0.05)
        let store = try FileCredentialStore(directory: path, usage: recorder)
        await recorder.startAutoFlush()
        _ = await store.resolve(BearerKey(key.key))
        var seen = 0
        for _ in 0..<100 where seen == 0 {
            try await Task.sleep(for: .milliseconds(50))
            seen = try directory.keyMetadata().first?.useCount ?? 0
        }
        #expect(seen == 1)
        await recorder.stopAutoFlush()
        try await Task.sleep(for: .milliseconds(80))
        // With no timer, the request path is what notices the interval has passed.
        _ = await store.resolve(BearerKey(key.key))
        #expect(try directory.keyMetadata().first?.useCount == 2)
    }

    @Test("A ReloadingCredentialStore passes the recorder to every store it rebuilds, so counts survive a swap")
    func reloadingStoreKeepsCounting() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        let reloading = try ReloadingCredentialStore(directory: r.path, interval: 0, now: { r.clock.now }, usage: r.recorder)
        _ = await reloading.resolve(BearerKey(r.key.key), from: "203.0.113.7")
        var g = SplitMix64(seed: 77)
        _ = try r.directory.addKey(for: "spinner", expires: nil, using: &g)
        await reloading.reload()
        _ = await reloading.resolve(BearerKey(r.key.key), from: "203.0.113.7")
        try await r.recorder.flush()
        #expect(try r.directory.keyMetadata().first { $0.id == r.id }?.useCount == 2)
    }

    @Test("Last-used data and the revocation mark do not disturb each other: a flush never undoes a revoke")
    func flushDoesNotTouchVerifiers() async throws {
        let r = try rig()
        defer { Support.remove(r.cleanup) }
        _ = await r.store.resolve(BearerKey(r.key.key), from: "203.0.113.7")
        try r.directory.revokeKey(digestPrefix: r.id)
        _ = await r.store.resolve(BearerKey(r.key.key), from: "198.51.100.2")
        try await r.recorder.flush()
        let meta = try #require(try r.directory.keyMetadata().first)
        #expect(meta.status == .revoked)
        #expect(meta.useCount >= 1)
        #expect(!r.counter.paths.contains(r.path + "/verifiers"))
    }
}
