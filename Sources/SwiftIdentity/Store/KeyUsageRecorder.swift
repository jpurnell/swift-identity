import Foundation
#if canImport(os)
import os
#endif

/// One key's last-used data, as kept in memory and in the usage file.
struct KeyUsageEntry: Equatable, Sendable {
    var lastUsedAt: Date
    var count: Int
    var lastFrom: String?
}

/// The usage file: one line per key, `<digest> <last-used-at> <use-count> <last-from-or-dash>`.
///
/// It is its own file, beside `subjects` and `verifiers`, so that a flush never rewrites the files an administrator edits and the two
/// can never overwrite each other's changes. It holds digests, as `verifiers` does, and never a key.
enum KeyUsageFile {
    static let name = "keyusage"
    static let header = "# digest last-used-at use-count last-from-or-dash (written by KeyUsageRecorder; digests only)\n"

    /// Reads a usage file's text. A line that is not in the shape is skipped: the data is advisory, and a damaged line must not stop a
    /// service from authenticating.
    static func parse(_ text: String) -> [String: KeyUsageEntry] {
        let formatter = ISO8601DateFormatter()
        var found: [String: KeyUsageEntry] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard fields.count == 4, !fields[0].hasPrefix("#"), isDigest(fields[0]),
                  let date = formatter.date(from: fields[1]), let count = Int(fields[2]), count >= 0 else { continue }
            let from: String?
            if fields[3] == "-" {
                from = nil
            } else if let decoded = KeyAttributes.unescape(fields[3]) {
                from = decoded
            } else {
                continue
            }
            found[fields[0]] = KeyUsageEntry(lastUsedAt: date, count: count, lastFrom: from)
        }
        return found
    }

    static func encode(_ entries: [String: KeyUsageEntry]) -> String {
        let formatter = ISO8601DateFormatter()
        return header + entries.sorted { $0.key < $1.key }.map { digest, entry in
            "\(digest) \(formatter.string(from: entry.lastUsedAt)) \(entry.count) \(entry.lastFrom.map(KeyAttributes.escape) ?? "-")\n"
        }.joined()
    }

    /// The usage file in `directory`, or nothing if it is absent, is not an owner-only regular file, or cannot be read.
    static func read(directory: String) -> [String: KeyUsageEntry] {
        let path = directory + "/" + name
        guard SecureIdentityFiles.stamp(of: path) != nil else { return [:] }
        do {
            try SecureIdentityFiles.requireFile(path)
            return parse(try String(contentsOfFile: path, encoding: .utf8))
        } catch {
            // Advisory data: an unreadable file is a service that starts its counts again, never one that refuses to start. Said once
            // here so an operator can tell why the counts reset.
            #if canImport(os)
            Logger(subsystem: "org.roseclub.swiftidentity", category: "usage")
                .error("key usage file ignored: \(String(describing: error), privacy: .public)")
            #endif
            return [:]
        }
    }

    private static func isDigest(_ text: String) -> Bool {
        text.utf8.count == 64 && text.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
    }
}

/// Keeps what each key was last used for in memory, and writes it out about once a minute.
///
/// **Authenticating never waits on the disk.** ``FileCredentialStore`` tells this type about every verified key; that changes a
/// counter in memory and nothing else, so a service answering a thousand requests a second makes no thousand writes. The data
/// reaches `keyusage` in the identity directory when
///
/// - `flushInterval` (a minute by default) has passed since the last write, noticed by the next verified request, or by the
///   background timer if ``startAutoFlush()`` has been called;
/// - a request comes from a **source address that differs from the key's last one**, at most once per `promptSpacing`
///   (five seconds by default), so that "this key moved" is not a minute late but an address that changes on every request still
///   cannot force a write per request; or
/// - ``flush()`` is called, which a service does when it shuts down cleanly.
///
/// **A crash can lose up to a minute of this data**, and ``KeyMetadata/useCount`` and ``KeyMetadata/lastUsedAt`` are as old as the last
/// write. Nothing that decides whether a key authenticates lives here: it is advisory, so a damaged or missing file starts the counts
/// again and never stops anything.
///
/// Each write replaces the whole file atomically (a temporary file, flushed, then renamed; see ``SecureIdentityFiles/replace(_:with:)``),
/// owner-only, and holds digests and never a key. A failed write is logged, keeps the data in memory, and is tried again at the next
/// interval.
///
/// Give the same recorder to the ``FileCredentialStore`` or ``ReloadingCredentialStore`` that serves; a reloading store hands it to
/// every store it rebuilds, so counts survive a swap. Run one recorder per directory: two would overwrite each other's file.
public actor KeyUsageRecorder {
    typealias Writer = @Sendable (_ path: String, _ text: String) throws -> Void

    private let path: String
    private let interval: TimeInterval
    private let promptSpacing: TimeInterval
    private let clock: @Sendable () -> Date
    private let writer: Writer
    private var entries: [String: KeyUsageEntry]
    private var dirty = false
    private var lastFlush: Date
    private var lastWrite: Date?
    private var timer: Task<Void, Never>?

    /// Creates a recorder over the identity directory, carrying on from the counts its usage file holds.
    /// - Parameters:
    ///   - directory: The absolute path of the identity directory.
    ///   - flushInterval: The longest the file may lag the memory while requests arrive. One minute by default.
    ///   - promptSpacing: The least time between writes made because a source address changed. Five seconds by default.
    ///   - now: The clock, which a test moves.
    public init(
        directory: String, flushInterval: TimeInterval = 60, promptSpacing: TimeInterval = 5,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.init(
            directory: directory, flushInterval: flushInterval, promptSpacing: promptSpacing, now: now,
            writer: { path, text in try SecureIdentityFiles.replace(path, with: text) })
    }

    /// The designated initializer, with the write as a seam so a test can count it.
    init(
        directory: String, flushInterval: TimeInterval, promptSpacing: TimeInterval,
        now: @escaping @Sendable () -> Date, writer: @escaping Writer
    ) {
        self.path = directory + "/" + KeyUsageFile.name
        self.interval = flushInterval
        self.promptSpacing = promptSpacing
        self.clock = now
        self.writer = writer
        self.entries = KeyUsageFile.read(directory: directory)
        self.lastFlush = now()
    }

    /// Counts one verified use of the key with this digest, in memory. Writes only when the rules above say a write is due.
    func recordUse(of digest: String, from source: String?) {
        let moment = clock()
        var entry = entries[digest] ?? KeyUsageEntry(lastUsedAt: moment, count: 0, lastFrom: nil)
        entry.count += 1
        entry.lastUsedAt = moment
        var moved = false
        if let clean = Self.sanitized(source), clean != entry.lastFrom {
            entry.lastFrom = clean
            moved = true
        }
        entries[digest] = entry
        dirty = true
        let promptAllowed = lastWrite.map { moment.timeIntervalSince($0) >= promptSpacing } ?? true
        let due = timer == nil && moment.timeIntervalSince(lastFlush) >= interval
        if (moved && promptAllowed) || due { flushLoggingFailure(at: moment) }
    }

    /// Writes what is in memory now, if anything changed since the last write.
    /// - Throws: ``SecureIdentityFiles/Failure`` if the file could not be written; the data stays in memory.
    public func flush() throws {
        try write(at: clock())
    }

    /// Starts a background timer that writes recorded use every `flushInterval`, so that data from a burst of requests that then stops
    /// is not left in memory. Without it, a write waits for the next verified request. Calling it twice does nothing.
    public func startAutoFlush() {
        guard timer == nil else { return }
        let seconds = max(interval, 0.001)
        timer = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(seconds))
                guard !Task.isCancelled, let self else { return }
                await self.timerFired()
            }
        }
    }

    /// Stops the timer. Recorded use is then written by the next verified request after the interval, or by ``flush()``.
    public func stopAutoFlush() {
        timer?.cancel()
        timer = nil
    }

    private func timerFired() {
        guard timer != nil else { return }
        flushLoggingFailure(at: clock())
    }

    private func write(at moment: Date) throws {
        guard dirty else { return }
        try writer(path, KeyUsageFile.encode(entries))
        dirty = false
        lastFlush = moment
        lastWrite = moment
    }

    private func flushLoggingFailure(at moment: Date) {
        do {
            try write(at: moment)
        } catch {
            // Tried again at the next interval, not at the next request, so a full disk costs one failed write a minute and not one per
            // request. What failed is the file's path and the reason, never its contents.
            lastFlush = moment
            #if canImport(os)
            Logger(subsystem: "org.roseclub.swiftidentity", category: "usage")
                .error("key usage could not be written; keeping it in memory: \(String(describing: error), privacy: .public)")
            #endif
        }
    }

    /// A source address cut to 64 bytes of visible ASCII, anything else replaced by `?`, so it can neither inject a field or a line
    /// into the file nor grow it. Empty becomes `nil`.
    static func sanitized(_ source: String?) -> String? {
        guard let source else { return nil }
        let cleaned = source.utf8.prefix(64).map { $0 > 0x20 && $0 < 0x7F ? Character(Unicode.Scalar($0)) : "?" }
        return cleaned.isEmpty ? nil : String(cleaned)
    }
}
