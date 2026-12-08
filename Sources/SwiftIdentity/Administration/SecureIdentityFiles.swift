import Foundation
import SwiftSecureFileStore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// The file-system rules for identity files: owner-only, owned by the user running the service, never reached through a
/// symbolic link, and written so that a reader sees the old file or the new one and never half of either.
///
/// ``FileCredentialStore`` applies its own checks when it reads; this is the other half, for a service that also *changes* the
/// files while it runs, and for the stamps it uses to notice that someone else did.
///
/// A thin wrapper over `SwiftSecureFileStore` (Phase B of that package's own proposal): every rule enforced here is
/// `SecureFileStore`'s, not reimplemented. `Stamp` and `Failure` stay as this type's own names rather than re-exporting
/// `FileStamp`/`FileStoreError` directly, because they were this package's public API before that package existed, and
/// every existing caller in this module and its consumers already matches on them by name.
public enum SecureIdentityFiles {

    /// A file's identity and modification time, to notice that it changed.
    ///
    /// A replaced file has a new inode, so a change is seen even when the size and the clock's second are the same.
    public struct Stamp: Equatable, Sendable {
        /// The file's inode.
        public let inode: UInt64
        /// The file's size in bytes.
        public let size: Int64
        /// Whole seconds of the modification time.
        public let seconds: Int
        /// The nanoseconds past that second.
        public let nanoseconds: Int

        fileprivate init(_ stamp: FileStamp) {
            inode = stamp.inode
            size = stamp.size
            seconds = stamp.seconds
            nanoseconds = stamp.nanoseconds
        }
    }

    /// Why a path was refused. Each case names the path, never its contents.
    public enum Failure: Error, Equatable, Sendable {
        /// The path was relative, or climbed upwards; identity files are named absolutely.
        case unsafePath(String)
        /// The path could not be read: it is not there, it could not be opened, or it could not be written.
        case unreadable(String)
        /// The path is a symbolic link, whatever it points to.
        case symbolicLink(String)
        /// A directory where a file was expected, or a file where a directory was.
        case wrongKind(String)
        /// The path belongs to another user.
        case notOwned(String)
        /// The path can be entered or read by group or others.
        case permissive(String)
        /// Something is already at the path.
        case alreadyExists(String)

        /// `SecureFileStore` only ever throws `FileStoreError`; this is the one place that maps it onto this type's own,
        /// pre-existing `Failure` cases, so every caller that already matches on `Failure` by name keeps working unchanged.
        /// `.tooLarge` never reaches here (this type caps no read size), `.lockUnavailable` reaches here only for callers
        /// that don't tell a held lock from any other refusal (the ones that do use `LockFailure`, below), and
        /// `.writeFailed` folds into `.unreadable`, the case `replace`'s own write/rename failures already used.
        fileprivate init(_ error: FileStoreError) {
            switch error {
            case .unsafePath(let path): self = .unsafePath(path)
            case .unreadable(let path): self = .unreadable(path)
            case .symbolicLink(let path): self = .symbolicLink(path)
            case .wrongKind(let path): self = .wrongKind(path)
            case .notOwned(let path): self = .notOwned(path)
            case .permissive(let path): self = .permissive(path)
            case .alreadyExists(let path): self = .alreadyExists(path)
            case .writeFailed(let path): self = .unreadable(path)
            case .lockUnavailable(let path), .tooLarge(let path): self = .unreadable(path)
            }
        }
    }

    /// A path's modification stamp, or `nil` if there is nothing there (a link is itself, not what it points to).
    public static func stamp(of path: String) -> Stamp? {
        SecureFileStore.stamp(of: path).map(Stamp.init)
    }

    /// Refuses a path that is not an owner-only directory owned by this user.
    /// - Throws: ``Failure``.
    public static func requireDirectory(_ path: String) throws(Failure) {
        do throws(FileStoreError) { try SecureFileStore.requireDirectory(path) } catch { throw Failure(error) }
    }

    /// Refuses a path that is not an owner-only regular file owned by this user.
    /// - Throws: ``Failure``.
    public static func requireFile(_ path: String) throws(Failure) {
        do throws(FileStoreError) { try SecureFileStore.requireFile(path) } catch { throw Failure(error) }
    }

    /// Creates a directory that only the owner can enter, whatever the umask says. The parent must exist.
    /// - Throws: ``Failure/alreadyExists(_:)`` if something is there, otherwise ``Failure``.
    public static func makeDirectory(_ path: String) throws(Failure) {
        do throws(FileStoreError) { try SecureFileStore.makeDirectory(path) } catch { throw Failure(error) }
    }

    /// Writes `text` as a whole: to a new file only the owner can open, flushed, then renamed over the target.
    ///
    /// The new file is created exclusively and without following a link, so a planted link at its name is a failure and never a
    /// write through it. A link at the *target* is replaced by the file, and what it pointed to is untouched. A failure leaves no
    /// temporary file behind.
    /// - Throws: ``Failure``.
    public static func replace(_ path: String, with text: String) throws(Failure) {
        do throws(FileStoreError) { try SecureFileStore.replace(path, with: Data(text.utf8)) } catch { throw Failure(error) }
    }

    // MARK: - For the writers in this package

    /// Why a lock wasn't taken.
    enum LockFailure: Error, Equatable, Sendable {
        /// Another writer held it for the whole wait, or the lock file couldn't be opened.
        case unavailable(String)
        /// The lock file itself was refused: owned by someone else, or not a safe path.
        case refused(Failure)

        fileprivate init(_ error: FileStoreError) {
            switch error {
            case .lockUnavailable(let path): self = .unavailable(path)
            default: self = .refused(Failure(error))
            }
        }
    }

    /// An exclusive cross-process lock, held until ``release()`` or until this value is dropped.
    final class HeldLock {
        private let lock: FileStoreLock

        fileprivate init(_ lock: FileStoreLock) { self.lock = lock }

        /// Releases the lock. Safe to call more than once.
        func release() { lock.release() }
    }

    /// Waits up to `timeout` for the exclusive lock at `path`, blocking the calling thread.
    /// - Throws: ``LockFailure``.
    static func lock(_ path: String, timeout: Duration) throws(LockFailure) -> HeldLock {
        do throws(FileStoreError) { return HeldLock(try FileStoreLock(path: path, timeout: timeout)) } catch { throw LockFailure(error) }
    }

    /// Runs `body` holding the exclusive lock at `path`, waiting up to `timeout` for it without blocking a thread.
    /// - Throws: ``LockFailure``, if the lock wasn't taken; `body` did not run.
    static func locked<T: Sendable>(_ path: String, timeout: Duration, _ body: () -> T) async throws(LockFailure) -> T {
        let lock: FileStoreLockAsync
        do throws(FileStoreError) { lock = try await FileStoreLockAsync(path: path, timeout: timeout) } catch { throw LockFailure(error) }
        let result = body()
        await lock.release()
        return result
    }

    /// Reads a file as one operation with its checks: owner-only, owned by this user, not a link, and UTF-8.
    /// - Throws: ``Failure``.
    static func read(_ path: String) throws(Failure) -> String {
        let data: Data
        do throws(FileStoreError) { data = try SecureFileStore.read(path) } catch { throw Failure(error) }
        guard let text = String(data: data, encoding: .utf8) else { throw .unreadable(path) }
        return text
    }

    /// Whether this process may replace `file` inside `directory`: it can create files in the directory, and the file's
    /// owner has not marked the file itself read-only. A rename would replace a read-only file all the same, which is
    /// why the mark is honoured here and not left to the file system.
    static func isWritable(file: String, inDirectory directory: String) -> Bool {
        guard access(directory, W_OK) == 0 else { return false }
        var info = stat()
        guard lstat(file, &info) == 0 else { return false }
        return Int(info.st_mode) & 0o200 != 0
    }
}
