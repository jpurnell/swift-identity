#if canImport(os)
import os
#endif
import Foundation

/// Replaces one passphrase line in a verifiers file, under the directory's lock.
///
/// The one path by which a running store writes the file it reads. Nothing here decides *whether*
/// to upgrade, or derives anything: it is handed the stored form that was verified against and
/// the stored form that replaces it, and it moves the file from one to the other or leaves it
/// exactly as it was.
struct VerifiersUpgrade: Sendable {

    /// The parts a test replaces.
    struct Seams: Sendable {
        /// The write. ``SecureIdentityFiles/replace(_:with:)`` unless a test makes it fail.
        var replace: @Sendable (String, String) throws(SecureIdentityFiles.Failure) -> Void = { path, text throws(SecureIdentityFiles.Failure) in
            try SecureIdentityFiles.replace(path, with: text)
        }
        /// Runs after the file was read and checked and before it is written, under the lock.
        var beforeReplace: @Sendable () -> Void = {}
    }

    /// What a replacement came to.
    enum Outcome: Sendable, Equatable {
        /// The line was replaced.
        case replaced
        /// No line holds the old stored form any more. Nothing was written.
        case superseded
        /// Another writer held the lock. Nothing was written.
        case busy
        /// Nothing was written, and why.
        case failed(PassphraseUpgrade.Failure)
    }

    let directory: String
    let seams: Seams

    private var subjectsPath: String { directory + "/" + FileCredentialStore.subjectsFile }
    private var verifiersPath: String { directory + "/" + FileCredentialStore.verifiersFile }
    private var lockPath: String { directory + "/" + FileCredentialStore.lockFile }

    /// Whether the file can be replaced at all, and whether it still holds the line: looked at
    /// without the lock, before anything is derived, so a store that is behind its file or can't
    /// write it doesn't pay for a digest it would throw away.
    ///
    /// - Returns: Nil to go on, or the outcome that ends the upgrade here.
    func precheck(subjectID: String, old: String) -> Outcome? {
        guard SecureIdentityFiles.isWritable(file: verifiersPath, inDirectory: directory) else { return .failed(.readOnly) }
        do throws(SecureIdentityFiles.Failure) {
            let text = try readChecked()
            return Self.replacing(old, with: old, for: subjectID, in: text) == nil ? .superseded : nil
        } catch {
            return .failed(.files(error))
        }
    }

    /// Replaces the passphrase line of `subjectID` whose stored form is exactly `old` with `new`.
    ///
    /// The lock is tried once. Under it: read both files, substitute, confirm with `wouldLoad` that the result is a
    /// pair of files the store would start on, confirm the file is still the one that was read,
    /// and replace it whole. Every byte outside the one field is carried over.
    ///
    /// - Parameters:
    ///   - subjectID: The subject whose line it is.
    ///   - old: The stored form that was verified against.
    ///   - new: The stored form that replaces it.
    ///   - wouldLoad: Whether a store would load from this roster text and this verifiers text.
    /// - Returns: What happened.
    func replace(
        subjectID: String, old: String, new: String, wouldLoad: @Sendable (String, String) -> Bool
    ) async -> Outcome {
        do throws(SecureIdentityFiles.LockFailure) {
            // One attempt and no wait: a sign-in is not held up by another writer.
            return try await SecureIdentityFiles.locked(lockPath, timeout: .zero) {
                replaceLocked(subjectID: subjectID, old: old, new: new, wouldLoad: wouldLoad)
            }
        } catch {
            // The path of the lock, and why: nothing of the passphrase or of either stored form is in this error.
            #if canImport(os)
            Logger(subsystem: "org.roseclub.swiftidentity", category: "upgrade")
                .info("passphrase upgrade not written, the lock was not taken: \(String(describing: error), privacy: .public)")
            #endif
            switch error {
            case .unavailable: return .busy
            case .refused(let failure): return .failed(.files(failure))
            }
        }
    }

    private func replaceLocked(
        subjectID: String, old: String, new: String, wouldLoad: (String, String) -> Bool
    ) -> Outcome {
        do throws(SecureIdentityFiles.Failure) {
            let stamp = SecureIdentityFiles.stamp(of: verifiersPath)
            let verifiers = try readChecked()
            guard let replaced = Self.replacing(old, with: new, for: subjectID, in: verifiers) else { return .superseded }
            let subjects = try SecureIdentityFiles.read(subjectsPath)
            guard wouldLoad(subjects, replaced) else { return .failed(.wouldNotLoad) }
            seams.beforeReplace()
            // A writer that takes no lock (an editor, an older administration tool) may have replaced the file since it
            // was read. Its change is newer than what was read, so it stands and this upgrade waits for the next sign-in.
            guard SecureIdentityFiles.stamp(of: verifiersPath) == stamp else { return .failed(.changedDuringUpgrade) }
            try seams.replace(verifiersPath, replaced)
            return .replaced
        } catch {
            return .failed(.files(error))
        }
    }

    /// The verifiers file's text, after the directory and the file pass ``SecureIdentityFiles``.
    private func readChecked() throws(SecureIdentityFiles.Failure) -> String {
        try SecureIdentityFiles.requireDirectory(directory)
        return try SecureIdentityFiles.read(verifiersPath)
    }

    /// `text` with the third field of every passphrase line of `subjectID` that is exactly `old`
    /// replaced by `new`, or nil if there is no such line.
    ///
    /// The text is walked, not split: each line terminator is carried over as the character it
    /// was (a carriage return and line feed are one `Character`, and stay one), and a line that
    /// isn't the one sought is appended as the very substring it was. So comments, blank lines,
    /// other subjects, whichever terminators the file uses and a missing final one all survive.
    /// Lines end where ``FileCredentialStore`` ends them, at any newline character.
    static func replacing(_ old: String, with new: String, for subjectID: String, in text: String) -> String? {
        var found = false
        var result = ""
        result.reserveCapacity(text.utf8.count + new.utf8.count)
        var lineStart = text.startIndex

        func append(_ line: Substring) {
            guard let field = thirdField(of: line, subjectID: subjectID), line[field] == old else {
                result += line
                return
            }
            found = true
            result += line[..<field.lowerBound]
            result += new
            result += line[field.upperBound...]
        }

        for index in text.indices where text[index].isNewline {
            append(text[lineStart..<index])
            result.append(text[index])
            lineStart = text.index(after: index)
        }
        append(text[lineStart...])
        return found ? result : nil
    }

    /// Where the stored form sits in a line, if the line is a passphrase line of `subjectID`: fields are separated by
    /// whitespace, as ``FileCredentialStore`` reads them, and a line starting with `#` is a comment.
    private static func thirdField(of line: Substring, subjectID: String) -> Range<Substring.Index>? {
        var fields: [Range<Substring.Index>] = []
        var start: Substring.Index?
        for index in line.indices {
            if line[index].isWhitespace {
                if let begun = start { fields.append(begun..<index) }
                start = nil
            } else if start == nil {
                start = index
            }
            if fields.count == 3 { break }
        }
        if fields.count < 3, let begun = start { fields.append(begun..<line.endIndex) }
        guard fields.count >= 3, !line[fields[0]].hasPrefix("#"),
              line[fields[0]] == subjectID, line[fields[1]] == Passphrase.kind else { return nil }
        return fields[2]
    }
}
