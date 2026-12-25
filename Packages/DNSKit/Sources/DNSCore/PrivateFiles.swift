import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Owner-only storage for the files the app and its extension write for themselves: directories 0700, files 0600.
///
/// What this protects against: other user accounts on the same Mac reading resolver identifiers, filter rules or policy files.
/// What it does not protect against: software running under the same user account (it has the owner's own access), and an
/// administrator or root, who can read any file whatever its mode. It is a confidentiality measure between accounts, not a
/// sandbox and not encryption.
///
/// Rules: a symbolic link is never followed and never changed, ownership is never changed, an entry owned by someone else is
/// left as it is, and only access for others is removed: a loose file keeps the owner's read and write bits as they were (0644
/// becomes 0600, 0444 becomes 0400), a loose folder keeps the owner's bits (0755 becomes 0700).
public enum PrivateFiles {
    public static let directoryMode: mode_t = 0o700
    public static let fileMode: mode_t = 0o600
    /// Records that `secureOnce` tightened a store, so later launches cost one `lstat` instead of a walk.
    public static let markerName = ".private-v1"

    /// Messages name no path: a store's location can carry the user's account name.
    public enum Failure: LocalizedError, Equatable, CustomStringConvertible {
        case symbolicLink, wrongKind, notOwned, system(Int32)
        public var errorDescription: String? { description }
        public var description: String {
            switch self {
            case .symbolicLink: "the location is a symbolic link"
            case .wrongKind: "the location is not the expected kind of file"
            case .notOwned: "the location belongs to another account"
            case .system(let e): String(cString: strerror(e))
            }
        }
    }

    // MARK: Directories

    /// Creates `dir` owner-only, or tightens an existing one of ours. A symbolic link, a non-directory, or a loose directory owned
    /// by another account is refused with an error and left untouched.
    /// `owner` is the account the folder must belong to before its mode is changed: the running process, except in tests.
    public static func prepareDirectory(_ dir: URL, owner: uid_t = geteuid()) throws {
        var s = stat()
        if lstat(dir.path, &s) != 0 {
            guard errno == ENOENT else { throw Failure.system(errno) }
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: Int(directoryMode)])
            guard lstat(dir.path, &s) == 0 else { throw Failure.system(errno) }
        }
        try tighten(dir.path, s, directory: true, owner: owner)
    }

    /// The app's own folder in the user's Library: as `prepareDirectory`, except that a folder the user replaced with a symbolic
    /// link, or one owned by another account, is used as it is with its permissions untouched. The app runs as the user, so
    /// following the user's own link grants nothing new, and refusing it would lose the user's lists. Throws only when the folder
    /// cannot be created at all.
    public static func prepareUserDirectory(_ dir: URL, owner: uid_t = geteuid()) throws {
        do { try prepareDirectory(dir, owner: owner) }
        catch Failure.symbolicLink, Failure.notOwned { try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true) }
    }

    // MARK: Files

    /// Replaces `url` atomically and leaves it owner-only. Foundation writes a temporary file in the same directory, flushes it,
    /// keeps the old file's mode and renames it over the old name, so a reader sees the old contents or the new ones, never a
    /// partial file; a symbolic link at `url` is replaced, never followed. A new file is made owner-only right after the rename,
    /// inside a directory that `prepareDirectory` has already made owner-only.
    ///
    /// Throws only when the data could not be written. Returns false when the data was written but the file could not be made
    /// owner-only: the save itself succeeded, and callers must not report it as failed or roll anything back.
    @discardableResult
    public static func write(_ data: Data, to url: URL) throws -> Bool {
        try data.write(to: url, options: .atomic)
        return makePrivate(url)
    }

    /// Removes group and other access from a regular file of ours. False for a symbolic link, another kind of entry, an entry
    /// owned by another account, or a failed `chmod`; true when the file is owner-only afterwards.
    @discardableResult
    public static func makePrivate(_ url: URL, owner: uid_t = geteuid()) -> Bool {
        var s = stat()
        guard lstat(url.path, &s) == 0 else { return false }
        return (try? tighten(url.path, s, directory: false, owner: owner)) != nil
    }

    // MARK: One-time tightening of an existing store

    public struct Tightening: Equatable, Sendable {
        /// False when the store was already marked, is missing, or is not a real directory: nothing was examined.
        public var ran = false
        public var changed = 0
        public var skipped = 0      // symbolic links, other kinds of entry, entries owned by another account
        public var failed = 0
        public init() {}
    }

    /// Tightens everything under `dir` once: directories 0700 and files 0600, never following a symbolic link and never changing
    /// ownership. A marker file then records that it ran; later calls check the marker with one `lstat` and return. Nothing is
    /// deleted or rewritten, so settings and contents are kept whatever happens; a failure is counted, never fatal.
    @discardableResult
    public static func secureOnce(_ dir: URL, maxDepth: Int = 4, owner: uid_t = geteuid()) -> Tightening {
        var r = Tightening()
        var s = stat()
        let marker = dir.appendingPathComponent(markerName)
        if lstat(marker.path, &s) == 0 { return r }
        guard lstat(dir.path, &s) == 0, s.st_mode & S_IFMT == S_IFDIR else { return r }
        r.ran = true
        walk(dir.path, depth: 0, maxDepth: maxDepth, owner: owner, into: &r)
        _ = try? write(Data(), to: marker)
        return r
    }

    // MARK: Internals

    private static func tighten(_ path: String, _ s: stat, directory: Bool, owner: uid_t) throws {
        let kind = s.st_mode & S_IFMT
        if kind == S_IFLNK { throw Failure.symbolicLink }
        guard kind == (directory ? S_IFDIR : S_IFREG) else { throw Failure.wrongKind }
        guard s.st_mode & 0o077 != 0 else { return }                       // already owner-only
        guard s.st_uid == owner else { throw Failure.notOwned }
        // AT_SYMLINK_NOFOLLOW: if the entry were swapped for a link since the lstat, the link itself is changed, never its target.
        // A file keeps only the owner's read and write bits (a link's 0755 must not leave an executable data file); a folder keeps
        // the owner's three bits.
        let target = s.st_mode & (directory ? 0o700 : 0o600)
        if fchmodat(AT_FDCWD, path, target, AT_SYMLINK_NOFOLLOW) != 0 { throw Failure.system(errno) }
    }

    private static func walk(_ path: String, depth: Int, maxDepth: Int, owner: uid_t, into r: inout Tightening) {
        var s = stat()
        guard lstat(path, &s) == 0 else { r.failed += 1; return }
        let kind = s.st_mode & S_IFMT
        guard kind == S_IFDIR || kind == S_IFREG else { r.skipped += 1; return }   // links and anything unusual are left alone
        if s.st_mode & 0o077 != 0 {
            do { try tighten(path, s, directory: kind == S_IFDIR, owner: owner); r.changed += 1 }
            catch Failure.notOwned { r.skipped += 1 }
            catch { r.failed += 1 }
        }
        guard kind == S_IFDIR, depth < maxDepth else { return }
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: path) else { r.failed += 1; return }
        for name in names { walk(path + "/" + name, depth: depth + 1, maxDepth: maxDepth, owner: owner, into: &r) }
    }
}
