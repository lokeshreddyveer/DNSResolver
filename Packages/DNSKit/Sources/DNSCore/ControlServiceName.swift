import Foundation
#if os(macOS)
import Security
#endif

/// The one rule for the control channel's Mach service name (D37-01).
///
/// macOS registers a Network Extension's XPC endpoint from `NEMachServiceName` in the extension's signed Info.plist. When an
/// upgraded extension keeps the same name, launchd can register the new job while the old job still owns the endpoint ("The
/// endpoint … already exists and is owned by …", seen on build 41); the new job then has no endpoint and the control channel is
/// gone until the job is registered again. Apple DTS tracks this as FB17032197 and discusses a unique service name per update
/// (developer.apple.com/forums/thread/779395). So the name carries the extension's build: `<signed app group>.xpc.b<build>`.
/// A UI-only release keeps the extension build, so it keeps the name and replaces nothing.
///
/// The build setting in project.yml (`NEMachServiceName`) writes exactly this format; the app reads the value from the embedded
/// extension's signed Info.plist and accepts it only after `validate` checks it against its own signed app groups.
public enum ControlServiceName {
    /// The app group both targets are signed with (`com.apple.security.application-groups`). The name must start with it.
    public static let appGroup = "X4MH29QNRS.group.com.dnsresolver.app"
    /// launchd/bootstrap limit: BOOTSTRAP_MAX_NAME_LEN is 128 bytes including the terminator.
    public static let maxLength = 127
    static let infix = ".xpc.b"

    public static func name(appGroup: String = appGroup, extensionBuild: String) -> String { appGroup + infix + extensionBuild }

    public enum Issue: Error, Equatable, Sendable, CustomStringConvertible {
        case missing
        case invalidCharacters
        case tooLong(Int)
        case notUnderSignedAppGroup
        case buildMismatch(expected: String, found: String)
        public var description: String {
            switch self {
            case .missing: "The embedded DNS proxy declares no control service name."
            case .invalidCharacters: "The DNS proxy's control service name contains characters macOS does not allow."
            case .tooLong(let n): "The DNS proxy's control service name is \(n) bytes; macOS allows \(ControlServiceName.maxLength)."
            case .notUnderSignedAppGroup: "The DNS proxy's control service name is not under this app's signed app group."
            case .buildMismatch(let e, let f): "The DNS proxy's control service name is for build \(f), but the embedded proxy is build \(e)."
            }
        }
    }

    /// Accepts `declared` only if it is well formed, fits, starts with one of `appGroups` and is exactly the name for `extensionBuild`.
    public static func validate(_ declared: String?, appGroups: [String], extensionBuild: String) -> Result<String, Issue> {
        guard let n = declared, !n.isEmpty else { return .failure(.missing) }
        guard n.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A) || $0 == 0x2E || $0 == 0x2D || $0 == 0x5F })
        else { return .failure(.invalidCharacters) }
        guard n.utf8.count <= maxLength else { return .failure(.tooLong(n.utf8.count)) }
        guard let group = appGroups.first(where: { n.hasPrefix($0 + ".") }) else { return .failure(.notUnderSignedAppGroup) }
        let expected = name(appGroup: group, extensionBuild: extensionBuild)
        guard n == expected else {
            let found = n.hasPrefix(group + infix) ? String(n.dropFirst((group + infix).count)) : n
            return .failure(.buildMismatch(expected: extensionBuild, found: found))
        }
        return .success(n)
    }

    /// The app groups this process is signed with (empty when unsigned, for example in package tests).
    public static func signedAppGroups() -> [String] {
        #if os(macOS)
        guard let task = SecTaskCreateFromSelf(nil),
              let v = SecTaskCopyValueForEntitlement(task, "com.apple.security.application-groups" as CFString, nil) else { return [] }
        return (v as? [String]) ?? []
        #else
        return []
        #endif
    }

    /// The name and build declared by the extension bundle at `url` (its signed Info.plist).
    public static func declared(inExtensionAt url: URL) -> (name: String?, build: String?) {
        let b = Bundle(url: url)
        let ne = b?.object(forInfoDictionaryKey: "NetworkExtension") as? [String: Any]
        return (ne?["NEMachServiceName"] as? String, b?.object(forInfoDictionaryKey: "CFBundleVersion") as? String)
    }
}
