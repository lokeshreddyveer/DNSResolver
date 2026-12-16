import Foundation

/// Start and stop signals from the proxy extension to the app. NetworkExtension does not restart a running proxy when its
/// saved configuration changes, and it ignores a new start while the previous stop is still in progress, so the app has to
/// know when the extension has really stopped and really started. Darwin notifications carry no data (no query names, no
/// settings) and need no Mach service registration.
public enum ProxyLifecycle {
    public static let started = "com.dnsresolver.app.proxy.started"
    public static let stopped = "com.dnsresolver.app.proxy.stopped"

    public static func post(_ name: String) {
        CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(), CFNotificationName(name as CFString), nil, nil, true)
    }
}
