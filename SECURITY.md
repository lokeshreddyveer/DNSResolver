# Security policy

## Supported versions

| Version | Supported |
|---|---|
| `main` and the latest baseline tag (currently `build-66`) | Yes |
| Earlier builds | No |

## Reporting a vulnerability

Please report vulnerabilities **privately**, through GitHub's private vulnerability reporting: open the repository's
**Security** tab and choose **Report a vulnerability**. Do not open a public issue for a security problem.

Useful details:
- the app and extension build numbers (`CFBundleVersion`), the macOS version and the engine (Native or DNS proxy);
- the resolver and protocol, with any private profile identifiers removed;
- steps to reproduce, and what you observed (for example a packet capture showing traffic on port 53).

You can expect an acknowledgement within 7 days. Please allow time for a fix before disclosing publicly.

## Scope

In scope:
- plaintext DNS sent by the app or its extension, or a downgrade from an encrypted protocol;
- certificate or host-name verification bypasses;
- the XPC channel between the app and the extension (authentication, message validation);
- parsing of DNS messages, filter lists, profiles and imported configuration;
- filter-list downloads (redirects, size limits, name resolution).

The limitations in [What macOS does not let this app enforce](Documentation/Security/strict-encrypted-dns.md#what-macos-does-not-let-this-app-enforce) are documented platform behaviour. A report that shows one of
them happening in a new way, or a way to close one, is welcome.

## Security design

- Encrypted transports only. Plain DNS is refused by a single policy (`StrictPolicy`), and a source scan
  (`NoPlaintextPathTests`) fails the build's tests if a system name lookup, `URLSession` or port 53 appears in the engine.
- Resolvers are reached by IP address; certificates are verified for the resolver's host name, with no validation bypass in
  release builds. Test-only certificate anchors exist in DEBUG builds only.
- The app and the extension check each other's code signature on the XPC channel.
- No privileged helper, no VPN tunnel, no custom root certificates and no HTTPS interception.
- No query logging by default; host names and URLs are logged as private.

**The app is not leak-proof and not fully fail-closed.** See [Strict encrypted DNS policy](Documentation/Security/strict-encrypted-dns.md)
and the [threat model](Documentation/Security/threat-model.md).
