import Foundation
import Network
import Security

/// The one TLS configuration every encrypted connection of the app uses (P5-C1, BCP 195: RFC 9325 as updated by RFC 9852 and
/// RFC 10015). It changes only what is offered, never how the server is authenticated: certificate trust stays the system's full
/// chain, validity and host-name evaluation for the configured server name.
enum TLSPolicy {
    /// The TLS 1.2 suites offered: ephemeral ECDH key exchange with an AEAD cipher only, in the system's own preference order. These
    /// are RFC 9325 section 4.2's four recommended AES-GCM suites plus the two ChaCha20-Poly1305 equivalents. Static RSA key transport,
    /// finite-field DH, 3DES and CBC suites are not offered (RFC 9325 section 4.1, RFC 10015). The TLS 1.3 suites are left to the
    /// system: naming TLS 1.2 suites does not change the TLS 1.3 list (checked by Phase5BatchCTests on every run).
    static let tls12Suites: [tls_ciphersuite_t] = [
        .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384, .ECDHE_RSA_WITH_AES_128_GCM_SHA256, .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ]

    /// TLS over TCP (DoT, DoH over HTTP/1.1 and HTTP/2, the ODoH relay and target configuration, list downloads): TLS 1.2 the minimum,
    /// nothing older ever offered or accepted. No maximum is set: the system offers TLS 1.3 first and it is used whenever the server
    /// has it (a cap would only shut out a later version). There is no retry with a weaker configuration.
    static func applyTCP(_ options: sec_protocol_options_t) {
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv12)
        for suite in tls12Suites { sec_protocol_options_append_tls_ciphersuite(options, suite) }
    }

    /// QUIC (DoQ, DoH3) carries TLS 1.3 only (RFC 9001); stated here so the requirement is explicit rather than implied.
    static func applyQUIC(_ options: sec_protocol_options_t) {
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv13)
    }
}
