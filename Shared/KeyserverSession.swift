import CommonCrypto
import Foundation
import os.log

private let log = Logger(subsystem: "app.alp.Alp", category: "KeyserverPinning")

/// Thrown when a response exceeds the caller's size cap.
struct ResponseTooLargeError: Error {}

extension URLSession {
    /// Like `data(for:)` but aborts while streaming once more than `maxBytes`
    /// arrive, so a hostile host cannot make us buffer an unbounded body.
    func boundedData(for request: URLRequest, maxBytes: Int) async throws -> (Data, URLResponse) {
        let (bytes, response) = try await self.bytes(for: request)
        if response.expectedContentLength > Int64(maxBytes) {
            throw ResponseTooLargeError()
        }
        var data = Data()
        for try await byte in bytes {
            data.append(byte)
            if data.count > maxBytes {
                throw ResponseTooLargeError()
            }
        }
        return (data, response)
    }

    func boundedData(from url: URL, maxBytes: Int) async throws -> (Data, URLResponse) {
        try await boundedData(for: URLRequest(url: url), maxBytes: maxBytes)
    }
}

/// Session delegate that only follows https redirects that stay on the
/// original host. Anything else is returned to the caller as the 3xx response
/// (which every caller treats as a failure), so a server cannot bounce a
/// lookup to another host, or past the certificate pin.
class SameHostRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection _: HTTPURLResponse,
        newRequest request: URLRequest,
    ) async -> URLRequest? {
        guard let new = request.url, new.scheme == "https",
              let host = new.host?.lowercased(),
              host == task.originalRequest?.url?.host?.lowercased()
        else { return nil }
        return request
    }
}

/// URLSession configured with certificate pinning for keys.openpgp.org.
/// In the default (strict) mode a pin mismatch aborts the connection and
/// surfaces as `PinningError`; with strict mode off it falls back to standard
/// TLS and posts a notification so the UI can warn the user.
enum KeyserverSession {
    /// A pin mismatch in strict mode. Distinct from a network error so callers
    /// stop instead of falling through to unpinned sources.
    struct PinningError: Swift.Error, LocalizedError {
        var errorDescription: String? {
            String(
                localized: "The keyserver's certificate did not match Alp's pinned certificate; the connection was blocked.",
            )
        }
    }

    /// The pinned host.
    static let host = "keys.openpgp.org"

    /// Posted on the main actor when a keyserver connection succeeds but
    /// no certificate in the chain matches a pinned hash. The UI should
    /// surface a non-blocking warning. Object is the mismatched host (String).
    static let pinningDegradedNotification = Notification.Name("app.alp.Alp.keyserverPinningDegraded")

    /// App-group key for the "Strict Pinning" toggle. When true (the default),
    /// a pin mismatch cancels the TLS handshake instead of falling back to
    /// ATS. Users behind MITM proxies can turn it off in Settings.
    static let strictPinningDefaultsKey = "strictKeyserverPinning"

    /// Reads the strict-pinning toggle from the shared app group so both the
    /// main app and the Mail extension honor the same setting.
    static var isStrictPinningEnabled: Bool {
        UserDefaults(suiteName: BuildConfig.appGroup)?
            .object(forKey: strictPinningDefaultsKey) as? Bool ?? true
    }

    /// SHA-256 hashes of public key data (SecKeyCopyExternalRepresentation) for
    /// the chain serving keys.openpgp.org. Pinning above the leaf so 90-day LE
    /// renewals don't break; three levels deep so a rotation at any single
    /// level still matches another pin.
    ///
    /// When the KeyserverPinningTests canary fails
    /// (`TEST_RUNNER_ALP_RUN_NETWORK_TESTS=1`), it prints the current chain
    /// hashes. Before pinning a new value, verify the certificate against an
    /// authoritative source (https://letsencrypt.org/certs/) — do NOT pin
    /// whatever the network serves. The 2026-07 rotation revealed the previous
    /// "ISRG Root X2" pin had been mis-computed and never matched the real X2
    /// key, so the intended rotation resilience silently didn't exist.
    static let pinnedSPKIHashes: Set<Data> = {
        let base64Hashes = [
            // Let's Encrypt YE2 intermediate (current, verified 2026-07-24)
            "uVnyjs8i8IbTN0j/dhQYuoLYVYfhIa0bczhBt2SP4GQ=",
            // ISRG Root YE (new ISRG root, cross-signed by X2; survives
            // intermediate rotation within the YE hierarchy)
            "o8gmWo6hTNA1Y/ybI8g6rlbzT1YElMY4ivrLbjg5fyE=",
            // ISRG Root X2 — verified against letsencrypt.org/certs/isrg-root-x2.pem
            // (SHA-256 cert fingerprint 69:72:9B:8E:…:CB:14:70)
            "+QHt0j1IgBr88CsiSG197KRsbAlprQDohcvoe1Za45Y=",
        ]
        return Set(base64Hashes.compactMap { Data(base64Encoded: $0) })
    }()

    private static let pinningDelegate = PinningDelegate()

    /// Shared session with pinning delegate. Redirects off keys.openpgp.org
    /// are refused. Prefer `load(_:)` so a strict-mode pin failure is reported
    /// as `PinningError`.
    static let shared = URLSession(configuration: .ephemeral, delegate: pinningDelegate, delegateQueue: nil)

    /// Size-capped request over `session` (the pinned session by default).
    /// A pin failure in strict mode is rethrown as `PinningError`.
    static func load(
        _ request: URLRequest,
        session: URLSession = shared,
        maxBytes: Int,
    ) async throws -> (Data, URLResponse) {
        do {
            return try await session.boundedData(for: request, maxBytes: maxBytes)
        } catch
            where error is URLError && session === shared && isStrictPinningEnabled && pinningDelegate.failedRecently
        {
            throw PinningError()
        }
    }

    static func load(from url: URL, session: URLSession = shared, maxBytes: Int) async throws -> (Data, URLResponse) {
        try await load(URLRequest(url: url), session: session, maxBytes: maxBytes)
    }
}

private final class PinningDelegate: SameHostRedirectDelegate, @unchecked Sendable {
    /// Only post the degraded notification once per process to avoid spamming.
    private let hasNotified = OSAllocatedUnfairLock(initialState: false)
    private let lastStrictFailure = OSAllocatedUnfairLock<Date?>(initialState: nil)

    /// A cancelled handshake surfaces as a bare `URLError`; this tells the
    /// caller it was our pin check, not a plain network failure.
    var failedRecently: Bool {
        lastStrictFailure.withLock { $0.map { Date().timeIntervalSince($0) < 10 } ?? false }
    }

    func urlSession(
        _: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
    ) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              challenge.protectionSpace.host == KeyserverSession.host,
              let trust = challenge.protectionSpace.serverTrust
        else {
            return (.performDefaultHandling, nil)
        }

        // If no pins configured, fall back to standard ATS validation.
        guard !KeyserverSession.pinnedSPKIHashes.isEmpty else {
            return (.performDefaultHandling, nil)
        }

        // Evaluate the trust chain first.
        var cfError: CFError?
        guard SecTrustEvaluateWithError(trust, &cfError) else {
            return (.cancelAuthenticationChallenge, nil)
        }

        // Check each certificate in the chain for a matching hash.
        if let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate] {
            for cert in chain {
                if let publicKey = SecCertificateCopyKey(cert) {
                    var error: Unmanaged<CFError>?
                    if let keyData = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? {
                        let hash = SHA256.hash(keyData)
                        if KeyserverSession.pinnedSPKIHashes.contains(hash) {
                            return (.useCredential, URLCredential(trust: trust))
                        }
                    }
                }
            }
        }

        // Pin mismatch. In strict mode, cancel outright. Otherwise fall back
        // to standard ATS validation and notify the UI so the user is warned.
        let strict = KeyserverSession.isStrictPinningEnabled
        if strict {
            lastStrictFailure.withLock { $0 = Date() }
            log.error("Certificate pin mismatch for \(KeyserverSession.host) — strict pinning enabled, cancelling")
        } else {
            log.warning("Certificate pin mismatch for \(KeyserverSession.host) — falling back to standard TLS")
        }

        let shouldNotify = hasNotified.withLock { notified -> Bool in
            if notified {
                return false
            }
            notified = true
            return true
        }
        if shouldNotify {
            Task { @MainActor in
                NotificationCenter.default.post(
                    name: KeyserverSession.pinningDegradedNotification,
                    object: KeyserverSession.host,
                )
            }
        }

        return strict ? (.cancelAuthenticationChallenge, nil) : (.performDefaultHandling, nil)
    }
}

/// Minimal SHA-256 using CommonCrypto (available on all Apple platforms without extra imports).
private enum SHA256 {
    static func hash(_ data: Data) -> Data {
        var digest = [UInt8](repeating: 0, count: 32)
        _ = data.withUnsafeBytes { ptr in
            CC_SHA256(ptr.baseAddress, CC_LONG(data.count), &digest)
        }
        return Data(digest)
    }
}
