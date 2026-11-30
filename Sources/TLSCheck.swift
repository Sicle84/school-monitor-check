import Foundation
import Security

/// Result of probing one HTTPS site.
struct TLSResult {
    enum Outcome { case normal, intercepted, failed }
    let host: String
    let outcome: Outcome
    /// Name of the top certificate in the chain (who vouched for the site).
    let issuer: String
    let error: String?
}

/// Connects to a site and checks whether its certificate chain ends at one of
/// Apple's built-in public root certificates. If the connection only succeeds
/// because of a root certificate an administrator installed, something on the
/// network or Mac is decrypting HTTPS traffic ("SSL inspection").
/// No page content is downloaded: the connection is cancelled after the handshake.
final class TLSProbe: NSObject, URLSessionDelegate, @unchecked Sendable {
    private var captured: (outcome: TLSResult.Outcome, issuer: String)?
    private let lock = NSLock()
    var result: (outcome: TLSResult.Outcome, issuer: String)? { lock.withLock { captured } }

    /// DER data of every certificate with admin- or user-level trust settings.
    static let customTrustedCertData: Set<Data> = {
        var out = Set<Data>()
        for domain in [SecTrustSettingsDomain.admin, .user] {
            var certs: CFArray?
            if SecTrustSettingsCopyCertificates(domain, &certs) == errSecSuccess,
               let list = certs as? [SecCertificate] {
                for c in list { out.insert(SecCertificateCopyData(c) as Data) }
            }
        }
        return out
    }()

    static func check(host: String) async -> TLSResult {
        let probe = TLSProbe()
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 12
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        let session = URLSession(configuration: config, delegate: probe, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        var req = URLRequest(url: URL(string: "https://\(host)/")!)
        req.httpMethod = "HEAD"
        var errText: String?
        do {
            _ = try await session.data(for: req)
        } catch {
            errText = (error as NSError).localizedDescription
        }
        let c = probe.result
        if let c { return TLSResult(host: host, outcome: c.outcome, issuer: c.issuer, error: nil) }
        return TLSResult(host: host, outcome: .failed, issuer: "", error: errText ?? "No response")
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil); return
        }

        // 1. Normal evaluation (includes any admin-installed root certificates).
        let systemOK = SecTrustEvaluateWithError(trust, nil)
        let chain = (SecTrustCopyCertificateChain(trust) as? [SecCertificate]) ?? []
        let top = chain.last.flatMap { SecCertificateCopySubjectSummary($0) as String? } ?? "unknown"

        // 2. Was the chain anchored by a certificate an administrator or user added?
        //    (Apple's built-in public roots never appear in these trust-settings lists.)
        let custom = TLSProbe.customTrustedCertData
        let anchoredByCustom = chain.contains { custom.contains(SecCertificateCopyData($0) as Data) }

        let outcome: TLSResult.Outcome = anchoredByCustom ? .intercepted : (systemOK ? .normal : .failed)
        lock.lock(); captured = (outcome, top); lock.unlock()
        // We have what we need; don't load the page.
        completionHandler(.cancelAuthenticationChallenge, nil)
    }
}
