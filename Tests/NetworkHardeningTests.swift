import Foundation
import Testing

private func url(_ s: String) -> URL {
    URL(string: s) ?? URL(fileURLWithPath: "/")
}

/// URLProtocol stub keyed by host so tests running in parallel never clash.
final class StubURLProtocol: URLProtocol, @unchecked Sendable {
    enum Route {
        case fail(URLError.Code)
        case response(Int, Data, [String: String])
    }

    private nonisolated(unsafe) static var routes: [String: Route] = [:]
    private static let lock = NSLock()
    private nonisolated(unsafe) static var seen: [String: [URL]] = [:]

    static func route(_ host: String, _ route: Route) {
        lock.withLock { routes[host] = route }
    }

    static func requests(for host: String) -> [URL] {
        lock.withLock { seen[host] ?? [] }
    }

    static func session() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [StubURLProtocol.self]
        return URLSession(configuration: config)
    }

    override static func canInit(with _: URLRequest) -> Bool {
        true
    }

    override static func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        guard let url = request.url, let host = url.host else { return }
        let route = Self.lock.withLock {
            Self.seen[host, default: []].append(url)
            return Self.routes[host]
        }
        switch route {
        case let .fail(code):
            client?.urlProtocol(self, didFailWithError: URLError(code))
        case let .response(status, body, headers):
            guard let response = HTTPURLResponse(
                url: url,
                statusCode: status,
                httpVersion: "HTTP/1.1",
                headerFields: headers,
            ) else { return }
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: body)
            client?.urlProtocolDidFinishLoading(self)
        case nil:
            client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
        }
    }

    override func stopLoading() {}
}

@Suite("Bounded downloads")
struct BoundedDownloadTests {
    @Test
    func `aborts a body that exceeds the cap without a content-length`() async {
        StubURLProtocol.route("big.test", .response(200, Data(count: 5000), [:]))
        await #expect(throws: ResponseTooLargeError.self) {
            _ = try await StubURLProtocol.session().boundedData(
                from: url("https://big.test/x"),
                maxBytes: 1000,
            )
        }
    }

    @Test
    func `rejects up front when content-length exceeds the cap`() async {
        StubURLProtocol.route("declared.test", .response(200, Data(count: 10), ["Content-Length": "999999"]))
        await #expect(throws: ResponseTooLargeError.self) {
            _ = try await StubURLProtocol.session().boundedData(
                from: url("https://declared.test/x"), maxBytes: 1000,
            )
        }
    }

    @Test
    func `returns a body within the cap`() async throws {
        StubURLProtocol.route("ok.test", .response(200, Data("hello".utf8), [:]))
        let (data, _) = try await StubURLProtocol.session().boundedData(
            from: #require(URL(string: "https://ok.test/x")), maxBytes: 1000,
        )
        #expect(data == Data("hello".utf8))
    }
}

@Suite("WKD hardening")
struct WKDHardeningTests {
    @Test
    func `rejects domains that could redirect the request`() {
        for bad in ["a@b.com@evil.com", "a@evil.com/x", "a@evil.com:8080", "a@evil.com?x", "a@evil.com#x",
                    "a@evil.com%2f", "a@-evil.com", "a@evil..com", "a@localhost", "a@exämple.com"]
        {
            #expect(WKDClient.parseEmail(bad) == nil, "\(bad) should be rejected")
        }
        #expect(WKDClient.parseEmail("a@sub.Example-1.com")?.1 == "sub.example-1.com")
    }

    @Test
    func `lowercases only ASCII`() {
        #expect(WKDClient.asciiLowercased("JoE.DoÉ") == "joe.doÉ")
    }

    @Test
    func `percent-encodes query values strictly`() {
        #expect(WKDClient.percentEncode("a+b&c=d#e/f@g%h") == "a%2Bb%26c%3Dd%23e%2Ff%40g%25h")
        #expect(WKDClient.percentEncode("a.b-c_d~e") == "a.b-c_d~e")
    }

    @Test
    func `falls back to the direct method when the advanced host does not resolve`() async throws {
        StubURLProtocol.route("openpgpkey.fallback.test", .fail(.cannotFindHost))
        StubURLProtocol.route("fallback.test", .response(200, Data("KEY".utf8), [:]))
        let data = try await WKDClient.fetch(email: "joe@fallback.test", session: StubURLProtocol.session())
        #expect(data == Data("KEY".utf8))
        #expect(StubURLProtocol.requests(for: "fallback.test").count == 1)
    }

    @Test
    func `falls back to the direct method on a 5xx`() async throws {
        StubURLProtocol.route("openpgpkey.five.test", .response(503, Data(), [:]))
        StubURLProtocol.route("five.test", .response(200, Data("KEY".utf8), [:]))
        let data = try await WKDClient.fetch(email: "joe@five.test", session: StubURLProtocol.session())
        #expect(data == Data("KEY".utf8))
    }

    @Test
    func `reports notFound when both methods fail with 404`() async {
        StubURLProtocol.route("openpgpkey.none.test", .response(404, Data(), [:]))
        StubURLProtocol.route("none.test", .response(404, Data(), [:]))
        await #expect(throws: WKDClient.Error.self) {
            _ = try await WKDClient.fetch(email: "joe@none.test", session: StubURLProtocol.session())
        }
    }

    @Test
    func `throws a network error only after both methods failed`() async {
        StubURLProtocol.route("openpgpkey.down.test", .fail(.cannotFindHost))
        StubURLProtocol.route("down.test", .fail(.timedOut))
        do {
            _ = try await WKDClient.fetch(email: "joe@down.test", session: StubURLProtocol.session())
            Issue.record("expected failure")
        } catch let WKDClient.Error.networkError(inner) {
            #expect((inner as? URLError)?.code == .timedOut)
        } catch {
            Issue.record("unexpected error \(error)")
        }
    }

    @Test
    func `an oversized WKD response is refused`() async {
        StubURLProtocol.route(
            "openpgpkey.huge.test",
            .response(200, Data(count: Int(WKDClient.maxResponseBytes) + 1), [:]),
        )
        do {
            _ = try await WKDClient.fetch(email: "joe@huge.test", session: StubURLProtocol.session())
            Issue.record("expected failure")
        } catch WKDClient.Error.responseTooLarge {} catch {
            Issue.record("unexpected error \(error)")
        }
    }
}

@Suite("Redirect policy")
struct RedirectPolicyTests {
    private func follow(from original: String, to target: String) async -> URLRequest? {
        let task = URLSession.shared.dataTask(with: url(original))
        guard let response = HTTPURLResponse(
            url: url(original),
            statusCode: 302,
            httpVersion: nil,
            headerFields: nil,
        ) else { return nil }
        return await SameHostRedirectDelegate().urlSession(
            .shared, task: task, willPerformHTTPRedirection: response,
            newRequest: URLRequest(url: url(target)),
        )
    }

    @Test
    func `follows same-host https redirects only`() async {
        #expect(await follow(from: "https://keys.openpgp.org/a", to: "https://keys.openpgp.org/b") != nil)
        #expect(await follow(from: "https://keys.openpgp.org/a", to: "https://evil.example/b") == nil)
        #expect(await follow(from: "https://keys.openpgp.org/a", to: "http://keys.openpgp.org/b") == nil)
    }
}

@Suite("Keyserver key binding")
struct KeyserverKeyCheckTests {
    private func key(_ fp: String, _ uids: [String]) -> GPGKeyInfo {
        GPGKeyInfo(fingerprint: fp, userIDs: uids, capabilities: "")
    }

    @Test
    func `accepts one key with a matching UID, case-insensitively`() throws {
        let k = key("AAAA", ["Alice <Alice@Example.org>"])
        #expect(try KeyserverKeyCheck.verify(preview: [k], email: "alice@example.ORG").fingerprint == "AAAA")
    }

    @Test
    func `refuses empty, multiple and non-matching previews`() {
        let k = key("AAAA", ["Alice <alice@example.org>"])
        #expect(throws: KeyserverKeyCheck.Failure.noKey) { try KeyserverKeyCheck.verify(preview: [], email: "a@b.c") }
        #expect(throws: KeyserverKeyCheck.Failure.multipleKeys) {
            try KeyserverKeyCheck.verify(preview: [k, k], email: "alice@example.org")
        }
        #expect(throws: KeyserverKeyCheck.Failure.noMatchingUserID) {
            try KeyserverKeyCheck.verify(preview: [k], email: "bob@example.org")
        }
        let lookalike = key("BBBB", ["Alice <alice@example.org.evil.test>"])
        #expect(throws: KeyserverKeyCheck.Failure.noMatchingUserID) {
            try KeyserverKeyCheck.verify(preview: [lookalike], email: "alice@example.org")
        }
    }
}
