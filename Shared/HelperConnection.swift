import Foundation

/// Owns the `NSXPCConnection` to one AlpHelper Mach service plus the timeout and single-resume
/// machinery every helper call needs. Shared by both clients — the app's
/// `HelperXPCClient` and the extension's `GPGXPCClient` — which differ only in
/// which helper methods they wrap, not in how a call is made.
///
/// @unchecked Sendable: NSXPCConnection proxy calls are thread-safe and this
/// type carries no actor isolation, so a `CheckedContinuation` resumed from
/// NSXPCConnection's private serial queue won't trip a `dispatch_assert_queue`.
final class HelperConnection: @unchecked Sendable {
    /// Upper bound on any single helper call. gpg + gpg-agent can take a few
    /// seconds; 60s is generous but still prevents an indefinitely hung
    /// continuation from leaking when the helper crashes mid-reply.
    static let callTimeout: TimeInterval = 60

    /// Longer bound for calls that route through pinentry — the user may take
    /// several minutes to type a passphrase. 5 minutes is enough for any
    /// realistic prompt without leaking forever on a wedged pinentry.
    static let interactiveCallTimeout: TimeInterval = 300

    private let machService: String
    private let endpoint: NSXPCListenerEndpoint?
    private let interface: Protocol
    private let lock = NSLock()
    private var connection: NSXPCConnection?
    /// In-flight calls, so one invalidation fails every one of them (a single
    /// shared `invalidationHandler` can only remember a single call).
    private var pending: [UUID: @Sendable () -> Void] = [:]

    /// `machService`/`interface` pick the helper endpoint: the app uses the
    /// default full interface, the Mail extension its own reduced one.
    init(machService: String = BuildConfig.helperMachService, interface: Protocol = GPGHelperProtocol.self) {
        self.machService = machService
        endpoint = nil
        self.interface = interface
    }

    /// Tests: connect to an in-process anonymous listener. A Mach service that
    /// isn't registered (CI has no helper) invalidates the connection at once,
    /// failing every pending call before the timeout logic under test runs.
    init(endpoint: NSXPCListenerEndpoint, interface: Protocol = GPGHelperProtocol.self) {
        machService = ""
        self.endpoint = endpoint
        self.interface = interface
    }

    private func makeConnection() -> NSXPCConnection {
        let conn = endpoint.map { NSXPCConnection(listenerEndpoint: $0) }
            ?? NSXPCConnection(machServiceName: machService)
        conn.remoteObjectInterface = NSXPCInterface(with: interface)
        conn.setCodeSigningRequirement(BuildConfig.helperRequirement)
        conn.invalidationHandler = { [weak self, weak conn] in self?.invalidated(conn) }
        conn.resume()
        return conn
    }

    /// Drops the dead connection (the next call reconnects) and fails every
    /// call that was riding on it. A late handler from an already-replaced
    /// connection is ignored.
    private func invalidated(_ conn: NSXPCConnection?) {
        let failures: [@Sendable () -> Void] = lock.withLock {
            guard let conn, conn === connection else { return [] }
            connection = nil
            defer { pending = [:] }
            return Array(pending.values)
        }
        failures.forEach { $0() }
    }

    /// Makes an XPC call with a hard timeout and continuation-leak protection.
    ///
    /// If the helper crashes mid-call and neither the reply block nor the
    /// connection error handler ever fires, the timer guarantees the
    /// continuation is resumed after `timeout`. `ResumeGuard` ensures exactly
    /// one of reply / error / timeout wins the race, and whichever wins also
    /// cancels the timer and unregisters the call. The lock is held across
    /// reconnect + proxy acquisition so a concurrent invalidation can't race us
    /// to a stale proxy; `body()` runs outside the lock since it initiates the
    /// async call.
    ///
    /// `Proxy` is the interface protocol the caller's connection speaks.
    func call<Proxy, T: Sendable>(
        timeout: TimeInterval = HelperConnection.callTimeout,
        _ body: @Sendable (Proxy, @escaping @Sendable (Result<T, any Error>) -> Void) -> Void,
    ) async throws -> T {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<T, any Error>) in
            let resumedGuard = ResumeGuard()
            let id = UUID()
            let timer = DispatchSource.makeTimerSource()
            let resume: @Sendable (Result<T, any Error>) -> Void = { [weak self] result in
                guard resumedGuard.claim() else { return }
                timer.cancel()
                self?.lock.withLock { _ = self?.pending.removeValue(forKey: id) }
                cont.resume(with: result)
            }
            timer.schedule(deadline: .now() + timeout)
            timer.setEventHandler { resume(.failure(GPGError.timedOut)) }
            timer.resume()

            lock.lock()
            let conn = connection ?? makeConnection()
            connection = conn
            pending[id] = { resume(.failure(GPGError.xpcUnavailable)) }
            // NSXPCConnection.remoteObjectProxy… is typed `Any`; casting to the
            // protocol is the supported pattern. swiftlint can't see that the
            // Objective-C bridge guarantees the type, so suppress here.
            // swiftlint:disable force_cast
            let proxy = conn.remoteObjectProxyWithErrorHandler { _ in
                resume(.failure(GPGError.xpcUnavailable))
            } as! Proxy
            // swiftlint:enable force_cast
            lock.unlock()

            body(proxy, resume)
        }
    }
}

/// Single-shot guard: ensures exactly one of reply / error / timeout resumes
/// the `CheckedContinuation` in `HelperConnection.call` (and any other
/// continuation bridged from a callback that can fire more than once).
final class ResumeGuard: @unchecked Sendable {
    private let lock = NSLock()
    private var claimed = false
    func claim() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if claimed {
            return false
        }
        claimed = true
        return true
    }
}
