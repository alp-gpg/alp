import Foundation
import Testing

// After an update the old helper keeps running until Alp is opened, and it
// lacks `signerKey`. The extension calls that on its own connection; these
// tests pin down the NSXPC behaviour that design relies on, against an
// in-process listener exporting the old interface.

@objc private protocol OldMailHelper {
    func publicKeyExists(email: String, reply: @escaping @Sendable (Bool, String?, NSError?) -> Void)
}

private final class OldHelper: NSObject, OldMailHelper, NSXPCListenerDelegate, @unchecked Sendable {
    static let shared = OldHelper()
    let listener = NSXPCListener.anonymous()

    override private init() {
        super.init()
        listener.delegate = self
        listener.resume()
    }

    func listener(_: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: OldMailHelper.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    /// Replies after a second, so a call is still in flight when another fails.
    func publicKeyExists(email _: String, reply: @escaping @Sendable (Bool, String?, NSError?) -> Void) {
        DispatchQueue.global().asyncAfter(deadline: .now() + 1) { reply(true, "F", nil) }
    }
}

private func connect() -> NSXPCConnection {
    let conn = NSXPCConnection(listenerEndpoint: OldHelper.shared.listener.endpoint)
    conn.remoteObjectInterface = NSXPCInterface(with: GPGMailHelperProtocol.self)
    conn.resume()
    return conn
}

private func publicKeyExists(_ conn: NSXPCConnection) async -> Bool {
    await withCheckedContinuation { cont in
        let proxy = conn.remoteObjectProxyWithErrorHandler { _ in cont.resume(returning: false) }
        (proxy as? any GPGMailHelperProtocol)?
            .publicKeyExists(email: "a@b") { found, _, _ in cont.resume(returning: found) }
    }
}

@Suite("A helper older than the extension")
struct HelperSkewTests {
    @Test(.timeLimit(.minutes(1))) // a regression would otherwise hang, not fail
    func `signerKey fails fast on its own connection and spares calls in flight on the other`() async {
        let main = connect(), side = connect()
        defer { main.invalidate(); side.invalidate() }
        async let inFlight = publicKeyExists(main)
        let start = Date.now
        let failed: Bool = await withCheckedContinuation { cont in
            let proxy = side.remoteObjectProxyWithErrorHandler { _ in cont.resume(returning: true) }
            (proxy as? any GPGMailHelperProtocol)?.signerKey(fingerprint: "A") { _, _ in cont.resume(returning: false) }
        }
        #expect(failed)
        #expect(Date.now.timeIntervalSince(start) < 1, "an old helper must not cost the call timeout")
        #expect(await inFlight)
        #expect(await publicKeyExists(main))
    }
}
