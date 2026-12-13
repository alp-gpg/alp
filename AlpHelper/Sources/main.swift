import Foundation
import os.log

private let log = Logger(subsystem: "app.alp.Alp.helper", category: "XPC")

/// One delegate per Mach service. The service a client connects to decides
/// both who may connect (`requirement`) and which interface it can reach
/// (`interface`): the extension's listener exports only `GPGMailHelperProtocol`,
/// so a compromised Mail extension cannot call file operations, secret-key
/// export or the pinentry installer even though it talks to the same process.
final class HelperDelegate: NSObject, NSXPCListenerDelegate {
    private let requirement: String
    private let interface: Protocol
    private let name: String

    init(name: String, requirement: String, interface: Protocol) {
        self.name = name
        self.requirement = requirement
        self.interface = interface
    }

    func listener(
        _: NSXPCListener,
        shouldAcceptNewConnection connection: NSXPCConnection,
    ) -> Bool {
        // If this requirement fails the system terminates the connection before
        // any reply is sent — we do not get a callback for those rejections,
        // but we do log the accepted ones so a security audit has a trail of
        // every client that successfully attached to the helper.
        connection.setCodeSigningRequirement(requirement)

        connection.exportedInterface = NSXPCInterface(with: interface)
        connection.exportedObject = GPGHelper()

        let pid = connection.processIdentifier
        let service = name
        log.info("XPC connection on \(service, privacy: .public) accepted from pid \(pid, privacy: .public)")
        connection.invalidationHandler = {
            log.info("XPC connection from pid \(pid, privacy: .public) invalidated")
        }
        connection.interruptionHandler = {
            log.info("XPC connection from pid \(pid, privacy: .public) interrupted")
        }

        connection.resume()
        return true
    }
}

// A client that disappears mid-write must surface as EPIPE, not kill the helper.
signal(SIGPIPE, SIG_IGN)
// Everything the helper or its gpg children create (decrypted files, exports,
// gpg-agent.conf) is for the user alone; explicit modes (the 0755 shim) still apply.
umask(0o077)

let appDelegate = HelperDelegate(
    name: BuildConfig.helperMachService,
    requirement: BuildConfig.appClientRequirement,
    interface: GPGHelperProtocol.self,
)
let appListener = NSXPCListener(machServiceName: BuildConfig.helperMachService)
appListener.delegate = appDelegate
appListener.resume()

let extensionDelegate = HelperDelegate(
    name: BuildConfig.extensionMachService,
    requirement: BuildConfig.extensionClientRequirement,
    interface: GPGMailHelperProtocol.self,
)
let extensionListener = NSXPCListener(machServiceName: BuildConfig.extensionMachService)
extensionListener.delegate = extensionDelegate
extensionListener.resume()

// A pinentry shim from an older build (Spotlight fallback, no signature check)
// or one whose Alp.app has moved keeps serving passphrases until rewritten.
Task { await GPGHelper().repairConfiguredPinentryShim() }

dispatchMain()
