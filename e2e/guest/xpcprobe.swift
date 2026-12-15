// xpcprobe <mach-service>: call the Alp helper the way the app and the Mail
// extension do, from a process that is neither. The helper must refuse it.
// Prints "reply" if the helper answered, or the error the connection ended with.
import Foundation

@objc protocol Probe {
    func checkHealth(reply: @escaping (Data?, NSError?) -> Void) // app service
    func listSecretKeys(reply: @escaping ([Data]?, NSError?) -> Void) // both services
}

let connection = NSXPCConnection(machServiceName: CommandLine.arguments[1])
connection.remoteObjectInterface = NSXPCInterface(with: Probe.self)
connection.resume()
let done = DispatchSemaphore(value: 0)
let proxy = connection.remoteObjectProxyWithErrorHandler { error in
    print("error \((error as NSError).code) \((error as NSError).domain)")
    done.signal()
} as? Probe
proxy?.listSecretKeys { keys, _ in
    print("reply keys=\(keys?.count ?? -1)")
    done.signal()
}

print(done.wait(timeout: .now() + 20) == .timedOut ? "timeout" : "", terminator: "")
