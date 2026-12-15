import Foundation
import os

private let log = Logger(subsystem: "app.alp.Alp.helper", category: "GPGHelper")

extension GPGHelper {
    func _verify(_ data: Data, signature: Data?) async throws -> (Bool, String?, String?) {
        if verifyRunning < Self.maxConcurrentVerifies {
            verifyRunning += 1
        } else {
            await withCheckedContinuation { verifyWaiters.append($0) } // the finishing call hands over its slot
        }
        defer {
            if verifyWaiters.isEmpty { verifyRunning -= 1 } else { verifyWaiters.removeFirst().resume() }
        }
        // gpg --verify exits non-zero for bad/untrusted signatures, which is a
        // valid result (not an error). Use runGPGRaw and parse status output
        // regardless of exit code. Status goes to stderr via --status-fd 2.
        if let signature {
            let sigURL = FileManager.default.temporaryDirectory
                .appendingPathComponent(UUID().uuidString + ".asc")
            // Create with 0600 so another local user cannot read the signature
            // during the verify window.
            guard FileManager.default.createFile(
                atPath: sigURL.path,
                contents: signature,
                attributes: [.posixPermissions: 0o600],
            ) else {
                throw GPGError.encodingError("could not write signature tempfile")
            }
            defer {
                do {
                    try FileManager.default.removeItem(at: sigURL)
                } catch {
                    log
                        .error(
                            "Failed to remove signature tempfile \(sigURL.path, privacy: .public): \(error.localizedDescription, privacy: .public)",
                        )
                }
            }
            let args = ["--batch", "--verify", "--status-fd", "2", sigURL.path, "-"]
            let (_, stderr, _) = try await runGPGRaw(args, input: data)
            let statusText = GPGHelper.gpgText(stderr)
            let verdict = signatureVerdict(from: statusText)
            return (verdict.isValid, verdict.fingerprint, Self.shownSignerName(verdict.displayName, statusText))
        } else {
            let args = ["--batch", "--verify", "--status-fd", "2"]
            let (_, stderr, _) = try await runGPGRaw(args, input: data)
            let statusText = GPGHelper.gpgText(stderr)
            let verdict = signatureVerdict(from: statusText)
            return (verdict.isValid, verdict.fingerprint, Self.shownSignerName(verdict.displayName, statusText))
        }
    }
}
