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
            return await (verdict.isValid, verdict.fingerprint, signerLabel(verdict.displayName, verdict.fingerprint))
        } else {
            let args = ["--batch", "--verify", "--status-fd", "2"]
            let (_, stderr, _) = try await runGPGRaw(args, input: data)
            let statusText = GPGHelper.gpgText(stderr)
            let verdict = signatureVerdict(from: statusText)
            return await (verdict.isValid, verdict.fingerprint, signerLabel(verdict.displayName, verdict.fingerprint))
        }
    }

    /// The signing key's listing, for the signer label and for comparing its
    /// user IDs with a message's From.
    /// Mail asks for each signed message twice (label, then sender check),
    /// and again on every display: listings are reused for `signerKeyTTL`.
    func _signerKey(_ fingerprint: String) async throws -> GPGKeyInfo? {
        guard Self.isValidFingerprint(fingerprint) else { throw GPGError.encodingError("invalid fingerprint") }
        let fpr = fingerprint.uppercased()
        if let cached = signerKeys[fpr], cached.at.timeIntervalSinceNow > -Self.signerKeyTTL { return cached.key }
        let output = try await runGPG(["--list-keys", "--with-colons", "--with-fingerprint", "--", fpr])
        let key = parseColonKeyListing(GPGHelper.gpgText(output)).first { $0.fingerprint == fpr }
        signerKeys = signerKeys.filter { $0.value.at.timeIntervalSinceNow > -Self.signerKeyTTL }
        signerKeys[fpr] = (Date.now, key)
        return key
    }

    /// `shownSignerName` with the validity of the user ID gpg named. A user ID
    /// the key listing does not show the same way stays marked.
    func signerLabel(_ name: String?, _ fingerprint: String?) async -> String? {
        guard let name else { return nil }
        var validity: String?
        if let fingerprint, let key = try? await _signerKey(fingerprint),
           let index = key.userIDs.firstIndex(of: name), key.userIDValidity.indices.contains(index)
        {
            validity = key.userIDValidity[index]
        }
        return Self.shownSignerName(name, uidValidity: validity)
    }
}
