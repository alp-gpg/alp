import Foundation

extension GPGHelper {
    func _decrypt(_ data: Data) async throws -> (Data, String?, String?, badSignature: Bool) {
        let queued = Date.now
        if decryptBusy {
            await withCheckedContinuation { decryptWaiters.append($0) }
        } else {
            decryptBusy = true
        }
        defer {
            if decryptWaiters.isEmpty { decryptBusy = false } else { decryptWaiters.removeFirst().resume() }
        }
        // The caller stopped waiting while this call queued behind a prompt:
        // running gpg now could only raise a prompt nobody asked for.
        guard Date.now.timeIntervalSince(queued) < HelperConnection.interactiveCallTimeout else {
            throw GPGError.timedOut
        }
        guard Date.now < quietUntil else { return try await decryptOnce(data, prompting: true) }
        do {
            return try await decryptOnce(data, prompting: false)
        } catch let GPGError.cancelled(keyIDs) where Set(keyIDs).isDisjoint(with: quietKeyIDs) {
            // The user cancelled the prompt for another key: ask for this one.
            return try await decryptOnce(data, prompting: true)
        }
    }

    private func decryptOnce(_ data: Data,
                             prompting: Bool) async throws -> (Data, String?, String?, badSignature: Bool)
    {
        let args = (prompting ? [] : ["--pinentry-mode", "cancel"]) + [
            "--yes", "--decrypt", "--status-fd", "2",
            "--max-output", String(Self.maxDecryptOutput),
            "--output", "-",
        ]
        do {
            // stderr carries the status output (signer fingerprint), stdout the plaintext.
            return try await runGPGWithStatus(args, input: data)
        } catch let GPGError.cancelled(keyIDs) where prompting {
            // Only a prompt the user saw starts or extends the quiet period,
            // or Mail's retries would extend it forever.
            if Date.now >= quietUntil { quietKeyIDs = [] }
            quietKeyIDs.formUnion(keyIDs)
            quietUntil = .now + Self.cancelQuietPeriod
            throw GPGError.cancelled(keyIDs: keyIDs)
        }
    }
}
