import Foundation
import Testing

@Suite("SecurityHandler encode guards")
struct SecurityHandlerEncodeTests {
    private let raw = Data("To: a@b.co\r\nSubject: s\r\nContent-Type: text/plain\r\n\r\nbody\r\n".utf8)

    @Test
    func `sign requested without a signer throws instead of returning an unsigned isSigned result`() async {
        // Audit #6: encrypt+sign with a nil signer used to encrypt unsigned yet report isSigned.
        for encrypt in [false, true] {
            await #expect(throws: GPGError.self) {
                _ = try await SecurityHandler.buildOutgoing(
                    rawData: raw, recipientEmails: ["a@b.co"],
                    shouldSign: true, shouldEncrypt: encrypt, signerFingerprint: nil,
                )
            }
        }
        for inline in [false, true] {
            await #expect(throws: GPGError.self) {
                _ = try await SecurityHandler.buildOutgoing(
                    rawData: raw, recipientEmails: [],
                    shouldSign: true, shouldEncrypt: true, signerFingerprint: nil, useInlinePGP: inline,
                )
            }
        }
    }
}

@Suite("ComposeViewModel signer choice")
@MainActor
struct ComposeSignerChoiceTests {
    private func key(_ fp: String, caps: String = "scESC", expiry: Date? = nil,
                     uid: String = "X <x@e.co>") -> GPGKeyInfo
    {
        var k = GPGKeyInfo(fingerprint: fp, userIDs: [uid], capabilities: caps, hasSecretKey: true)
        k.expiryDate = expiry
        return k
    }

    private func defaults() -> UserDefaults {
        UserDefaults(suiteName: "SignerChoice-\(UUID().uuidString)") ?? .standard
    }

    @Test
    func `skips expired keys and keys that cannot sign`() {
        let expired = key("E", expiry: Date(timeIntervalSinceNow: -3600), uid: "A <a@e.co>")
        let encOnly = key("N", caps: "E", uid: "A <a@e.co>")
        let good = key("G")
        #expect(ComposeViewModel.preferredSigner(
            for: "a@e.co",
            available: [expired, encOnly, good],
            defaults: defaults(),
        ) == "G")
        #expect(ComposeViewModel
            .preferredSigner(for: "a@e.co", available: [expired, encOnly], defaults: defaults()) == nil)
    }

    @Test
    func `unknown key list falls back to saved then global without validating`() {
        let d = defaults()
        d.set("GLOBAL", forKey: "defaultSignerFingerprint")
        #expect(ComposeViewModel.preferredSigner(for: "a@e.co", available: nil, defaults: d) == "GLOBAL")
        d.set("SAVED", forKey: ComposeViewModel.defaultsKey(forSender: "a@e.co"))
        #expect(ComposeViewModel.preferredSigner(for: "a@e.co", available: nil, defaults: d) == "SAVED")
    }
}
