import Foundation
import MailKit
import Testing

@Suite("SecurityHandler encode guards")
struct SecurityHandlerEncodeTests {
    private let raw = Data("To: a@b.co\r\nSubject: s\r\nContent-Type: text/plain\r\n\r\nbody\r\n".utf8)

    @Test
    func `a sign-only draft is not signed, an encrypted draft and a sent message are`() {
        #expect(!SecurityHandler.signsNow(state: .draft, shouldSign: true, shouldEncrypt: false))
        #expect(SecurityHandler.signsNow(state: .draft, shouldSign: true, shouldEncrypt: true))
        #expect(SecurityHandler.signsNow(state: .sending, shouldSign: true, shouldEncrypt: false))
        #expect(!SecurityHandler.signsNow(state: .sending, shouldSign: false, shouldEncrypt: true))
    }

    @Test
    func `a reply to encrypted mail is sent only encrypted`() {
        #expect(ComposeHandler.blocksSend(originalEncryption: .encrypted, shouldEncrypt: false))
        #expect(!ComposeHandler.blocksSend(originalEncryption: .encrypted, shouldEncrypt: true))
        #expect(!ComposeHandler.blocksSend(originalEncryption: .notEncrypted, shouldEncrypt: false))
        #expect(!ComposeHandler.blocksSend(originalEncryption: .unknown, shouldEncrypt: false))
        #expect(!ComposeHandler.blocksSend(originalEncryption: nil, shouldEncrypt: false))
    }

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

@Suite("SecurityHandler decode verdicts")
struct SecurityHandlerDecodeTests {
    @Test
    func `an invalid signature names no signer, so Mail cannot show it as signed`() {
        // Mail renders "Signed (<signer>)" for any named signer and ignores
        // signingError when one is present (seen in the E2E suite: a tampered
        // body looked exactly like a valid signature).
        let fpr = String(repeating: "A", count: 40)
        let bad = SecurityHandler.verifiedSecurityInformation(valid: false, signer: fpr, signerName: "Bob <b@x>")
        #expect(bad.signers.isEmpty)
        #expect(bad.signingError != nil)
        let good = SecurityHandler.verifiedSecurityInformation(valid: true, signer: fpr, signerName: "Bob <b@x>")
        #expect(good.signers.map(\.label) == ["Bob <b@x>"])
        #expect(good.signingError == nil)
    }

    @Test
    func `only an invalid signature gets a warning banner`() {
        let data = Data("x".utf8)
        #expect(SecurityHandler.verifiedMessage(data, valid: false, signer: nil, signerName: nil).banner != nil)
        #expect(SecurityHandler.verifiedMessage(data, valid: true, signer: "F", signerName: "Bob").banner == nil)
    }

    @Test
    func `a signer is marked unverified unless the key is fully or ultimately valid`() {
        let name = "Bob <b@x>"
        for (trust, marked) in [("ULTIMATE", false), ("FULLY", false), ("MARGINAL", true), ("UNDEFINED", true),
                                ("NEVER", true)]
        {
            let shown = GPGHelper.shownSignerName(name, "[GNUPG:] TRUST_\(trust) 0 pgp\n")
            #expect(shown == (marked ? name + " (unverified key)" : name), "\(trust)")
        }
        #expect(GPGHelper.shownSignerName(name, "") == name + " (unverified key)")
    }

    @Test
    func `a valid signature without a fingerprint names no signer`() {
        #expect(SecurityHandler.verifiedSecurityInformation(valid: true, signer: nil, signerName: "Bob").signers
            .isEmpty)
    }
}
