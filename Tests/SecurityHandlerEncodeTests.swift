import Foundation
import MailKit
import Testing

@Suite("SecurityHandler encode guards")
struct SecurityHandlerEncodeTests {
    private let raw = Data("To: a@b.co\r\nSubject: s\r\nContent-Type: text/plain\r\n\r\nbody\r\n".utf8)

    @Test
    func `a draft is never signed, a sent message is`() {
        #expect(!SecurityHandler.signsNow(state: .draft, shouldSign: true))
        #expect(SecurityHandler.signsNow(state: .sending, shouldSign: true))
        #expect(!SecurityHandler.signsNow(state: .sending, shouldSign: false))
    }

    @Test
    func `only an encrypted draft with an attachment is refused`() {
        let attached = Data("Content-Type: multipart/mixed\r\n\r\n--b\r\nContent-Disposition: attachment;\r\n".utf8)
        let plain = Data("Content-Type: text/plain\r\n\r\nHello\r\n".utf8)
        #expect(SecurityHandler.refusesDraft(state: .draft, shouldEncrypt: true, rawData: attached))
        #expect(!SecurityHandler.refusesDraft(state: .draft, shouldEncrypt: true, rawData: plain))
        #expect(!SecurityHandler.refusesDraft(state: .draft, shouldEncrypt: false, rawData: attached))
        #expect(!SecurityHandler.refusesDraft(state: .sending, shouldEncrypt: true, rawData: attached))
    }

    @Test
    func `an attachment is any part with a Content-Disposition`() {
        #expect(SecurityHandler.hasAttachment(Data("a\ncontent-disposition: inline; filename=x.png\n".utf8)))
        #expect(SecurityHandler.hasAttachment(Data("Content-Disposition: attachment\r\n".utf8)))
        #expect(SecurityHandler.hasAttachment(Data("a\rContent-Disposition: attachment\r".utf8)))
        #expect(SecurityHandler.hasAttachment(Data([0xE9, 0x0D, 0x0A]) + Data("Content-Disposition: x".utf8)))
        #expect(!SecurityHandler.hasAttachment(Data("Subject: Content-Disposition: no\r\n\r\nbody".utf8)))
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
    func `a signer is marked unverified unless that user ID is fully or ultimately valid`() {
        let name = "Bob <b@x>"
        for (validity, marked) in [("u", false), ("f", false), ("m", true), ("q", true), ("-", true), ("n", true)] {
            let shown = GPGHelper.shownSignerName(name, uidValidity: validity)
            #expect(shown == (marked ? name + " (unverified key)" : name), "\(validity)")
        }
        #expect(GPGHelper.shownSignerName(name, uidValidity: nil) == name + " (unverified key)")
    }

    @Test
    func `the signer label drops control and format characters and stays short`() {
        // U+202E would show "Bob <b@x>" reversed; a long name would push the mark out of sight.
        #expect(GPGHelper.shownSignerName("Bob\u{202E}\u{200B} <b@x>\n", uidValidity: "u") == "Bob <b@x>")
        #expect(GPGHelper.shownSignerName("B" + String(repeating: "\u{0301}", count: 500), uidValidity: "u")?
            .unicodeScalars.count == GPGHelper.maxSignerNameLength)
        let long = String(repeating: "B", count: 500)
        let shown = GPGHelper.shownSignerName(long, uidValidity: "q") ?? ""
        #expect(shown.hasSuffix("… (unverified key)"))
        #expect(shown.count == GPGHelper.maxSignerNameLength + " (unverified key)".count)
    }

    private func message(_ headers: String) -> Data {
        Data((headers + "\r\n\r\nFrom: eve@evil.test\r\nbody\r\n").utf8)
    }

    @Test
    func `Mail gets the envelope and only the verified bytes`() throws {
        let original = Data(("From: Bob <bob@x.test>\r\nSubject: s\r\nMIME-Version: 1.0\r\n" +
                "Content-Type: multipart/signed; boundary=\"b\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
                "Attacker preamble\r\n--b  \r\nContent-Type: text/plain\r\n\r\nSigned text\r\n--b--\r\n").utf8)
        let signedPart = Data("Content-Type: text/plain\r\n\r\nSigned text".utf8)
        let block = Data("-----BEGIN PGP SIGNED MESSAGE-----\r\n\r\n=41\r\n".utf8)
        for (entity, verified) in [(signedPart, "Signed text"), (SecurityHandler.plainEntity(block), "\r\n=41\r\n")] {
            let shown = try #require(String(
                data: OutgoingMIMEParser.mergingEnvelope(of: original, withEntity: entity), encoding: .utf8,
            ))
            #expect(shown.hasPrefix("From: Bob <bob@x.test>\r\nSubject: s\r\n"))
            #expect(shown.contains(verified))
            for unsigned in ["Attacker", "multipart/signed", "quoted-printable", "--b"] {
                #expect(!shown.contains(unsigned), "\(unsigned)")
            }
        }
        // A Content-Type hidden behind a lone CR in an unsigned header is dropped too.
        let hidden = Data("From: Bob <bob@x.test>\r\nSubject: s\rContent-Type: text/html\r\n\r\nx".utf8)
        let merged = String(bytes: OutgoingMIMEParser.mergingEnvelope(of: hidden, withEntity: signedPart),
                            encoding: .utf8) ?? ""
        #expect(!merged.contains("text/html"))
        // A CR before CRLF must not turn into a blank line that ends the headers early.
        let early = Data("From: Bob <bob@x.test>\r\nSubject: s\r\r\nX-Note: unsigned\r\n\r\nx".utf8)
        let earlyMerged = OutgoingMIMEParser.mergingEnvelope(of: early, withEntity: signedPart)
        let headerEnd = try #require(OutgoingMIMEParser.findHeaderBoundary(in: earlyMerged)).0
        #expect(earlyMerged.prefix(headerEnd).range(of: Data("Content-Type: text/plain".utf8)) != nil)
        #expect(merged.contains("Subject: s\r\n"))
        // 8-bit Latin-1 headers come back as they were, not double-encoded.
        let latin = Data("From: Jos".utf8) + Data([0xE9]) + Data(" <j@x.test>\r\n\r\nx".utf8)
        #expect(OutgoingMIMEParser.mergingEnvelope(of: latin, withEntity: signedPart)
            .starts(with: Data("From: Jos".utf8) + Data([0xE9])))
        // A signed part with only a transfer encoding is an entity, not text.
        let qpOnly = Data("Content-Transfer-Encoding: quoted-printable\r\n\r\ncaf=C3=A9".utf8)
        #expect(!(String(
            bytes: OutgoingMIMEParser.mergingEnvelope(of: original, withEntity: qpOnly),
            encoding: .utf8,
        ) ??
            "")
            .contains("charset=utf-8\r\n\r\nContent-Transfer-Encoding"))
        #expect(SecurityHandler.plainEntity(Data([0x63, 0x61, 0x66, 0xE9])).starts(
            with: Data("Content-Type: text/plain; charset=iso-8859-1".utf8),
        ))
    }

    @Test
    func `the sender is the one mailbox of the one top-level From header`() {
        #expect(SecurityHandler.senderAddress(of: message("From: Bob <Bob@X.test>")) == "bob@x.test")
        #expect(SecurityHandler.senderAddress(of: message("from:bob@x.test")) == "bob@x.test")
        #expect(SecurityHandler.senderAddress(of: message("Subject: x\r\nFrom: Bob\r\n <bob@x.test>")) == "bob@x.test")
        // The display name is not the address.
        #expect(SecurityHandler.senderAddress(of: message(#"From: "bob@x.test" <eve@evil.test>"#)) == "eve@evil.test")
        // Anything but exactly one mailbox in exactly one header: no sender.
        #expect(SecurityHandler.senderAddress(of: message("From: bob@x.test\r\nFrom: eve@evil.test")) == nil)
        #expect(SecurityHandler.senderAddress(of: message("From: bob@x.test, eve@evil.test")) == nil)
        #expect(SecurityHandler.senderAddress(of: message("From: list: bob@x.test, eve@evil.test;")) == nil)
        #expect(SecurityHandler.senderAddress(of: message("From: Bob")) == nil)
        #expect(SecurityHandler
            .senderAddress(of: message("Subject: no sender")) == nil) // the body's From is not a header
        // Apple's parser, as Mail reads From: comments and encoded words are not the address.
        #expect(SecurityHandler.senderAddress(of: message("From: bob@x.test (eve@evil.test)")) == "bob@x.test")
        #expect(SecurityHandler.senderAddress(of: message("From: =?utf-8?Q?=3Cbob@x.test=3E?= <eve@evil.test>"))
            == "eve@evil.test")
        #expect(SecurityHandler.senderAddress(of: message("From: A <bob@x.test> <eve@evil.test>")) == nil)
        #expect(SecurityHandler.senderAddress(of: message(#"From: "unbalanced <bob@x.test>"#)) == nil)
        #expect(SecurityHandler.senderAddress(of: message("From: eve@evil.test,\u{0301} bob@x.test")) == nil)
        #expect(SecurityHandler.senderAddress(of: message(#"From: eve@evil.test\, bob@x.test"#)) == nil)
        // Only LF ends a line: a U+2028 must not hide a second mailbox.
        #expect(SecurityHandler
            .senderAddress(of: message("From: Eve <eve@evil.test>\u{2028}, Bob <bob@x.test>")) == nil)
        #expect(SecurityHandler.senderAddress(of: Data("From: Bob <bob@x.test>\n\nbody\n".utf8)) == "bob@x.test")
    }

    private func key(_ uids: [(String, String)]) -> GPGKeyInfo {
        var key = GPGKeyInfo(fingerprint: "F", userIDs: uids.map(\.0), capabilities: "scESC")
        key.userIDValidity = uids.map(\.1)
        return key
    }

    @Test
    func `the signing key must vouch for the sender address`() {
        let bob = key([("Bob <bob@x.test>", "f"), ("Bob <bob@work.test>", "f")])
        #expect(SecurityHandler.senderWarning(from: "bob@work.test", key: bob, labelVerified: true) == nil)
        #expect(SecurityHandler.senderWarning(from: "eve@evil.test", key: bob, labelVerified: true)?
            .contains("does not include the sender address eve@evil.test") == true)
        #expect(SecurityHandler.senderWarning(from: nil, key: bob, labelVerified: true) != nil)
        // Eve's certified key with Bob's address added by Eve herself.
        let eve = key([("Eve <eve@evil.test>", "f"), ("Bob <bob@x.test>", "-")])
        #expect(SecurityHandler.senderWarning(from: "bob@x.test", key: eve, labelVerified: true)?
            .contains("nobody certified it") == true)
        // An uncertified key already carries "(unverified key)": its own address needs no banner.
        let stranger = key([("Bob <bob@x.test>", "-")])
        #expect(SecurityHandler.senderWarning(from: "bob@x.test", key: stranger, labelVerified: false) == nil)
        #expect(SecurityHandler.senderWarning(from: "eve@evil.test", key: stranger, labelVerified: false) != nil)
        // Expired, marginal or never-certified user IDs are not certified.
        for code in ["e", "m", "q", "n"] {
            let mixed = key([("Eve <eve@evil.test>", "u"), ("Bob <bob@x.test>", code)])
            #expect(
                SecurityHandler.senderWarning(from: "bob@x.test", key: mixed, labelVerified: true) != nil,
                "\(code)",
            )
        }
        // A revoked user ID does not count.
        let revoked = key([("Bob <bob@x.test>", "f"), ("Bob <bob@old.test>", "r")])
        #expect(SecurityHandler.senderWarning(from: "bob@old.test", key: revoked, labelVerified: true) != nil)
    }

    @Test
    func `a valid signature without a fingerprint names no signer`() {
        #expect(SecurityHandler.verifiedSecurityInformation(valid: true, signer: nil, signerName: "Bob").signers
            .isEmpty)
    }
}
