import Foundation
import Testing

@Suite("PGP Message Parser")
struct PGPMessageParserTests {
    let parser = PGPMessageParser()

    @Test
    func `Detects PGP/MIME encrypted message`() {
        let mime = """
        MIME-Version: 1.0
        Content-Type: multipart/encrypted; boundary="abc123"; protocol="application/pgp-encrypted"

        --abc123
        Content-Type: application/pgp-encrypted

        Version: 1

        --abc123
        Content-Type: application/octet-stream; name="encrypted.asc"

        -----BEGIN PGP MESSAGE-----
        fakeciphertext
        -----END PGP MESSAGE-----

        --abc123--
        """
        let result = parser.parse(Data(mime.utf8))
        if case .mime = result { } else {
            Issue.record("Expected .mime, got \(String(describing: result))")
        }
    }

    @Test
    func `Round-trips the exact bytes Alp emits (CRLF framing, LF armor, envelope)`() {
        // Mirror SecurityHandler.pgpMIMEEncrypted byte-for-byte: envelope headers
        // + CRLF MIME framing, with a gpg armor block that uses LF line endings
        // inside the CRLF-framed octet-stream part. This is what the recipient
        // actually receives; if the parser can't pull the ciphertext back out,
        // the message is malformed. If it can, a ciphertext-on-screen render
        // means decryption failed, not a bad structure.
        let b = "AlpBoundaryF62AF20DAAAA469C9F627FC3F253EF1A"
        let armor = "-----BEGIN PGP MESSAGE-----\n\nhQIMA4kKxYGd1lu9ARAA==\n=Oi1p\n-----END PGP MESSAGE-----\n"
        let framing = [
            "To: rha@debian.org",
            "From: Robert Haist <r@h.co>",
            "Subject: TEST4",
            "Message-ID: <abc@h>",
            "MIME-Version: 1.0",
            "Content-Type: multipart/encrypted; boundary=\"\(b)\"; protocol=\"application/pgp-encrypted\"",
            "",
            "--\(b)",
            "Content-Type: application/pgp-encrypted",
            "Content-Description: PGP/MIME version identification",
            "",
            "Version: 1",
            "",
            "--\(b)",
            "Content-Type: application/octet-stream; name=\"encrypted.asc\"",
            "Content-Description: OpenPGP encrypted message",
            "Content-Disposition: inline; filename=\"encrypted.asc\"",
            "",
            "", // header/body separator
        ].joined(separator: "\r\n")
        var data = Data(framing.utf8)
        data.append(Data(armor.utf8)) // LF-only armor, as gpg emits
        data.append(Data("\r\n--\(b)--\r\n".utf8))

        guard case let .mime(cipher) = parser.parse(data) else {
            Issue.record("Expected .mime; structure is malformed")
            return
        }
        let recovered = String(data: cipher, encoding: .utf8) ?? ""
        #expect(recovered.hasPrefix("-----BEGIN PGP MESSAGE-----"))
        #expect(recovered.contains("hQIMA4kKxYGd1lu9ARAA=="))
        #expect(recovered.hasSuffix("-----END PGP MESSAGE-----"))
    }

    @Test
    func `Detects inline PGP message`() {
        let inline = """
        Subject: Test

        -----BEGIN PGP MESSAGE-----
        fakeciphertext==
        -----END PGP MESSAGE-----
        """
        let result = parser.parse(Data(inline.utf8))
        if case .inline = result { } else {
            Issue.record("Expected .inline, got \(String(describing: result))")
        }
    }

    @Test
    func `Returns nil for plain message`() {
        let plain = "Hello, world!\nThis is a plain text email."
        let result = parser.parse(Data(plain.utf8))
        #expect(result == nil)
    }

    @Test
    func `Detects inline clearsigned message`() {
        let signed = """
        Subject: Test

        -----BEGIN PGP SIGNED MESSAGE-----
        Hash: SHA256

        Hello, this is signed.
        -----BEGIN PGP SIGNATURE-----
        fakesig==
        -----END PGP SIGNATURE-----
        """
        let result = parser.parse(Data(signed.utf8))
        if case .inlineSigned = result { } else {
            Issue.record("Expected .inlineSigned, got \(String(describing: result))")
        }
    }

    @Test
    func `Returns nil for empty data`() {
        #expect(parser.parse(Data()) == nil)
    }

    @Test
    func `Returns nil for binary garbage`() {
        let bytes: [UInt8] = [0xFF, 0xFE, 0x00, 0x01, 0x80, 0x90]
        #expect(parser.parse(Data(bytes)) == nil)
    }

    @Test
    func `Handles PGP markers in headers without body`() {
        // Content-Type mentions pgp-encrypted but there's no valid MIME structure
        let broken = """
        Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"

        No boundary, no parts.
        """
        // Should not crash; returns nil because no boundary can be extracted
        #expect(parser.parse(Data(broken.utf8)) == nil)
    }

    @Test
    func `Extracts ciphertext from properly bounded MIME`() {
        let mime = """
        Content-Type: multipart/encrypted; boundary="bound"; protocol="application/pgp-encrypted"

        --bound
        Content-Type: application/pgp-encrypted

        Version: 1

        --bound
        Content-Type: application/octet-stream

        -----BEGIN PGP MESSAGE-----
        dGVzdA==
        -----END PGP MESSAGE-----

        --bound--
        """
        let result = parser.parse(Data(mime.utf8))
        if case let .mime(ciphertext) = result {
            let str = String(data: ciphertext, encoding: .utf8) ?? ""
            #expect(str.contains("BEGIN PGP MESSAGE"))
        } else {
            Issue.record("Expected .mime with ciphertext, got \(String(describing: result))")
        }
    }

    @Test
    func `Handles boundary with spaces when quoted`() {
        // RFC 2045 allows boundary values with spaces when quoted. The old
        // regex truncated at the first whitespace and mis-parsed later parts.
        let mime = """
        Content-Type: multipart/encrypted; boundary="bnd with spaces"; protocol="application/pgp-encrypted"

        --bnd with spaces
        Content-Type: application/pgp-encrypted

        Version: 1

        --bnd with spaces
        Content-Type: application/octet-stream

        -----BEGIN PGP MESSAGE-----
        dGVzdA==
        -----END PGP MESSAGE-----

        --bnd with spaces--
        """
        let result = parser.parse(Data(mime.utf8))
        if case .mime = result { } else {
            Issue.record("Expected .mime for quoted boundary with spaces, got \(String(describing: result))")
        }
    }

    @Test
    func `Handles unquoted boundary value`() {
        let mime = """
        Content-Type: multipart/encrypted; boundary=abc123; protocol="application/pgp-encrypted"

        --abc123
        Content-Type: application/pgp-encrypted

        Version: 1

        --abc123
        Content-Type: application/octet-stream

        -----BEGIN PGP MESSAGE-----
        dGVzdA==
        -----END PGP MESSAGE-----

        --abc123--
        """
        let result = parser.parse(Data(mime.utf8))
        if case .mime = result { } else {
            Issue.record("Expected .mime for unquoted boundary, got \(String(describing: result))")
        }
    }

    @Test
    func `Handles very large payloads near size cap`() {
        // ~4 MB of body — well under the 50 MB XPC cap but large enough that
        // an O(n^2) parser would be visibly slow.
        let body = String(repeating: "Hello, world. ", count: 300_000)
        #expect(parser.parse(Data(body.utf8)) == nil)
    }

    @Test
    func `Plain text containing 'boundary' word is not misdetected`() {
        let text = "Subject: test\n\nWe discussed the boundary of the project today.\n"
        #expect(parser.parse(Data(text.utf8)) == nil)
    }

    @Test
    func `Detects PGP/MIME signed message`() {
        let mime = """
        MIME-Version: 1.0
        Content-Type: multipart/signed; boundary="sigbound"; protocol="application/pgp-signature"; micalg="pgp-sha256"

        --sigbound
        Content-Type: text/plain

        Hello

        --sigbound
        Content-Type: application/pgp-signature; name="signature.asc"

        -----BEGIN PGP SIGNATURE-----
        fakesig==
        -----END PGP SIGNATURE-----

        --sigbound--
        """
        let result = parser.parse(Data(mime.utf8))
        if case .mimeSignature = result { } else {
            Issue.record("Expected .mimeSignature, got \(String(describing: result))")
        }
    }

    @Test
    func `A delimiter with trailing whitespace is content, as for Mail`() {
        // Mail does not split there and shows the raw body, epilogue included:
        // "Signed" would then cover the attacker's text (E2E corpus padded-*).
        for pad in [" ", "  ", "\t"] {
            let mime = "MIME-Version: 1.0\r\nContent-Type: multipart/signed; boundary=\"b\"; " +
                "protocol=\"application/pgp-signature\"\r\n\r\n--b\(pad)\r\nContent-Type: text/plain\r\n\r\n" +
                "Hello\r\n--b\(pad)\r\nContent-Type: application/pgp-signature\r\n\r\n" +
                "-----BEGIN PGP SIGNATURE-----\r\nfakesig==\r\n-----END PGP SIGNATURE-----\r\n--b--\(pad)\r\n" +
                "Attacker text\r\n"
            #expect(parser.parse(Data(mime.utf8)) == nil, "pad \(pad.debugDescription)")
            let exact = mime.replacingOccurrences(of: "--b\(pad)\r\n", with: "--b\r\n")
                .replacingOccurrences(of: "--b--\(pad)\r\n", with: "--b--\r\n")
            if case .mimeSignature = parser.parse(Data(exact.utf8)) {} else { Issue.record("exact delimiters") }
        }
    }

    @Test
    func `A non-ASCII boundary is refused, as Mail cannot split at it`() {
        for boundary in [[0x62, 0xFF], [0x62, 0xC3, 0xBF], [0x62, 0x01]] as [[UInt8]] {
            var mime = Data("MIME-Version: 1.0\r\nContent-Type: multipart/signed; boundary=\"".utf8) + boundary
            mime += Data("\"; protocol=\"application/pgp-signature\"\r\n\r\n--".utf8) + boundary
            mime += Data("\r\nContent-Type: text/plain\r\n\r\nHello\r\n--".utf8) + boundary
            mime += Data("\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\n".utf8)
            mime += Data("fakesig==\r\n-----END PGP SIGNATURE-----\r\n--".utf8) + boundary +
                Data("--\r\nAttacker\r\n".utf8)
            #expect(parser.parse(mime) == nil, "\(boundary)")
        }
    }

    @Test
    func `PGP-MIME signed body is extracted byte-for-byte including headers and CRLFs`() {
        // RFC 3156 signs the *entire* first part — its headers, body, and
        // exact CRLFs — up to (not including) the CRLF before the boundary.
        // This is the byte sequence gpg hashed at sign time; any stripping or
        // trimming here breaks verification of genuinely valid signatures.
        // Reproduce exactly the wire format SecurityHandler.pgpMIMESigned emits:
        // canonicalBody placed directly after the first `--boundary` line.
        let canonicalBody = "Content-Type: text/plain; charset=utf-8\r\n" +
            "\r\n" +
            "Hello café — line one\r\n" +
            "line two with trailing space \r\n"
        let wire = "Content-Type: multipart/signed; boundary=\"b0und\"; " +
            "protocol=\"application/pgp-signature\"; micalg=\"pgp-sha256\"\r\n" +
            "\r\n" +
            "--b0und\r\n" +
            canonicalBody +
            "\r\n--b0und\r\n" +
            "Content-Type: application/pgp-signature; name=\"signature.asc\"\r\n" +
            "\r\n" +
            "-----BEGIN PGP SIGNATURE-----\r\n" +
            "fakesig==\r\n" +
            "-----END PGP SIGNATURE-----\r\n" +
            "--b0und--\r\n"
        guard case let .mimeSignature(body, sig) = parser.parse(Data(wire.utf8)) else {
            Issue.record("Expected .mimeSignature result")
            return
        }
        #expect(body == Data(canonicalBody.utf8), "Signed bytes must match canonicalBody exactly")
        let sigStr = String(data: sig, encoding: .utf8) ?? ""
        #expect(sigStr.hasPrefix("-----BEGIN PGP SIGNATURE-----"))
        #expect(sigStr.hasSuffix("-----END PGP SIGNATURE-----"))
    }

    @Test
    func `Inline PGP with BEGIN but no END returns nil`() {
        // A truncated body shouldn't trigger a half-baked decrypt.
        let truncated = """
        From: alice@example.com

        -----BEGIN PGP MESSAGE-----

        hQIMA0z9...
        """
        #expect(parser.parse(Data(truncated.utf8)) == nil)
    }

    @Test
    func `Inline PGP with END before BEGIN returns nil`() {
        // Real attacker payload would be more sophisticated; this
        // covers the obvious case where the markers are swapped.
        let swapped = """
        -----END PGP MESSAGE-----
        ciphertext-shaped-noise
        -----BEGIN PGP MESSAGE-----
        """
        // BEGIN comes after END, so extractInlinePGP searches from BEGIN
        // forward and finds no later END — returns nil.
        #expect(parser.parse(Data(swapped.utf8)) == nil)
    }

    @Test
    func `Inline PGP only extracts the first complete block`() {
        // Concatenated messages: should not blindly include both.
        // We grab the first BEGIN..END pair and stop.
        let multi = """
        -----BEGIN PGP MESSAGE-----
        first
        -----END PGP MESSAGE-----
        -----BEGIN PGP MESSAGE-----
        second
        -----END PGP MESSAGE-----
        """
        guard case let .inline(cipher) = parser.parse(Data(multi.utf8)) else {
            Issue.record("Expected .inline result")
            return
        }
        let extracted = String(data: cipher, encoding: .utf8) ?? ""
        #expect(extracted.contains("first"))
        #expect(!extracted.contains("second"))
    }

    @Test
    func `PGP-MIME with missing boundary falls through gracefully`() {
        // Content-Type lies about being multipart/encrypted but
        // doesn't specify a boundary — extractBoundary returns nil,
        // the .mime branch declines, and the inline check doesn't
        // match either. Parser returns nil rather than crashing.
        let lying = """
        Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"

        not-a-real-mime-body
        """
        #expect(parser.parse(Data(lying.utf8)) == nil)
    }

    @Test
    func `PGP-MIME with extra parts is rejected (RFC 3156 requires exactly two)`() {
        let mime = """
        Content-Type: multipart/encrypted; boundary="b"; protocol="application/pgp-encrypted"

        --b
        Content-Type: application/pgp-encrypted

        Version: 1

        --b
        Content-Type: application/octet-stream

        -----BEGIN PGP MESSAGE-----
        real-cipher
        -----END PGP MESSAGE-----

        --b
        Content-Type: application/octet-stream

        -----BEGIN PGP MESSAGE-----
        attacker-cipher
        -----END PGP MESSAGE-----

        --b--
        """
        #expect(parser.parse(Data(mime.utf8)) == nil)
    }

    // MARK: – Audit #5: top-level structure only

    private let sigBlock = "-----BEGIN PGP SIGNATURE-----\nfakesig==\n-----END PGP SIGNATURE-----"

    @Test
    func `Replayed signed part inside multipart-mixed is not a signature`() {
        // Attacker mixes Bob's replayed signed part with their own HTML part
        // that merely mentions multipart/signed and carries Bob's signature.
        let msg = """
        Content-Type: multipart/mixed; boundary="mix"

        --mix
        Content-Type: multipart/signed; boundary="sig"; protocol="application/pgp-signature"

        --sig
        Content-Type: text/plain

        Bob's replayed words

        --sig
        Content-Type: application/pgp-signature

        \(sigBlock)

        --sig--
        --mix
        Content-Type: text/html

        multipart/signed application/pgp-signature boundary="sig"
        \(sigBlock)
        --mix--
        """
        #expect(parser.parse(Data(msg.utf8)) == nil)
    }

    @Test
    func `Signature must come from part two only`() {
        // Part 1 contains a signature-looking block; part 2 is not a signature.
        let msg = """
        Content-Type: multipart/signed; boundary="s"; protocol="application/pgp-signature"

        --s
        Content-Type: text/plain

        \(sigBlock)

        --s
        Content-Type: text/plain

        not a signature
        --s--
        """
        #expect(parser.parse(Data(msg.utf8)) == nil)
    }

    @Test
    func `Boundary is taken from the top-level Content-Type only`() {
        // A boundary= in a body header or a different parameter must not be used.
        let msg = """
        Content-Type: multipart/signed; protocol="application/pgp-signature"; boundary=real
        X-Note: boundary="fake"

        --real
        Content-Type: text/plain

        hi

        --real
        Content-Type: application/pgp-signature

        \(sigBlock)

        --real--
        """
        guard case let .mimeSignature(body, _) = parser.parse(Data(msg.utf8)) else {
            Issue.record("Expected .mimeSignature")
            return
        }
        #expect((String(data: body, encoding: .utf8) ?? "").contains("hi"))
    }

    @Test
    func `Folded headers and uppercase parameters are understood, CRLF and non-UTF8 bytes survive`() {
        var data = Data((
            "CONTENT-TYPE: Multipart/Signed;\r\n PROTOCOL=\"Application/PGP-Signature\";\r\n BOUNDARY=\"Bx\"\r\n\r\n" +
                "preamble\r\n--Bx\r\nContent-Type: text/plain\r\n\r\ncaf"
        ).utf8)
        data.append(0xE9) // not valid UTF-8
        data.append(Data(
            "\r\n--Bx\r\nContent-Type: application/pgp-signature\r\n\r\n\(sigBlock)\r\n--Bx--\r\nepilogue\r\n".utf8,
        ))
        guard case let .mimeSignature(body, sig) = parser.parse(data) else {
            Issue.record("Expected .mimeSignature")
            return
        }
        #expect(body.last == 0xE9)
        #expect((String(data: sig, encoding: .utf8) ?? "").hasPrefix("-----BEGIN PGP SIGNATURE-----"))
    }

    @Test
    func `Wrong protocol parameter is rejected`() {
        let msg = """
        Content-Type: multipart/signed; boundary="s"; protocol="application/x-other"

        --s
        Content-Type: text/plain

        hi

        --s
        Content-Type: application/pgp-signature

        \(sigBlock)

        --s--
        """
        #expect(parser.parse(Data(msg.utf8)) == nil)
    }

    @Test
    func `Clearsign must be the whole body`() {
        let block = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nhello\n\(sigBlock)"
        let ok = "Subject: x\n\n\(block)\n\n"
        guard case .inlineSigned = parser.parse(Data(ok.utf8)) else {
            Issue.record("Expected .inlineSigned")
            return
        }
        // Forged text after the signature block, text before it, a second block,
        // and a non-text/plain top level all disqualify the message.
        let trailing = "Subject: x\n\n\(block)\nPay Mallory 1000 EUR\n"
        let leading = "Subject: x\n\nPay Mallory 1000 EUR\n\(block)\n"
        let doubled = "Subject: x\n\n\(block)\n\(block)\n"
        let html = "Subject: x\nContent-Type: text/html\n\n\(block)\n"
        for bad in [trailing, leading, doubled, html] {
            #expect(parser.parse(Data(bad.utf8)) == nil)
        }
    }

    @Test
    func `Inline encrypted only in a text-plain top level`() {
        let armor = "-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----"
        #expect(parser.parse(Data("Content-Type: text/html\n\n\(armor)\n".utf8)) == nil)
        #expect(parser.parse(Data("Content-Type: text/plain; charset=utf-8\n\n\(armor)\n".utf8)) != nil)
    }

    @Test
    func `Two Content-Type headers are rejected`() {
        let msg = """
        Content-Type: text/plain
        Content-Type: multipart/signed; boundary="s"; protocol="application/pgp-signature"

        -----BEGIN PGP MESSAGE-----
        abc
        -----END PGP MESSAGE-----
        """
        #expect(parser.parse(Data(msg.utf8)) == nil)
    }

    @Test
    func `Repeated or RFC 2231 boundary parameters are rejected`() {
        // Another MIME parser may pick the other boundary: a parser differential.
        let body = """

        --s
        Content-Type: text/plain

        hi

        --s
        Content-Type: application/pgp-signature

        \(sigBlock)

        --s--
        """
        let proto = "protocol=\"application/pgp-signature\""
        for header in [
            "Content-Type: multipart/signed; boundary=\"s\"; boundary=\"t\"; \(proto)",
            "Content-Type: multipart/signed; boundary=\"s\"; boundary*=\"t\"; \(proto)",
            "Content-Type: multipart/signed; boundary=\"s\"; \(proto); protocol=\"text/plain\"",
        ] {
            #expect(parser.parse(Data((header + "\n" + body).utf8)) == nil)
        }
        // A backslash quoted-pair is unescaped by RFC parsers but not by ours.
        let escaped = "Content-Type: multipart/signed; boundary=\"s\\\\x\"; \(proto)"
        #expect(parser.parse(Data((escaped + "\n" + body).utf8)) == nil)
    }

    @Test
    func `Latin-1 inline clearsigned mail is still recognised`() {
        var bytes = Data("Subject: x\n\n-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nGr".utf8)
        bytes.append(0xFC) // ü in ISO-8859-1, invalid as UTF-8
        bytes.append(Data("ße\n\(sigBlock)\n".utf8))
        guard case .inlineSigned = parser.parse(bytes) else {
            Issue.record("Expected .inlineSigned for a Latin-1 body")
            return
        }
    }

    @Test
    func `the signed part is canonicalized to CRLF, as Mail hands the extension LF line endings`() {
        let lfWire = "Content-Type: multipart/signed; boundary=\"b\"; protocol=\"application/pgp-signature\"\n\n" +
            "--b\nContent-Type: text/plain\n\nline one\r\nline two\n\n--b\n" +
            "Content-Type: application/pgp-signature\n\n-----BEGIN PGP SIGNATURE-----\nx\n-----END PGP SIGNATURE-----\n--b--\n"
        guard case let .mimeSignature(body, _) = parser.parse(Data(lfWire.utf8)) else {
            Issue.record("Expected .mimeSignature")
            return
        }
        // Bare LFs gain a CR; the existing CRLF is not doubled.
        #expect(body == Data("Content-Type: text/plain\r\n\r\nline one\r\nline two\r\n".utf8))
    }
}

@Suite("Keyserver pin set integrity")
struct KeyserverPinSetTests {
    @Test
    func `Pinned SPKI set has at least one entry`() {
        // A zero-entry set silently disables pinning — make sure the
        // build never accidentally ships in that state.
        #expect(!KeyserverSession.pinnedSPKIHashes.isEmpty)
    }

    @Test
    func `Pinned SPKI entries are all 32 bytes (SHA-256)`() {
        // The 32-byte check would silently pass on a 32-character
        // base64 string stored as UTF-8 bytes. A round-trip through
        // base64 confirms the entries are actually raw digest bytes
        // (decoding then re-encoding yields the same Data).
        for hash in KeyserverSession.pinnedSPKIHashes {
            #expect(hash.count == 32, "Pin hash \(hash.base64EncodedString()) is \(hash.count) bytes, expected 32")
            let b64 = hash.base64EncodedString()
            let decoded = Data(base64Encoded: b64)
            #expect(
                decoded == hash,
                "Pin hash must round-trip through base64 — confirms raw SHA-256 bytes, not a string",
            )
        }
    }
}

extension PGPContent: Equatable {
    /// Compare associated payloads, not just the case discriminator —
    /// otherwise an assertion like `result == .inline(expectedCipher)`
    /// would silently pass when the cipher bytes differ.
    public static func == (lhs: PGPContent, rhs: PGPContent) -> Bool {
        switch (lhs, rhs) {
        case let (.mime(a), .mime(b)):
            a == b
        case let (.inline(a), .inline(b)):
            a == b
        case let (.inlineSigned(a), .inlineSigned(b)):
            a == b
        case let (.mimeSignature(body: a1, signature: a2), .mimeSignature(body: b1, signature: b2)):
            a1 == b1 && a2 == b2
        default:
            false
        }
    }
}
