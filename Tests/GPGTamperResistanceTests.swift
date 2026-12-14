import Foundation
import Testing

/// Verifies that GPGHelper correctly rejects tampered ciphertext, missing keys,
/// and forged signatures. These are the audit's P3 #18 and #19 test gaps.
@Suite("GPGHelper tamper resistance")
struct GPGTamperResistanceTests {
    let helper: GPGHelper

    init() async {
        helper = GPGHelper()
    }

    /// Returns the fingerprint of the first secret key, or skips the test.
    private func firstSecretKeyFingerprint() async throws -> String {
        let keys = try await helper._listSecretKeys()
        guard let key = keys.first else {
            Issue.record("No secret keys in keyring — skipping")
            throw GPGError.noSigningKey
        }
        return key.fingerprint
    }

    @Test
    func `tampered ciphertext fails to decrypt`() async throws {
        let fp = try await firstSecretKeyFingerprint()
        let plaintext = Data("tamper me".utf8)
        let ciphertext = try await helper._encrypt(plaintext, [fp], nil)

        // Flip a byte somewhere inside the ASCII-armored body (past the
        // header line). The resulting blob is no longer a valid PGP message.
        var tampered = ciphertext
        let idx = tampered.count / 2
        tampered[idx] = tampered[idx] &+ 1

        await #expect(throws: (any Error).self) {
            _ = try await helper._decrypt(tampered)
        }
    }

    @Test
    func `decrypting random bytes fails cleanly`() async {
        let garbage = Data((0 ..< 2048).map { _ in UInt8.random(in: 0 ... 255) })
        await #expect(throws: (any Error).self) {
            _ = try await helper._decrypt(garbage)
        }
    }

    @Test
    func `a PGP/MIME signature still verifies after Mail turns CRLF into LF`() async throws {
        let fp = try await firstSecretKeyFingerprint()
        let entity = "Content-Type: text/plain; charset=utf-8\r\n\r\nSigned on the wire.\r\n"
        // A binary-mode signature, as other clients send; Alp's own --textmode
        // signatures survive the LF conversion without canonicalization.
        let (signature, _, _) = try await helper.runGPGRaw(
            ["--batch", "--armor", "--detach-sign", "--local-user", fp, "--output", "-"], input: Data(entity.utf8),
        )
        let wire =
            try "Content-Type: multipart/signed; boundary=\"b\"; protocol=\"application/pgp-signature\"\r\n\r\n" +
            "--b\r\n" + entity + "\r\n--b\r\nContent-Type: application/pgp-signature\r\n\r\n" +
            #require(String(bytes: signature, encoding: .utf8)) + "\r\n--b--\r\n"
        let asMailStoresIt = wire.replacingOccurrences(of: "\r\n", with: "\n")
        guard case let .mimeSignature(body, sig) = PGPMessageParser().parse(Data(asMailStoresIt.utf8)) else {
            Issue.record("Expected .mimeSignature")
            return
        }
        let (valid, _, _) = try await helper._verify(body, signature: sig)
        #expect(valid)
    }

    @Test
    func `verifying tampered detached signature returns invalid`() async throws {
        let fp = try await firstSecretKeyFingerprint()
        let body = Data("sign-me body".utf8)
        let (signature, _) = try await helper._sign(body, signer: fp)

        // Verify against a different body — the signature must not validate.
        let differentBody = Data("sign-me BODY".utf8)
        let (valid, _, _) = try await helper._verify(differentBody, signature: signature)
        #expect(valid == false)
    }

    @Test
    func `encrypt rejects obviously malformed fingerprints`() async {
        let plaintext = Data("x".utf8)
        await #expect(throws: (any Error).self) {
            _ = try await helper._encrypt(plaintext, ["--homedir=/tmp/fake"], nil)
        }
        await #expect(throws: (any Error).self) {
            _ = try await helper._encrypt(plaintext, ["0000000000000000"], nil) // too short
        }
    }
}
