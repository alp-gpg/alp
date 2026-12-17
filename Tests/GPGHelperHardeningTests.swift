import Foundation
import Testing

private let hermeticKeyring = ProcessInfo.processInfo.environment["ALP_HERMETIC_KEYRING"] == "1"

/// Out-of-band gpg CLI (not through GPGHelper), same idea as GPGKeyLifecycleTests.
@discardableResult
private func gpgCLI(_ arguments: [String]) throws -> String {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    process.arguments = ["gpg"] + arguments
    var environment = ProcessInfo.processInfo.environment
    environment["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/opt/local/bin:/usr/bin:/bin"
    process.environment = environment
    let out = Pipe()
    process.standardOutput = out
    process.standardError = Pipe()
    try process.run()
    let data = out.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    return String(bytes: data, encoding: .utf8) ?? ""
}

/// Mints a passphrase-less key with the given UID and returns its fingerprint.
private func mintKey(uid: String, email: String, preferences: [String] = []) throws -> String {
    let status = try gpgCLI([
        // UTF-8 whatever the locale: under a Latin-1 one (the CI runner's) gpg
        // re-encodes the user ID from Latin-1.
        "--batch", "--yes", "--utf8-strings", "--passphrase", "", "--status-fd", "1",
    ] + preferences + [
        "--quick-gen-key", "\(uid) <\(email)>", "default", "default", "never",
    ])
    return try #require(
        status.split(separator: "\n").first { $0.hasPrefix("[GNUPG:] KEY_CREATED ") }
            .flatMap { $0.split(separator: " ").dropFirst(3).first.map(String.init) },
        "key for \(email) was not created",
    )
}

private func randomData(_ count: Int) -> Data {
    Data((0 ..< count).map { _ in UInt8.random(in: .min ... .max) })
}

private func uniqueEmail(_ tag: String) -> String {
    "\(tag)-\(UUID().uuidString.prefix(8).lowercased())@alp.invalid"
}

// MARK: – Status-line parsing (#1)

@Suite("Status line parsing is anchored to [GNUPG:] records")
struct StatusLineParsingTests {
    static let fpr = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
    static let subFpr = "1111111111111111111111111111111111111111"
    static let keyid = "ABCDEF0123456789"

    @Test
    func `a UID on an 'encrypted with' line cannot forge a good signature`() async {
        // Verbatim shape of gpg's decrypt stderr for an UNSIGNED message
        // encrypted to an attacker key whose UID embeds a status keyword.
        let status = """
        [GNUPG:] ENC_TO EC689BC7E31D658F 18 0
        gpg: encrypted with cv25519 key, ID EC689BC7E31D658F, created 2026-12-13
              "Mallory GOODSIG BBBBBBBBBBBBBBBB Alice <m@evil.test>"
        [GNUPG:] DECRYPTION_OKAY
        [GNUPG:] GOODMDC
        """
        let v = await GPGHelper().testSignatureVerdict(status)
        #expect(!v.isValid)
        #expect(v.fingerprint == nil)
        #expect(v.displayName == nil)
    }

    @Test
    func `keywords are only honoured as the second token of a line starting with the marker`() async {
        let forged = [
            "x [GNUPG:] GOODSIG \(Self.keyid) Alice",
            "  [GNUPG:] GOODSIG \(Self.keyid) Alice",
            "gpg: [GNUPG:] GOODSIG \(Self.keyid) Alice",
            "[GNUPG:]GOODSIG \(Self.keyid) Alice",
            "[GNUPG:] x GOODSIG \(Self.keyid) Alice",
        ]
        for line in forged {
            let v = await GPGHelper().testSignatureVerdict(line)
            #expect(!v.isValid, "accepted: \(line)")
        }
    }

    @Test
    func `more than one signature fails closed`() async {
        let status = """
        [GNUPG:] NEWSIG
        [GNUPG:] GOODSIG \(Self.keyid) Alice <alice@example.com>
        [GNUPG:] VALIDSIG \(Self.fpr) 2024-01-01 1700000000 0 4 0 22 8 01 \(Self.fpr)
        [GNUPG:] NEWSIG
        [GNUPG:] GOODSIG 1111111111111111 Mallory <m@example.com>
        [GNUPG:] VALIDSIG \(Self.subFpr) 2024-01-01 1700000000 0 4 0 22 8 01 \(Self.subFpr)
        """
        let v = await GPGHelper().testSignatureVerdict(status)
        #expect(!v.isValid)
        #expect(v.fingerprint == nil)
    }

    @Test
    func `a good signature plus a bad one is not valid`() async {
        let status = """
        [GNUPG:] GOODSIG \(Self.keyid) Alice
        [GNUPG:] BADSIG 1111111111111111 Mallory
        """
        #expect(await !GPGHelper().testSignatureVerdict(status).isValid)
    }

    @Test
    func `VALIDSIG reports the primary key fingerprint, not the signing subkey`() async {
        let status = """
        [GNUPG:] NEWSIG
        [GNUPG:] GOODSIG \(Self.keyid) Alice <alice@example.com>
        [GNUPG:] VALIDSIG \(Self.subFpr) 2024-01-01 1700000000 0 4 0 22 8 00 \(Self.fpr)
        """
        let v = await GPGHelper().testSignatureVerdict(status)
        #expect(v.isValid)
        #expect(v.fingerprint == Self.fpr)
    }

    @Test
    func `a trust level cannot be forged from human text`() {
        #expect(GPGHelper.parseTrustLevel(from: "gpg: note TRUST_ULTIMATE\n      \"Mallory TRUST_ULTIMATE\"") == nil)
        #expect(GPGHelper.parseTrustLevel(from: "[GNUPG:] TRUST_FULLY 0 pgp") == "fully")
    }

    @Test
    func `import, key-created and micalg parsers ignore unanchored text`() {
        let spoof = """
        gpg: key "x IMPORT_OK 1 \(Self.fpr)"
              "x KEY_CREATED B \(Self.fpr)"
        note SIG_CREATED D 22 8 00 1700000000 \(Self.fpr)
        """
        #expect(GPGHelper.parseImportResult(from: spoof) == nil)
        #expect(GPGHelper.parseImportedFingerprints(from: spoof).isEmpty)
        #expect(GPGHelper.parseKeyCreatedFingerprint(from: spoof) == nil)
        #expect(GPGHelper.parseMicalg(from: spoof) == nil)

        let real = """
        [GNUPG:] SIG_CREATED D 22 10 00 1700000000 \(Self.fpr)
        [GNUPG:] KEY_CREATED B \(Self.fpr) handle
        [GNUPG:] IMPORT_OK 1 \(Self.fpr)
        """
        #expect(GPGHelper.parseMicalg(from: real) == "pgp-sha512")
        #expect(GPGHelper.parseKeyCreatedFingerprint(from: real) == Self.fpr)
        #expect(GPGHelper.parseImportResult(from: real)?.fingerprint == Self.fpr)
        #expect(GPGHelper.parseImportedFingerprints(from: real) == [Self.fpr])
    }

    @Test
    func `decryption must be confirmed by a DECRYPTION_OKAY record`() throws {
        try GPGHelper.requireDecryptionOkay("[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] DECRYPTION_OKAY\n")
        #expect(throws: GPGError.self) { try GPGHelper.requireDecryptionOkay("") }
        #expect(throws: GPGError.self) {
            try GPGHelper.requireDecryptionOkay("      \"Mallory DECRYPTION_OKAY\"\n[GNUPG:] DECRYPTION_FAILED\n")
        }
    }

    @Test
    func `64-hex v6 fingerprints are valid`() {
        #expect(GPGHelper.isValidFingerprint(String(repeating: "A1", count: 32)))
        #expect(!GPGHelper.isValidFingerprint(String(repeating: "A", count: 63)))
    }
}

@Suite(
    "Status spoofing against a real gpg",
    .enabled(if: hermeticKeyring, "requires the scratch keyring — run scripts/test.sh"),
    .serialized,
)
struct StatusSpoofingGPGTests {
    @Test
    func `unsigned message encrypted to a booby-trapped key is not reported as signed`() async throws {
        let victim = try mintKey(uid: "Victim", email: uniqueEmail("victim"))
        let attacker = try mintKey(
            uid: "Mallory GOODSIG BBBBBBBBBBBBBBBB Alice",
            email: uniqueEmail("mallory"),
        )
        let helper = GPGHelper()
        let cipher = try await helper._encrypt(Data("not signed".utf8), [victim, attacker], nil)
        let (plain, signer, signerName, badSignature) = try await helper._decrypt(cipher)
        #expect(plain == Data("not signed".utf8))
        #expect(signer == nil)
        #expect(signerName == nil)
        #expect(!badSignature)
    }

    @Test
    func `encrypted mail signed by an unknown key decrypts and reports the signature as invalid`() async throws {
        // gpg exits 2 here (ERRSIG, no public key) although decryption succeeded.
        let recipient = try mintKey(uid: "Recipient", email: uniqueEmail("rcpt"))
        let stranger = try mintKey(uid: "Stranger", email: uniqueEmail("stranger"))
        let helper = GPGHelper()
        let cipher = try await helper._encrypt(Data("from a stranger".utf8), [recipient, stranger], stranger)
        try await helper._deleteSecretKey(stranger)
        try await helper._deletePublicKey(stranger)
        let (plain, signer, signerName, badSignature) = try await helper._decrypt(cipher)
        #expect(plain == Data("from a stranger".utf8))
        #expect(signer == nil)
        #expect(signerName == nil)
        #expect(badSignature)
    }

    @Test
    func `the XPC reply carries the plaintext together with invalidSignature`() async throws {
        let recipient = try mintKey(uid: "Recipient", email: uniqueEmail("rcpt"))
        let stranger = try mintKey(uid: "Stranger", email: uniqueEmail("stranger"))
        let helper = GPGHelper()
        let cipher = try await helper._encrypt(Data("over XPC".utf8), [recipient, stranger], stranger)
        try await helper._deleteSecretKey(stranger)
        try await helper._deletePublicKey(stranger)
        let (plain, signer, error): (Data?, String?, NSError?) = await withCheckedContinuation { cont in
            helper.decrypt(data: cipher) { plain, signer, _, error in cont.resume(returning: (plain, signer, error)) }
        }
        #expect(plain == Data("over XPC".utf8))
        #expect(signer == nil)
        #expect(error.map(GPGError.isInvalidSignature) == true)
    }

    @Test
    func `a capped output is a failure even when the inner signature failed too`() async throws {
        // gpg still prints DECRYPTION_OKAY when --max-output cuts the plaintext short.
        let recipient = try mintKey(uid: "Recipient", email: uniqueEmail("rcpt"))
        let stranger = try mintKey(uid: "Stranger", email: uniqueEmail("stranger"))
        let helper = GPGHelper()
        let cipher = try await helper._encrypt(Data("longer than three bytes".utf8), [recipient, stranger], stranger)
        try await helper._deleteSecretKey(stranger)
        try await helper._deletePublicKey(stranger)
        await #expect(throws: GPGError.self) {
            _ = try await helper.runGPGWithStatus(
                ["--yes", "--decrypt", "--status-fd", "2", "--max-output", "3", "--output", "-"], input: cipher,
            )
        }
    }

    @Test
    func `a user ID the key's owner added without certification is marked, the certified one is not`() async throws {
        let me = try mintKey(uid: "Me", email: uniqueEmail("me"))
        let eveEmail = uniqueEmail("eve"), bobEmail = uniqueEmail("bob")
        let eve = try mintKey(uid: "Eve", email: eveEmail)
        // Eve's key is valid only through my certification of her own user ID.
        let trust = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try Data("\(eve):2:\n".utf8).write(to: trust)
        defer { try? FileManager.default.removeItem(at: trust) }
        _ = try gpgCLI(["--batch", "--import-ownertrust", trust.path])
        _ = try gpgCLI(["--batch", "--yes", "-u", me, "--quick-lsign-key", eve, "Eve <\(eveEmail)>"])
        _ = try gpgCLI(["--batch", "--passphrase", "", "--quick-add-uid", eve, "Bob <\(bobEmail)>"])
        let helper = GPGHelper()
        #expect(await helper.signerLabel("Eve <\(eveEmail)>", eve) == "Eve <\(eveEmail)>")
        #expect(await helper.signerLabel("Bob <\(bobEmail)>", eve) == "Bob <\(bobEmail)> (unverified key)")
        // Anything the listing does not confirm stays marked.
        #expect(await helper.signerLabel("Me <x@y>", me) == "Me <x@y> (unverified key)")
        #expect(await helper.signerLabel("Eve <\(eveEmail)>", nil) == "Eve <\(eveEmail)> (unverified key)")
    }

    @Test
    func `a certified user ID with escaped characters keeps its unmarked label`() async throws {
        // gpg escapes these differently in status lines and in --with-colons.
        let email = uniqueEmail("escape")
        let fpr = try mintKey(uid: "Jürgen (work: 100%)", email: email)
        let helper = GPGHelper()
        let data = Data("hello\r\n".utf8)
        let (signature, _) = try await helper._sign(data, signer: fpr)
        let (valid, signer, label) = try await helper._verify(data, signature: signature)
        #expect(valid)
        #expect(signer == fpr)
        #expect(label == "Jürgen (work: 100%) <\(email)>")
        // Status lines escape a newline in the user ID; decoded, it must not reach the label.
        #expect(await helper.testSignatureVerdict("[GNUPG:] GOODSIG 0 Bob%0AValid <b@x>\n").displayName
            == "Bob\nValid <b@x>")
        #expect(GPGHelper.displaySafe("Bob\nValid <b@x>") == "BobValid <b@x>")
    }

    @Test
    func `signerKey lists the key by fingerprint and refuses anything else`() async throws {
        let email = uniqueEmail("signer")
        let fpr = try mintKey(uid: "Signer", email: email)
        let helper = GPGHelper()
        let key = try #require(try await helper._signerKey(fpr))
        #expect(key.emails == [email])
        await #expect(throws: GPGError.self) { _ = try await helper._signerKey(email) }
        await #expect(throws: GPGError.self) { _ = try await helper._signerKey(String(fpr.suffix(16))) }
    }

    @Test
    func `a file signed by an unknown key decrypts and reports the signature as invalid`() async throws {
        let recipient = try mintKey(uid: "Recipient", email: uniqueEmail("rcpt"))
        let stranger = try mintKey(uid: "Stranger", email: uniqueEmail("stranger"))
        let helper = GPGHelper()
        let cipher = try await helper._encrypt(Data("file from a stranger".utf8), [recipient, stranger], stranger)
        try await helper._deleteSecretKey(stranger)
        try await helper._deletePublicKey(stranger)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let input = dir.appendingPathComponent("note.txt.gpg"), output = dir.appendingPathComponent("note.txt")
        try cipher.write(to: input)
        let (signer, _, badSignature) = try await helper._decryptFile(inputPath: input.path, outputPath: output.path)
        #expect(try Data(contentsOf: output) == Data("file from a stranger".utf8))
        #expect(signer == nil)
        #expect(badSignature)
    }
}

@Suite("Decryption with a failed inner signature")
struct OnlySignatureFailedTests {
    static let decrypted = """
    [GNUPG:] BEGIN_DECRYPTION
    [GNUPG:] PLAINTEXT 62 1797350173
    [GNUPG:] NEWSIG o@x.test
    """
    static let done = """
    [GNUPG:] DECRYPTION_OKAY
    [GNUPG:] GOODMDC
    [GNUPG:] END_DECRYPTION
    [GNUPG:] FAILURE gpg-exit 33554433
    """

    @Test
    func `an unknown or altered signature alone still counts as decrypted`() {
        let unknown = "[GNUPG:] ERRSIG 6D9C68D3796D67DA 22 10 00 1797350173 9 13EC\n[GNUPG:] NO_PUBKEY 6D9C68D3796D67DA"
        #expect(GPGHelper.onlySignatureFailed(Self.decrypted + "\n" + unknown + "\n" + Self.done))
        let altered = "[GNUPG:] BADSIG 6D9C68D3796D67DA Other <o@x.test>"
        #expect(GPGHelper.onlySignatureFailed(Self.decrypted + "\n" + altered + "\n" + Self.done))
        let revoked = "[GNUPG:] REVKEYSIG 6D9C68D3796D67DA Other <o@x.test>\n[GNUPG:] KEYREVOKED"
        #expect(GPGHelper.onlySignatureFailed(Self.decrypted + "\n" + revoked + "\n" + Self.done))
    }

    @Test
    func `any other trouble fails the decryption`() {
        let err = "[GNUPG:] ERRSIG 6D9C68D3796D67DA 22 10 00 1797350173 9 13EC"
        // The output cap cut the plaintext short: gpg still says DECRYPTION_OKAY.
        let capped = Self.decrypted + "\n[GNUPG:] NODATA 3\n" + err + "\n" + Self.done
        #expect(!GPGHelper.onlySignatureFailed(capped))
        #expect(!GPGHelper.onlySignatureFailed(Self.decrypted + "\n" + err + "\n[GNUPG:] DECRYPTION_FAILED\n"))
        #expect(!GPGHelper.onlySignatureFailed(Self.decrypted + "\n" + err + "\n" + err + "\n" + Self.done))
        #expect(!GPGHelper.onlySignatureFailed(Self.decrypted + "\n" + Self.done)) // no signature problem at all
        #expect(!GPGHelper.onlySignatureFailed(Self.decrypted + "\n" + err + "\n[GNUPG:] DECRYPTION_OKAY\n"))
        // A record a clean run does not produce fails it, whatever it is.
        #expect(!GPGHelper.onlySignatureFailed(Self.decrypted + "\n" + err + "\n[GNUPG:] SOMETHING_NEW\n" + Self.done))
        #expect(!GPGHelper
            .onlySignatureFailed(Self.decrypted + "\n" + err + "\n[GNUPG:] FAILURE decrypt 1\n" + Self.done))
        // A user ID cannot fake the records.
        #expect(!GPGHelper.onlySignatureFailed("gpg: \"x [GNUPG:] ERRSIG\" [GNUPG:] DECRYPTION_OKAY END_DECRYPTION"))
    }

    @Test
    func `only a reported signature counts as one`() {
        #expect(GPGHelper.carriesSignature("[GNUPG:] NEWSIG\n[GNUPG:] REVKEYSIG 6D9C68D3796D67DA x"))
        #expect(!GPGHelper.carriesSignature("[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] END_DECRYPTION"))
        #expect(!GPGHelper.carriesSignature("gpg: Mallory [GNUPG:] GOODSIG"))
    }
}

// MARK: – Process I/O (#4)

@Suite("gpg process I/O", .serialized)
struct ProcessIOTests {
    @Test
    func `megabytes through stdin and stdout do not deadlock`() async throws {
        // --store wraps stdin in a literal packet: output as large as the input,
        // so both pipes overflow their ~64 KB buffers. No keyring needed.
        let input = randomData(2 * 1024 * 1024)
        let result = try await GPGHelper().runGPGRaw(
            ["--batch", "--store", "--output", "-"], input: input, timeout: 60,
        )
        #expect(result.exitCode == 0)
        #expect(result.stdout.count > input.count)
    }

    @Test
    func `gpg exiting without reading its input is reported, not fatal`() async throws {
        let result = try await GPGHelper().runGPGRaw(
            ["--batch", "--no-such-option-alp"], input: Data(count: 4 * 1024 * 1024), timeout: 60,
        )
        #expect(result.exitCode != 0)
    }

    @Test
    func `a hung gpg is killed by the watchdog`() async {
        // Reading stdin that is never closed would hang; with no input the
        // watchdog must still fire on a process that outlives the timeout.
        await #expect(throws: GPGError.self) {
            _ = try await GPGHelper.execute(path: "/bin/sleep", args: ["30"], input: nil, timeout: 0.5)
        }
    }

    @Test
    func `a 1 MB payload round-trips through encrypt and decrypt`() async throws {
        let helper = GPGHelper()
        guard let key = try await helper._listSecretKeys().first else {
            Issue.record("No secret keys in keyring — skipping")
            return
        }
        let payload = randomData(1024 * 1024)
        let cipher = try await helper._encrypt(payload, [key.fingerprint], nil)
        let (plain, _, _, _) = try await helper._decrypt(cipher)
        #expect(plain == payload)
    }
}

// MARK: – Recipient lookup (#5), Bcc (#10)

@Suite(
    "Recipient lookup and hidden recipients",
    .enabled(if: hermeticKeyring, "requires the scratch keyring — run scripts/test.sh"),
    .serialized,
)
struct RecipientLookupTests {
    @Test
    func `two usable keys for one address are ambiguous, not first-wins`() async throws {
        let email = uniqueEmail("dup")
        _ = try mintKey(uid: "Dup One", email: email)
        _ = try mintKey(uid: "Dup Two", email: email)
        await #expect(throws: GPGError.self) {
            _ = try await GPGHelper()._publicKeyExists(email: email)
        }
    }

    @Test
    func `a revoked key is not a candidate, the live one wins`() async throws {
        let email = uniqueEmail("rev")
        let helper = GPGHelper()
        let old = try mintKey(uid: "Old", email: email)
        _ = try await helper._revokePrimaryKey(old, reasonCode: 2, description: nil)
        #expect(try await helper._publicKeyExists(email: email) == (false, nil))

        let live = try mintKey(uid: "Live", email: email)
        let (found, fingerprint) = try await helper._publicKeyExists(email: email)
        #expect(found)
        #expect(fingerprint == live)
        let listed = try #require(try await helper._listAllKeys().first { $0.fingerprint == old })
        #expect(listed.isRevoked)
        #expect(!listed.isUsable)
    }

    @Test
    func `hidden recipients are encrypted to without their key ID in the message`() async throws {
        let visible = try mintKey(uid: "Visible", email: uniqueEmail("vis"))
        let hidden = try mintKey(uid: "Hidden", email: uniqueEmail("hid"))
        let helper = GPGHelper()
        let cipher = try await helper._encrypt(Data("bcc".utf8), [visible], nil, hidden: [hidden])

        let packets = try await helper.runGPGRaw(["--list-packets"], input: cipher)
        let text = String(data: packets.stdout, encoding: .utf8) ?? ""
        let keyIDs = text.components(separatedBy: "\n").compactMap { line -> String? in
            guard let range = line.range(of: "keyid ") else { return nil }
            return String(line[range.upperBound...])
        }
        #expect(keyIDs.count == 2)
        #expect(keyIDs.contains("0000000000000000"))
        #expect(!keyIDs.contains { hidden.uppercased().hasSuffix($0.uppercased()) })

        // The hidden recipient can still read it.
        let (plain, _, _, _) = try await helper._decrypt(cipher)
        #expect(plain == Data("bcc".utf8))
    }

    @Test
    func `a recipient preferring SHA-1 does not make Alp sign with it`() async throws {
        let old = try mintKey(uid: "Old", email: uniqueEmail("old"),
                              preferences: ["--default-preference-list", "3DES SHA1 Uncompressed"])
        let signer = try mintKey(uid: "Signer", email: uniqueEmail("sig"))
        let helper = GPGHelper()
        let digests: (Data) async throws -> [String] = { cipher in
            let packets = try await helper.runGPGRaw(["--list-packets"], input: cipher).stdout
            let text = String(bytes: packets, encoding: .utf8) ?? ""
            return text.components(separatedBy: "\n").filter { $0.contains("digest algo ") }
        }
        // Without the flag gpg follows the recipient (digest algo 2 is SHA-1).
        let plain = try await helper.runGPGRaw(["--batch", "--trust-model", "always", "--armor", "--encrypt",
                                                "--sign", "--local-user", signer, "--recipient", old],
                                               input: Data("x".utf8)).stdout
        #expect(try await digests(plain).contains { $0.contains("digest algo 2,") })

        let cipher = try await helper._encrypt(Data("x".utf8), [old, signer], signer)
        let lines = try await digests(cipher)
        #expect(lines.count == 1)
        #expect(lines.allSatisfy { $0.contains("digest algo 10,") }) // SHA-512
    }

    @Test
    func `hidden recipients are validated like recipients`() async {
        await #expect(throws: GPGError.self) {
            _ = try await GPGHelper()._encrypt(Data("x".utf8), [], nil, hidden: ["--homedir=/tmp/evil"])
        }
    }
}

// MARK: – Key listing flags (#5)

@Suite("Colon listing validity")
struct ColonValidityTests {
    private static let fpr = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"

    @Test
    func `revoked and disabled primaries and revoked UIDs are parsed`() async {
        let listing = """
        pub:r:255:22:AAAAAAAAAAAAAAAA:1700000000:::u:::scESC:::::ed25519:::0:
        fpr:::::::::\(Self.fpr):
        uid:r::::1700000000::HASH1::Old <old@example.test>::::::::::0:
        uid:u::::1700000000::HASH2::Live <live@example.test>::::::::::0:
        pub:-:255:22:BBBBBBBBBBBBBBBB:1700000000:::-:::scESCD:::::ed25519:::0:
        fpr:::::::::2222222222222222222222222222222222222222:
        uid:-::::1700000000::HASH3::Off <off@example.test>::::::::::0:
        """
        let keys = await GPGHelper().testParseColonKeyListing(listing)
        #expect(keys.count == 2)
        let revoked = keys[0]
        #expect(revoked.isRevoked)
        #expect(!revoked.isUsable)
        #expect(revoked.userIDValidity == ["r", "u"])
        // The revoked UID contributes no address; the index space stays intact.
        #expect(revoked.emails == ["live@example.test"])
        #expect(revoked.userIDs.count == 2)
        #expect(keys[1].isDisabled)
        #expect(!keys[1].isUsable)
    }

    @Test
    func `JSON from a helper without the validity fields still decodes`() throws {
        let legacy = """
        {"fingerprint":"\(Self.fpr)","userIDs":["A <a@example.test>"],"capabilities":"scESC",\
        "hasSecretKey":false,"subkeys":[]}
        """
        let key = try JSONDecoder().decode(GPGKeyInfo.self, from: Data(legacy.utf8))
        #expect(key.isUsable)
        #expect(key.emails == ["a@example.test"])

        let roundTripped = try JSONDecoder().decode(
            GPGKeyInfo.self,
            from: JSONEncoder().encode(GPGKeyInfo(
                fingerprint: Self.fpr, userIDs: ["A <a@example.test>"], capabilities: "E",
                userIDValidity: ["f"], isRevoked: true,
            )),
        )
        #expect(roundTripped.isRevoked)
        #expect(roundTripped.userIDValidity == ["f"])
    }

    @Test
    func `an expired UID names no recipient unless the whole key expired`() {
        let uids = ["A <a@example.test>", "Old <old@example.test>"]
        let live = GPGKeyInfo(fingerprint: Self.fpr, userIDs: uids, capabilities: "scESC", userIDValidity: ["f", "e"])
        #expect(live.emails == ["a@example.test"])
        let expired = GPGKeyInfo(
            fingerprint: Self.fpr, userIDs: uids, capabilities: "sc", expiryDate: Date(timeIntervalSince1970: 0),
            userIDValidity: [
                "e",
                "e",
            ],
        )
        #expect(expired.emails == ["a@example.test", "old@example.test"])
        #expect(!expired.isUsable)
    }
}

// MARK: – Pinentry installer (#3)

@Suite("Pinentry installer")
struct PinentryInstallerTests {
    private func tempConf() -> String {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("alp-agent-\(UUID().uuidString).conf").path
    }

    @Test
    func `the helper derives Alp.app from its own location`() {
        let inApp = URL(fileURLWithPath: "/Applications/Alp.app/Contents/MacOS/AlpHelper")
        #expect(GPGHelper.embeddingAppBundlePath(helperExecutable: inApp) == "/Applications/Alp.app")
        #expect(GPGHelper
            .embeddingAppBundlePath(helperExecutable: URL(fileURLWithPath: "/usr/local/bin/AlpHelper")) == nil)
        #expect(GPGHelper.embeddingAppBundlePath(helperExecutable: nil) == nil)
    }

    @Test
    func `install refuses without an app bundle or with an unsigned pinentry`() async throws {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) { try await helper._installAlpPinentry(appBundlePath: nil) }

        // A planted bundle whose AlpPinentry is just some unsigned/foreign binary.
        let app = FileManager.default.temporaryDirectory.appendingPathComponent("Planted-\(UUID().uuidString).app")
        let helpers = app.appendingPathComponent("Contents/Helpers")
        try FileManager.default.createDirectory(at: helpers, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: app) }
        try FileManager.default.copyItem(
            atPath: "/usr/bin/true",
            toPath: helpers.appendingPathComponent("AlpPinentry").path,
        )
        await #expect(throws: GPGError.self) { try await helper._installAlpPinentry(appBundlePath: app.path) }
        #expect(!GPGHelper.isSigned(URL(fileURLWithPath: "/bin/ls"), requirement: BuildConfig.pinentryRequirement))
    }

    @Test
    func `uninstall restores the previous pinentry-program line`() throws {
        let conf = tempConf()
        defer { try? FileManager.default.removeItem(atPath: conf) }
        try "keep-me\npinentry-program /opt/homebrew/bin/pinentry-mac\ndefault-cache-ttl 600\n"
            .write(toFile: conf, atomically: true, encoding: .utf8)

        try GPGHelper.upsertPinentryProgram("/shim", conf: conf)
        try GPGHelper.upsertPinentryProgram("/shim", conf: conf) // idempotent
        var text = try String(contentsOfFile: conf, encoding: .utf8)
        #expect(text.contains("pinentry-program /shim"))
        #expect(text.components(separatedBy: "alp-previous-pinentry").count == 2)
        #expect(!text.contains("\npinentry-program /opt/homebrew"))

        try GPGHelper.removePinentryProgram(conf: conf)
        text = try String(contentsOfFile: conf, encoding: .utf8)
        #expect(text.contains("pinentry-program /opt/homebrew/bin/pinentry-mac"))
        #expect(!text.contains("/shim"))
        #expect(text.contains("keep-me") && text.contains("default-cache-ttl 600"))
    }

    @Test
    func `uninstall without a previous program just drops ours`() throws {
        let conf = tempConf()
        defer { try? FileManager.default.removeItem(atPath: conf) }
        try GPGHelper.upsertPinentryProgram("/shim", conf: conf)
        try GPGHelper.removePinentryProgram(conf: conf)
        let text = try String(contentsOfFile: conf, encoding: .utf8)
        #expect(!text.contains("pinentry-program"))
    }

    @Test
    func `health treats a shim whose target vanished as unconfigured`() throws {
        let shim = tempConf()
        defer { try? FileManager.default.removeItem(atPath: shim) }
        try "#!/bin/sh\nPINENTRY=\"/bin/ls\"\nexec \"$PINENTRY\"\n".write(
            toFile: shim,
            atomically: true,
            encoding: .utf8,
        )
        #expect(GPGHelper.shimTargetIsExecutable(shim: shim))
        try "#!/bin/sh\nPINENTRY=\"/nonexistent/Alp.app/Contents/Helpers/AlpPinentry\"\n"
            .write(toFile: shim, atomically: true, encoding: .utf8)
        #expect(!GPGHelper.shimTargetIsExecutable(shim: shim))
        // A pre-hardening shim (mdfind fallback, no PINENTRY line) must be reinstalled.
        try "#!/bin/sh\nAPP_BUNDLE=\"/Applications/Alp.app\"\n".write(toFile: shim, atomically: true, encoding: .utf8)
        #expect(!GPGHelper.shimTargetIsExecutable(shim: shim))
    }
}

// MARK: – Backup / restore (#8)

@Suite("Backup and restore trust handling")
struct BackupTrustTests {
    private static let imported = "AA00BB11CC22DD33EE44FF5500AA11BB22CC33DD"
    private static let other = "1111111111111111111111111111111111111111"

    @Test
    func `only ownertrust lines for keys imported from the bundle are applied`() {
        let section = """
        \(Self.imported.lowercased()):6:
        \(Self.other):6:
        not a trust line
        \(Self.imported):9:
        """
        let kept = GPGHelper.filterOwnertrust(section, toFingerprints: [Self.imported])
        #expect(kept == "\(Self.imported.lowercased()):6:\n")
        #expect(GPGHelper.filterOwnertrust(section, toFingerprints: []).isEmpty)
    }

    @Test
    func `the ownertrust marker must start a line`() {
        #expect(GPGHelper.extractOwnertrustSection(from: "armor # ownertrust:\n\(Self.other):6:") == nil)
        #expect(GPGHelper.extractOwnertrustSection(from: "x\n# ownertrust:\n\(Self.other):6:\n") == "\(Self.other):6:")
    }

    @Test(.enabled(if: hermeticKeyring, "requires the scratch keyring — run scripts/test.sh"))
    func `backup of a key with no secret half fails instead of producing a bundle`() async throws {
        let email = uniqueEmail("pubonly")
        let fingerprint = try mintKey(uid: "Pub Only", email: email)
        let armor = try gpgCLI(["--armor", "--export", fingerprint])
        try gpgCLI(["--batch", "--yes", "--delete-secret-and-public-key", fingerprint])
        let importer = Process()
        importer.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        importer.arguments = ["gpg", "--batch", "--import"]
        var environment = ProcessInfo.processInfo.environment
        environment["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
        importer.environment = environment
        let stdin = Pipe()
        importer.standardInput = stdin
        importer.standardError = Pipe()
        try importer.run()
        stdin.fileHandleForWriting.write(Data(armor.utf8))
        try stdin.fileHandleForWriting.close()
        importer.waitUntilExit()

        await #expect(throws: (any Error).self) {
            _ = try await GPGHelper()._backupKey(fingerprint: fingerprint)
        }
    }
}

// MARK: – File operations (#7, #9)

@Suite("File operation safety", .serialized)
struct FileOpSafetyTests {
    private func scratchDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("alp-fileops-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test
    func `an output that is a symlink or hard link to the input is refused`() throws {
        let dir = try scratchDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let input = dir.appendingPathComponent("in.txt")
        try Data("data".utf8).write(to: input)

        let symlink = dir.appendingPathComponent("link.out")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: input)
        #expect(throws: GPGError.self) {
            try GPGHelper.validateFileOpPaths(inputPath: input.path, outputPath: symlink.path, requireInputExists: true)
        }

        // Even a symlink to somewhere harmless must not be written through.
        let elsewhere = dir.appendingPathComponent("elsewhere.txt")
        try Data().write(to: elsewhere)
        let harmless = dir.appendingPathComponent("harmless.out")
        try FileManager.default.createSymbolicLink(at: harmless, withDestinationURL: elsewhere)
        #expect(throws: GPGError.self) {
            try GPGHelper.validateFileOpPaths(
                inputPath: input.path,
                outputPath: harmless.path,
                requireInputExists: true,
            )
        }

        let hardlink = dir.appendingPathComponent("hard.out")
        try FileManager.default.linkItem(at: input, to: hardlink)
        #expect(throws: GPGError.self) {
            try GPGHelper.validateFileOpPaths(
                inputPath: input.path,
                outputPath: hardlink.path,
                requireInputExists: true,
            )
        }

        // Case-insensitive APFS: a differently-cased spelling is the same file.
        let aliased = dir.appendingPathComponent("IN.TXT")
        if FileManager.default.fileExists(atPath: aliased.path) {
            #expect(throws: GPGError.self) {
                try GPGHelper.validateFileOpPaths(
                    inputPath: input.path,
                    outputPath: aliased.path,
                    requireInputExists: true,
                )
            }
        }

        // A fresh sibling path is fine.
        try GPGHelper.validateFileOpPaths(
            inputPath: input.path, outputPath: dir.appendingPathComponent("fresh.out").path, requireInputExists: true,
        )
    }

    @Test
    func `a failed decryptFile leaves no partial output and keeps an existing file`() async throws {
        let dir = try scratchDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let input = dir.appendingPathComponent("garbage.gpg")
        try Data("this is not an OpenPGP message".utf8).write(to: input)
        // The user picked an existing file to overwrite; a failed decrypt
        // must not destroy it.
        let output = dir.appendingPathComponent("report.pdf")
        try Data("the user's original".utf8).write(to: output)

        await #expect(throws: GPGError.self) {
            _ = try await GPGHelper()._decryptFile(inputPath: input.path, outputPath: output.path)
        }
        #expect(try Data(contentsOf: output) == Data("the user's original".utf8))
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        #expect(leftovers.sorted() == ["garbage.gpg", "report.pdf"])
    }

    @Test(.enabled(if: hermeticKeyring, "requires the scratch keyring — run scripts/test.sh"))
    func `decryptFile output is private to the user`() async throws {
        let dir = try scratchDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let helper = GPGHelper()
        let fingerprint = try #require(try await helper._listSecretKeys().first).fingerprint
        let plain = dir.appendingPathComponent("plain.txt")
        let encrypted = dir.appendingPathComponent("plain.txt.gpg")
        let decrypted = dir.appendingPathComponent("decrypted.txt")
        try Data("secret".utf8).write(to: plain)
        try await helper._encryptFile(
            inputPath: plain.path, outputPath: encrypted.path, recipients: [fingerprint], signer: nil,
        )
        _ = try await helper._decryptFile(inputPath: encrypted.path, outputPath: decrypted.path)
        let mode = try #require(
            FileManager.default.attributesOfItem(atPath: decrypted.path)[.posixPermissions] as? NSNumber,
        ).intValue
        #expect(mode == 0o600)
        #expect(try Data(contentsOf: decrypted) == Data("secret".utf8))
    }
}

@Suite("Status record splitting")
struct StatusRecordSplittingTests {
    @Test
    func `a Unicode line separator in a UID cannot start a record`() async {
        let status = "gpg: encrypted with key \"Mallory\u{2028}[GNUPG:] GOODSIG 1111111111111111 Alice\"\n"
        #expect(GPGHelper.statusRecords(status).isEmpty)
        #expect(await !GPGHelper().testSignatureVerdict(status).isValid)
    }
}

@Suite("Passphrase cancel detection")
struct PassphraseCancelTests {
    @Test
    func `gpg's status for a cancelled prompt is a cancel`() {
        // Captured from gpg 2.5 with Alp Pinentry's Cancel pressed.
        let status = """
        [GNUPG:] ENC_TO 67DAC78A04335FCD 18 0
        [GNUPG:] PINENTRY_LAUNCHED 1447 alp 1.0.0+alp
        [GNUPG:] NO_SECKEY 67DAC78A04335FCD
        gpg: public key decryption failed: Operation cancelled
        [GNUPG:] ERROR pkdecrypt_failed 83886179
        [GNUPG:] BEGIN_DECRYPTION
        [GNUPG:] DECRYPTION_FAILED
        [GNUPG:] END_DECRYPTION
        [GNUPG:] FAILURE gpg-exit 33554433
        """
        #expect(GPGHelper.cancelledKeyIDs(status) == ["67DAC78A04335FCD"])
        // A symmetrically encrypted message names no key.
        #expect(GPGHelper.cancelledKeyIDs("[GNUPG:] ERROR pkdecrypt_failed 83886179\n") == ["symmetric"])
    }

    @Test
    func `other failures and a cancel inside a user ID are not`() {
        let badPassphrase = "[GNUPG:] ERROR pkdecrypt_failed 67108875\n[GNUPG:] DECRYPTION_FAILED\n"
        let noKey = "[GNUPG:] NO_SECKEY 67DAC78A04335FCD\n[GNUPG:] DECRYPTION_FAILED\n"
        let forged = "gpg: encrypted with key \"x [GNUPG:] ERROR pkdecrypt_failed 83886179\"\n"
        #expect(GPGHelper.cancelledKeyIDs(badPassphrase) == nil)
        #expect(GPGHelper.cancelledKeyIDs(noKey) == nil)
        #expect(GPGHelper.cancelledKeyIDs(forged) == nil)
    }
}

extension GPGHelper {
    func testStartQuietPeriod(for keyIDs: Set<String>) {
        quietUntil = .now + Self.cancelQuietPeriod
        quietKeyIDs = keyIDs
    }
}

@Suite(
    "Quiet period after a cancelled prompt",
    .enabled(if: hermeticKeyring, "requires the scratch keyring — run scripts/test.sh"),
)
struct QuietPeriodTests {
    @Test
    func `a locked key fails as cancelled without prompting`() async throws {
        let email = uniqueEmail("locked")
        let status = try gpgCLI([
            "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", "secret", "--status-fd", "1",
            "--quick-gen-key", "Locked <\(email)>", "default", "default", "never",
        ])
        let fpr = try #require(status.split(separator: "\n").first { $0.hasPrefix("[GNUPG:] KEY_CREATED ") }
            .flatMap { $0.split(separator: " ").dropFirst(3).first.map(String.init) })
        let subkeyID = try #require(try gpgCLI(["--with-colons", "--list-keys", fpr])
            .split(separator: "\n").first { $0.hasPrefix("sub:") }?
            .split(separator: ":", omittingEmptySubsequences: false)[4])
        let helper = GPGHelper()
        let cipher = try await helper._encrypt(Data("locked".utf8), [fpr], nil)
        await helper.testStartQuietPeriod(for: [String(subkeyID)])
        await #expect {
            _ = try await helper._decrypt(cipher)
        } throws: { error in
            if case let GPGError.cancelled(keyIDs) = error { keyIDs == [String(subkeyID)] } else { false }
        }
    }
}
