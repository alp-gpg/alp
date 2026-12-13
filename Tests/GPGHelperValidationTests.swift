import Foundation
import Testing

@Suite("GPGHelper input validation")
struct GPGHelperValidationTests {
    @Test
    func `isValidFingerprint accepts 40-char hex`() {
        #expect(GPGHelper.isValidFingerprint("ABCDEF0123456789ABCDEF0123456789ABCDEF01"))
        #expect(GPGHelper.isValidFingerprint("abcdef0123456789abcdef0123456789abcdef01"))
    }

    @Test
    func `isValidFingerprint rejects wrong length`() {
        #expect(!GPGHelper.isValidFingerprint(""))
        #expect(!GPGHelper.isValidFingerprint("ABCDEF"))
        #expect(!GPGHelper.isValidFingerprint(String(repeating: "A", count: 41)))
    }

    @Test
    func `isValidFingerprint rejects non-hex characters`() {
        // G is not a hex digit
        #expect(!GPGHelper.isValidFingerprint("GBCDEF0123456789ABCDEF0123456789ABCDEF01"))
        // Attempting to smuggle an argument via whitespace/flag
        #expect(!GPGHelper.isValidFingerprint("--homedir /evil/malicious/keyring/here/ab"))
        #expect(!GPGHelper.isValidFingerprint("ABCDEF0123456789ABCDEF0123456789ABCDEF 1"))
    }

    @Test
    func `isValidFingerprint rejects embedded whitespace`() {
        // Tab and newline are not hex digits; reject. Catches a
        // class of smuggling where a 40-char string looks fine until
        // gpg sees the embedded \n and treats it as a new argument.
        #expect(!GPGHelper.isValidFingerprint("ABCDEF0123456789ABCDEF0123456789ABCDEF\t1"))
        #expect(!GPGHelper.isValidFingerprint("ABCDEF0123456789ABCDEF0123456789ABCDEF\n1"))
    }

    @Test
    func `isValidFingerprint rejects leading or trailing whitespace`() {
        // String trimming is the caller's responsibility — surface
        // the bad value rather than silently coercing.
        #expect(!GPGHelper.isValidFingerprint(" ABCDEF0123456789ABCDEF0123456789ABCDEF1"))
        #expect(!GPGHelper.isValidFingerprint("ABCDEF0123456789ABCDEF0123456789ABCDEF1 "))
    }

    @Test
    func `isValidFingerprint rejects unicode digit lookalikes`() {
        // Swift's Character.isHexDigit is ASCII-only by design, but
        // pin the contract: Arabic-Indic and full-width digits don't
        // count as hex.
        let arabicIndic = "٠١٢٣٤٥٦٧٨٩" // 10 chars covering 0-9
        let padded = arabicIndic + String(repeating: "0", count: 30)
        #expect(!GPGHelper.isValidFingerprint(padded))
    }

    @Test
    func `isValidFingerprint rejects null bytes`() {
        // A null byte mid-string is the classic argv-injection
        // setup. Reject before it touches Process.
        let nulled = "ABCDEF0123456789ABCDEF0123456789ABCDEF0\u{0000}"
        #expect(!GPGHelper.isValidFingerprint(nulled))
    }
}

@Suite("GPGHelper pinentry shim path validation")
struct GPGHelperShimPathValidationTests {
    @Test
    func `accepts a normal app bundle path`() {
        #expect(GPGHelper.isValidBundlePathForShim("/Applications/Alp.app"))
        #expect(GPGHelper
            .isValidBundlePathForShim("/Users/me/Library/Developer/Xcode/DerivedData/x/Build/Products/Debug/Alp.app"))
    }

    @Test
    func `requires an absolute path ending in .app`() {
        #expect(!GPGHelper.isValidBundlePathForShim(""))
        #expect(!GPGHelper.isValidBundlePathForShim("Alp.app")) // relative
        #expect(!GPGHelper.isValidBundlePathForShim("/Applications/Alp")) // no .app
        #expect(!GPGHelper.isValidBundlePathForShim("/Applications/Alp.app/")) // trailing slash
    }

    @Test
    func `rejects shell metacharacters that would break out of the shim string`() {
        // The path is interpolated into APP_BUNDLE="..." in a /bin/sh script
        // that gpg-agent runs on every passphrase prompt. A quote, $, backslash,
        // or backtick must never reach that file.
        #expect(!GPGHelper.isValidBundlePathForShim("/tmp/eviL\";rm -rf ~;\".app"))
        #expect(!GPGHelper.isValidBundlePathForShim("/tmp/$(touch evil).app"))
        #expect(!GPGHelper.isValidBundlePathForShim("/tmp/`touch evil`.app"))
        #expect(!GPGHelper.isValidBundlePathForShim("/tmp/back\\slash.app"))
    }

    @Test
    func `rejects control characters`() {
        #expect(!GPGHelper.isValidBundlePathForShim("/tmp/new\nline.app"))
        #expect(!GPGHelper.isValidBundlePathForShim("/tmp/null\u{0000}.app"))
    }
}

@Suite("GPGHelper key lifecycle validation")
struct GPGHelperLifecycleValidationTests {
    @Test
    func `exportPublicKey rejects malformed fingerprint`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            _ = try await helper._exportPublicKey("--homedir /tmp/evil")
        }
        await #expect(throws: GPGError.self) {
            _ = try await helper._exportPublicKey("")
        }
    }

    @Test
    func `exportSecretKey rejects malformed fingerprint`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            _ = try await helper._exportSecretKey("not-a-fingerprint")
        }
    }

    @Test
    func `deletePublicKey rejects malformed fingerprint`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            try await helper._deletePublicKey("12345")
        }
    }

    @Test
    func `deleteSecretKey rejects malformed fingerprint`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            try await helper._deleteSecretKey(String(repeating: "Z", count: 40))
        }
    }

    @Test
    func `generatePrimaryKey rejects empty name`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            _ = try await helper._generatePrimaryKey(
                name: "   ", email: "x@example.com", comment: nil, expiryDays: 730,
            )
        }
    }

    @Test
    func `generatePrimaryKey rejects forbidden characters in name`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            _ = try await helper._generatePrimaryKey(
                name: "Alice <evil>", email: "a@example.com", comment: nil, expiryDays: 365,
            )
        }
    }

    @Test
    func `generatePrimaryKey rejects malformed email`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            _ = try await helper._generatePrimaryKey(
                name: "Alice", email: "not-an-email", comment: nil, expiryDays: 365,
            )
        }
    }

    @Test
    func `generatePrimaryKey rejects out-of-range expiry`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            _ = try await helper._generatePrimaryKey(
                name: "Alice", email: "a@example.com", comment: nil, expiryDays: -1,
            )
        }
        await #expect(throws: GPGError.self) {
            _ = try await helper._generatePrimaryKey(
                name: "Alice", email: "a@example.com", comment: nil, expiryDays: 36501,
            )
        }
    }
}

@Suite("GPGHelper edit-key validation")
struct GPGHelperEditKeyValidationTests {
    @Test
    func `changePassphrase rejects malformed fingerprint`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            try await helper._changePassphrase("not-hex")
        }
    }

    @Test
    func `setExpiry rejects malformed fingerprint`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            try await helper._setExpiry("12345", expiryDays: 365)
        }
    }

    @Test
    func `setExpiry rejects out-of-range expiry`() async {
        let helper = GPGHelper()
        let valid = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        await #expect(throws: GPGError.self) {
            try await helper._setExpiry(valid, expiryDays: -1)
        }
        await #expect(throws: GPGError.self) {
            try await helper._setExpiry(valid, expiryDays: 36501)
        }
    }

    @Test
    func `revokePrimaryKey rejects malformed fingerprint`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            _ = try await helper._revokePrimaryKey("nope", reasonCode: 0, description: nil)
        }
    }

    @Test
    func `revokePrimaryKey rejects out-of-range reason code`() async {
        let helper = GPGHelper()
        let valid = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        await #expect(throws: GPGError.self) {
            _ = try await helper._revokePrimaryKey(valid, reasonCode: -1, description: nil)
        }
        await #expect(throws: GPGError.self) {
            _ = try await helper._revokePrimaryKey(valid, reasonCode: 99, description: nil)
        }
    }

    @Test
    func `revokePrimaryKey rejects forbidden chars in description`() async {
        let helper = GPGHelper()
        let valid = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        await #expect(throws: GPGError.self) {
            _ = try await helper._revokePrimaryKey(valid, reasonCode: 1, description: "bad <script>")
        }
    }

    @Test
    func `signKey rejects malformed target or signer fingerprint`() async {
        let helper = GPGHelper()
        let valid = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        await #expect(throws: GPGError.self) {
            try await helper._signKey(fingerprint: "nope", signer: valid, exportable: true)
        }
        await #expect(throws: GPGError.self) {
            try await helper._signKey(fingerprint: valid, signer: "nope", exportable: false)
        }
    }

    @Test
    func `setOwnerTrust rejects malformed fingerprint`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            try await helper._setOwnerTrust("nope", level: 4)
        }
    }

    @Test
    func `addSubkey rejects malformed fingerprint`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            try await helper._addSubkey(fingerprint: "nope", algoTag: "ed25519/sign", expiryDays: 730)
        }
    }

    @Test
    func `addSubkey rejects unknown algorithm tag`() async {
        let helper = GPGHelper()
        let valid = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        await #expect(throws: GPGError.self) {
            try await helper._addSubkey(fingerprint: valid, algoTag: "rsa4096/sign", expiryDays: 730)
        }
    }

    @Test
    func `addSubkey rejects out-of-range expiry`() async {
        let helper = GPGHelper()
        let valid = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        await #expect(throws: GPGError.self) {
            try await helper._addSubkey(fingerprint: valid, algoTag: "cv25519/encr", expiryDays: -1)
        }
        await #expect(throws: GPGError.self) {
            try await helper._addSubkey(fingerprint: valid, algoTag: "cv25519/encr", expiryDays: 36501)
        }
    }

    @Test
    func `revokeSubkey rejects bad fingerprint and bounds`() async {
        let helper = GPGHelper()
        let valid = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        await #expect(throws: GPGError.self) {
            try await helper._revokeSubkey("nope", subkeyFingerprint: valid, reasonCode: 0)
        }
        await #expect(throws: GPGError.self) {
            try await helper._revokeSubkey(valid, subkeyFingerprint: "nope", reasonCode: 0)
        }
        await #expect(throws: GPGError.self) {
            try await helper._revokeSubkey(valid, subkeyFingerprint: valid, reasonCode: 99)
        }
    }

    @Test
    func `deleteSubkey rejects bad fingerprint and bounds`() async {
        let helper = GPGHelper()
        let valid = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        await #expect(throws: GPGError.self) {
            try await helper._deleteSubkey("nope", subkeyFingerprint: valid)
        }
        await #expect(throws: GPGError.self) {
            try await helper._deleteSubkey(valid, subkeyFingerprint: "--homedir=/tmp")
        }
    }

    @Test
    func `deleteSubkeys rejects bad fingerprints`() async {
        let helper = GPGHelper()
        let valid = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        await #expect(throws: GPGError.self) {
            try await helper._deleteSubkeys("nope", subkeyFingerprints: [valid])
        }
        await #expect(throws: GPGError.self) {
            try await helper._deleteSubkeys(valid, subkeyFingerprints: [valid, "99"])
        }
    }

    @Test
    func `deleteSubkeys is a no-op for empty input`() async throws {
        let helper = GPGHelper()
        let valid = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        // Should not call gpg, should not throw.
        try await helper._deleteSubkeys(valid, subkeyFingerprints: [])
    }

    @Test
    func `addUserID rejects malformed fingerprint`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            try await helper._addUserID(
                fingerprint: "nope", name: "Alice", email: "a@b.co", comment: nil,
            )
        }
    }

    @Test
    func `addUserID rejects forbidden chars in name`() async {
        let helper = GPGHelper()
        let valid = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        await #expect(throws: GPGError.self) {
            try await helper._addUserID(
                fingerprint: valid, name: "Alice <evil>", email: "a@b.co", comment: nil,
            )
        }
    }

    @Test
    func `addUserID rejects malformed email`() async {
        let helper = GPGHelper()
        let valid = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        await #expect(throws: GPGError.self) {
            try await helper._addUserID(
                fingerprint: valid, name: "Alice", email: "no-at-sign", comment: nil,
            )
        }
    }

    @Test
    func `revokeUserID rejects malformed fingerprint`() async {
        let helper = GPGHelper()
        await #expect(throws: GPGError.self) {
            try await helper._revokeUserID("nope", expectedUserID: "x")
        }
    }

    @Test
    func `file decrypt cap scales with the ciphertext but never drops below 1 GiB`() throws {
        #expect(GPGHelper.maxFileDecryptOutput(inputPath: "/nonexistent") == 1 << 30)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try Data(count: 32 << 20).write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        #expect(GPGHelper.maxFileDecryptOutput(inputPath: url.path) == 64 * (32 << 20))
    }

    @Test
    func `gpgText decodes a Latin-1 line without garbling UTF-8 neighbours`() {
        var data = Data("uid:::Jürgen <j@x>\n".utf8)
        data.append(contentsOf: [0x75, 0x69, 0x64, 0x3A, 0x47, 0x72, 0xFC, 0x6E, 0x0A]) // "uid:Grün\n" in Latin-1
        #expect(GPGHelper.gpgText(data) == "uid:::Jürgen <j@x>\nuid:Grün\n")
    }

    @Test
    func `editKeyUIDIndex counts photo IDs like gpg does`() {
        let fpr = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        let listing = """
        pub:u:255:22:0123456789ABCDEF:1700000000:::u:::scESC:
        fpr:::::::::\(fpr):
        uid:u::::1700000000::H1::Alice <a@work.example>::::::::::0:
        uat:u::::1700000000::H2::1 2048::::::::::0:
        uid:u::::1700000000::H3::Alice <a@old.example>::::::::::0:
        sub:u:255:18:1111111111111111:1700000000::::::e:
        fpr:::::::::1111111111111111111111111111111111111111:
        """
        #expect(GPGHelper.editKeyUIDIndex(in: listing, fingerprint: fpr, userID: "Alice <a@old.example>") == 3)
        #expect(GPGHelper.editKeyUIDIndex(in: listing, fingerprint: fpr, userID: "Alice <a@work.example>") == 1)
        #expect(GPGHelper.editKeyUIDIndex(in: listing, fingerprint: fpr, userID: "Mallory <m@x>") == nil)
        #expect(GPGHelper.editKeyUIDIndex(in: listing, fingerprint: String(repeating: "0", count: 40),
                                          userID: "Alice <a@old.example>") == nil)
    }

    @Test
    func `setOwnerTrust rejects out-of-range level`() async {
        let helper = GPGHelper()
        let valid = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        await #expect(throws: GPGError.self) {
            try await helper._setOwnerTrust(valid, level: 1) // unknown is not settable
        }
        await #expect(throws: GPGError.self) {
            try await helper._setOwnerTrust(valid, level: 6)
        }
    }
}

@Suite("GPGHelper key-generation parser")
struct GPGHelperKeyGenParserTests {
    @Test
    func `parseKeyCreatedFingerprint extracts fingerprint from B line`() {
        let status = "[GNUPG:] KEY_CONSIDERED 0\n[GNUPG:] KEY_CREATED B ABCDEF0123456789ABCDEF0123456789ABCDEF01\n"
        #expect(
            GPGHelper.parseKeyCreatedFingerprint(from: status)
                == "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
        )
    }

    @Test
    func `parseKeyCreatedFingerprint returns nil when KEY_CREATED is absent`() {
        #expect(GPGHelper.parseKeyCreatedFingerprint(from: "[GNUPG:] KEY_CONSIDERED 0\n") == nil)
        #expect(GPGHelper.parseKeyCreatedFingerprint(from: "") == nil)
    }

    @Test
    func `parseKeyCreatedFingerprint rejects non-fingerprint payload`() {
        // gpg output where the third token isn't a 40-char hex fingerprint
        let status = "[GNUPG:] KEY_CREATED B not-a-fingerprint\n"
        #expect(GPGHelper.parseKeyCreatedFingerprint(from: status) == nil)
    }

    @Test
    func `isValidEmail accepts simple addresses`() {
        #expect(GPGHelper.isValidEmail("a@b.co"))
        #expect(GPGHelper.isValidEmail("user.name+tag@example.com"))
    }

    @Test
    func `isValidEmail rejects malformed addresses`() {
        #expect(!GPGHelper.isValidEmail(""))
        #expect(!GPGHelper.isValidEmail("no-at-sign"))
        #expect(!GPGHelper.isValidEmail("a@b"))
        #expect(!GPGHelper.isValidEmail("alice <a@b.co>"))
    }
}

@Suite("GPGHelper micalg parsing")
struct GPGHelperMicalgTests {
    @Test
    func `parses pgp-sha256 from SIG_CREATED`() {
        let status = """
        [GNUPG:] KEY_CONSIDERED ABCDEF 0
        [GNUPG:] SIG_CREATED D 1 8 00 1700000000 ABCDEF
        [GNUPG:] END_ENCRYPTION
        """
        #expect(GPGHelper.parseMicalg(from: status) == "pgp-sha256")
    }

    @Test
    func `parses pgp-sha512 from SIG_CREATED`() {
        let status = "[GNUPG:] SIG_CREATED D 22 10 00 1700000000 DEADBEEF\n"
        #expect(GPGHelper.parseMicalg(from: status) == "pgp-sha512")
    }

    @Test
    func `returns nil when SIG_CREATED is absent`() {
        #expect(GPGHelper.parseMicalg(from: "[GNUPG:] KEY_CONSIDERED ABCDEF 0\n") == nil)
        #expect(GPGHelper.parseMicalg(from: "") == nil)
    }

    @Test
    func `returns nil for unknown hash algorithm number`() {
        // 99 is not a valid RFC 4880 hash algorithm number
        let status = "[GNUPG:] SIG_CREATED D 1 99 00 1700000000 ABCDEF\n"
        #expect(GPGHelper.parseMicalg(from: status) == nil)
    }
}
