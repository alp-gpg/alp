import Foundation

/// Pure colon-listing / status-line parsers for GPGHelper, split out of
/// GPGHelper.swift to keep that file within the lint length budget.
/// These touch no actor state — they transform gpg output into value types.
extension GPGHelper {
    /// Status records (`[GNUPG:] KEYWORD arg…`) from gpg's `--status-fd 2`
    /// stream. gpg interleaves its human-readable text on the same stream, and
    /// that text embeds attacker-controlled key UIDs ("encrypted with … \"UID\""),
    /// so a record is accepted ONLY when the line starts with the literal token
    /// `[GNUPG:]` followed by a space; the keyword is then the second token.
    /// Every status parser must go through here — never search a line for a
    /// keyword (a UID like `x GOODSIG <keyid> Alice` would forge a verdict).
    static func statusRecords(_ text: String) -> [(keyword: String, args: [String])] {
        // Split on a literal "\n" only: `Character`-based splitting would treat "\r\n"
        // as one unit, and Unicode line separators must never start a record.
        text.components(separatedBy: "\n").compactMap { rawLine in
            let line = rawLine.trimmingCharacters(in: .init(charactersIn: "\r"))
            guard line.hasPrefix("[GNUPG:] ") else { return nil }
            let tokens = line.dropFirst("[GNUPG:] ".count).split(separator: " ").map(String.init)
            guard let keyword = tokens.first else { return nil }
            return (keyword, Array(tokens.dropFirst()))
        }
    }

    /// If gpg failed because the passphrase prompt was cancelled (an `ERROR`
    /// record whose code is GPG_ERR_CANCELED (99) or GPG_ERR_FULLY_CANCELED
    /// (198); the high bits only name the error source), the key IDs the
    /// message was encrypted to (`ENC_TO`), or "symmetric" for a message
    /// with none, so its retries stay silent too; otherwise nil.
    static func cancelledKeyIDs(_ statusText: String) -> [String]? {
        let records = statusRecords(statusText)
        let cancelled = records.contains { record in
            guard record.keyword == "ERROR", record.args.count >= 2, let code = UInt32(record.args[1]) else {
                return false
            }
            return [99, 198].contains(code & 0xFFFF)
        }
        guard cancelled else { return nil }
        let keyIDs = records.filter { $0.keyword == "ENC_TO" }.compactMap(\.args.first)
        return keyIDs.isEmpty ? ["symmetric"] : keyIDs
    }

    /// gpg exits non-zero when it decrypted a message but could not verify the
    /// signature inside it: ERRSIG (unknown key, exit 2), BADSIG (altered) and
    /// the like. The plaintext is complete then. Every record must be one a
    /// clean decryption with a failed signature produces: anything else (the
    /// output cap's NODATA, an ERROR, a failed decryption) fails the call.
    static func onlySignatureFailed(_ statusText: String) -> Bool {
        let expected: Set = [
            "ENC_TO", "NO_SECKEY", "KEY_CONSIDERED", "DECRYPTION_KEY", "BEGIN_DECRYPTION", "DECRYPTION_INFO",
            "DECRYPTION_COMPLIANCE_MODE", "VERIFICATION_COMPLIANCE_MODE", "PLAINTEXT", "PLAINTEXT_LENGTH",
            "NEED_PASSPHRASE", "USERID_HINT", "PINENTRY_LAUNCHED", "GOOD_PASSPHRASE",
            "NEWSIG", "NO_PUBKEY", "KEYEXPIRED", "KEYREVOKED", "SIG_ID", "VALIDSIG", "TRUST_UNDEFINED",
            "NOTATION_NAME", "NOTATION_FLAGS", "NOTATION_DATA", "POLICY_URL", "PROGRESS",
            "TRUST_NEVER", "TRUST_MARGINAL", "TRUST_FULLY", "TRUST_ULTIMATE",
            "DECRYPTION_OKAY", "GOODMDC", "END_DECRYPTION",
        ]
        let signatureFailed: Set = ["BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG"]
        var signatureFailures = 0, okay = false, ended = false
        for (keyword, args) in statusRecords(statusText) {
            if signatureFailed.contains(keyword) {
                signatureFailures += 1
            } else if keyword == "FAILURE", args.first == "gpg-exit" {
                continue // the exit code, restated
            } else if !expected.contains(keyword) {
                return false
            }
            okay = okay || keyword == "DECRYPTION_OKAY"
            ended = ended || keyword == "END_DECRYPTION"
        }
        return okay && ended && signatureFailures == 1
    }

    /// Whether the status output reports any signature at all, valid or not.
    static func carriesSignature(_ statusText: String) -> Bool {
        let signatureKeywords: Set = ["NEWSIG", "GOODSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "BADSIG", "ERRSIG"]
        return statusRecords(statusText).contains { signatureKeywords.contains($0.0) }
    }

    /// Parses gpg's `--status-fd` output for a single signature.
    ///
    /// `isValid` is true ONLY for a `GOODSIG` — a cryptographically-good
    /// signature from a key that is neither expired nor revoked. This is the
    /// crux of the fix: gpg also emits a `VALIDSIG` line for expired-key
    /// (`EXPKEYSIG`), revoked-key (`REVKEYSIG`), and expired-signature
    /// (`EXPSIG`) cases, so validity must NEVER be inferred from `VALIDSIG`
    /// presence — doing so reports a revoked-key signature as "valid", which
    /// is exactly the forgery a verifying mail client must not accept.
    ///
    /// Exactly one of GOODSIG / EXPSIG / EXPKEYSIG / REVKEYSIG / BADSIG / ERRSIG
    /// accompanies each checked signature (GnuPG doc/DETAILS). The result is
    /// only meaningful for exactly one signature, so a message carrying
    /// several fails closed rather than letting one of them speak for all.
    func signatureVerdict(from statusText: String) -> (isValid: Bool, fingerprint: String?, displayName: String?) {
        var validSigFingerprint: String? // primary-key fingerprint from VALIDSIG
        var signerKeyID: String? // long key-id from the status keyword line
        var displayName: String?
        var sawGood = false
        var sawBadOrError = false // BADSIG / ERRSIG / EXP*SIG / REVKEYSIG
        var newSigCount = 0
        var verdictCount = 0

        for (keyword, args) in Self.statusRecords(statusText) {
            switch keyword {
            case "NEWSIG":
                newSigCount += 1
            case "VALIDSIG":
                // VALIDSIG <signing-fpr> <date> <ts> <expire> <ver> <rsvd>
                // <pkalgo> <hashalgo> <class> [<primary-fpr>] — report the
                // primary key (field 10) so it matches the keyring's listing,
                // falling back to the signing key when it is absent.
                let candidate = args.count > 9 ? args[9] : args.first
                if let candidate, Self.isValidFingerprint(candidate) {
                    validSigFingerprint = candidate
                }
            case "GOODSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "BADSIG":
                // <KEYWORD> <long_keyid> <username...>
                verdictCount += 1
                signerKeyID = args.first
                // Status lines percent-escape "%" and control characters.
                let escaped = args.dropFirst().joined(separator: " ")
                let name = Self.decodeStatusField(escaped)
                if !name.isEmpty {
                    displayName = name
                }
                if keyword == "GOODSIG" {
                    sawGood = true
                } else {
                    sawBadOrError = true
                }
            case "ERRSIG": // carries no username (key missing / unsupported algo)
                verdictCount += 1
                sawBadOrError = true
            default:
                break
            }
        }

        guard max(newSigCount, verdictCount) <= 1 else { return (false, nil, nil) }
        let isValid = sawGood && !sawBadOrError
        return (isValid, validSigFingerprint ?? signerKeyID, displayName)
    }

    /// gpg output as text. Lenient: one non-UTF-8 byte (a legacy Latin-1 UID)
    /// must not blank out the whole status stream or key listing — the ASCII
    /// status keywords and colon structure survive either decoding.
    /// Per line, so one Latin-1 UID can't turn every UTF-8 name elsewhere in
    /// the listing into mojibake.
    static func gpgText(_ data: Data) -> String {
        if let text = String(bytes: data, encoding: .utf8) { return text }
        return data.split(separator: 0x0A, omittingEmptySubsequences: false).map { line in
            String(bytes: line, encoding: .utf8) ?? String(bytes: line, encoding: .isoLatin1) ?? ""
        }.joined(separator: "\n")
    }

    /// Decodes gpg `--with-colons` field escaping. gpg escapes `:`, `\`, and
    /// control / non-printable bytes as `\xNN`. Without decoding, a UID with an
    /// escaped colon renders as literal `\x3a`, and a crafted UID can embed
    /// `\x0a`/`\x0d`/`\x3e` text that the downstream `<…>`-email extraction
    /// mis-parses. Escapes are decoded to raw bytes then read back as UTF-8 so
    /// multi-byte sequences (e.g. `\xc3\xa9` → "é") survive.
    static func decodeColonField(_ field: String) -> String {
        decodeHexEscapes(field, prefix: "\\x")
    }

    /// Decodes status-line escaping (`%XX`, for `%` and control bytes) the same
    /// way. Not `removingPercentEncoding`: on the macOS 27.0 CI runner it read
    /// the UTF-8 of a decomposed "ü" next to an escape as Latin-1.
    static func decodeStatusField(_ field: String) -> String {
        decodeHexEscapes(field, prefix: "%")
    }

    private static func decodeHexEscapes(_ field: String, prefix: String) -> String {
        guard field.contains(prefix) else { return field }
        let marker = Array(prefix.utf8)
        let text = Array(field.utf8)
        var bytes: [UInt8] = []
        var i = 0
        while i < text.count {
            let end = i + marker.count
            if end + 1 < text.count, Array(text[i ..< end]) == marker,
               let hi = Character(UnicodeScalar(text[end])).hexDigitValue,
               let lo = Character(UnicodeScalar(text[end + 1])).hexDigitValue
            {
                bytes.append(UInt8(hi * 16 + lo))
                i = end + 2
            } else {
                bytes.append(text[i])
                i += 1
            }
        }
        return String(bytes: bytes, encoding: .utf8) ?? field
    }

    func parseColonKeyListing(_ text: String) -> [GPGKeyInfo] {
        var keys: [GPGKeyInfo] = []

        var primaryFingerprint: String?
        var primaryUIDs: [String] = []
        var primaryUIDValidity: [String] = []
        var primaryValidity = ""
        var primaryCapabilities = ""
        var primaryExpiry: Date?
        var primaryOwnerTrust: String?
        var primaryCreated: Date?
        var primaryAlgorithm: String?
        var subkeys: [GPGSubkey] = []

        // Staging area for the subkey we're currently filling in. We can't
        // build the final `GPGSubkey` until its `fpr` line arrives because
        // the subkey's full fingerprint appears on a subsequent record.
        struct PendingSubkey {
            var fingerprint: String = ""
            var capabilities: String = ""
            var expiry: Date?
            var algorithm: String?
            var isRevoked: Bool = false
        }
        var pendingSubkey: PendingSubkey?

        func flushSubkey() {
            guard let pending = pendingSubkey, !pending.fingerprint.isEmpty else {
                pendingSubkey = nil
                return
            }
            subkeys.append(GPGSubkey(
                fingerprint: pending.fingerprint,
                capabilities: pending.capabilities,
                expiryDate: pending.expiry,
                algorithm: pending.algorithm,
                isRevoked: pending.isRevoked,
            ))
            pendingSubkey = nil
        }

        func flushPrimary() {
            flushSubkey()
            guard let fp = primaryFingerprint, !fp.isEmpty else { return }
            keys.append(GPGKeyInfo(
                fingerprint: fp,
                userIDs: primaryUIDs,
                capabilities: primaryCapabilities,
                expiryDate: primaryExpiry,
                subkeys: subkeys,
                ownerTrustCode: primaryOwnerTrust,
                creationDate: primaryCreated,
                algorithm: primaryAlgorithm,
                userIDValidity: primaryUIDValidity,
                isRevoked: primaryValidity == "r",
                isDisabled: primaryCapabilities.contains("D"),
                isInvalid: primaryValidity == "i" || primaryValidity == "n", // n: gpg says not valid
            ))
            primaryFingerprint = nil
            primaryUIDs = []
            primaryUIDValidity = []
            primaryValidity = ""
            primaryCapabilities = ""
            primaryExpiry = nil
            primaryOwnerTrust = nil
            primaryCreated = nil
            primaryAlgorithm = nil
            subkeys = []
        }

        for raw in text.components(separatedBy: "\n") {
            let fields = raw.trimmingCharacters(in: .init(charactersIn: "\r"))
                .components(separatedBy: ":")
            guard let recordType = fields.first, !recordType.isEmpty else { continue }

            if recordType.hasPrefix("pub") || recordType.hasPrefix("sec") {
                flushPrimary()
                primaryValidity = fields.count > 1 ? fields[1] : ""
                primaryCapabilities = fields.count > 11 ? fields[11] : ""
                primaryExpiry = Self.date(fromField: fields, at: 6)
                // Field 9 of the pub colon record is the ownertrust code.
                if fields.count > 8, !fields[8].isEmpty {
                    primaryOwnerTrust = fields[8]
                } else {
                    primaryOwnerTrust = nil
                }
                // Field 6 (creation timestamp) and the bits/algo/curve
                // triple feed the inspector view's metadata block.
                primaryCreated = Self.date(fromField: fields, at: 5)
                primaryAlgorithm = Self.formatAlgorithm(
                    id: fields.count > 3 ? fields[3] : "",
                    bits: fields.count > 2 ? fields[2] : "",
                    curve: fields.count > 16 ? fields[16] : "",
                )
            } else if recordType.hasPrefix("sub") || recordType.hasPrefix("ssb") {
                flushSubkey()
                var pending = PendingSubkey()
                pending.isRevoked = fields.count > 1 && fields[1] == "r"
                pending.capabilities = fields.count > 11 ? fields[11] : ""
                pending.expiry = Self.date(fromField: fields, at: 6)
                pending.algorithm = Self.formatAlgorithm(
                    id: fields.count > 3 ? fields[3] : "",
                    bits: fields.count > 2 ? fields[2] : "",
                    curve: fields.count > 16 ? fields[16] : "",
                )
                pendingSubkey = pending
            } else if recordType == "fpr" {
                if pendingSubkey != nil {
                    if fields.count > 9 {
                        pendingSubkey?.fingerprint = fields[9]
                    }
                } else if primaryFingerprint == nil, fields.count > 9 {
                    primaryFingerprint = fields[9]
                }
            } else if recordType == "uid", fields.count > 9, !fields[9].isEmpty {
                primaryUIDs.append(Self.decodeColonField(fields[9]))
                primaryUIDValidity.append(fields.count > 1 && !fields[1].isEmpty ? fields[1] : "-")
            }
        }
        flushPrimary()
        return keys
    }

    /// A colon-listing timestamp field as a `Date`; nil when absent, empty or 0.
    private static func date(fromField fields: [String], at index: Int) -> Date? {
        guard fields.count > index, let ts = TimeInterval(fields[index]), ts > 0 else { return nil }
        return Date(timeIntervalSince1970: ts)
    }

    /// Maps gpg's numeric algorithm id + bit size + curve name to a
    /// human-readable label, e.g. "RSA 3072" or "Ed25519".
    ///
    /// Algorithm ids come from RFC 4880 + gpg extensions:
    ///   1 = RSA, 16 = ElGamal, 17 = DSA, 18 = ECDH, 19 = ECDSA, 22 = EdDSA.
    static func formatAlgorithm(id: String, bits: String, curve: String) -> String? {
        guard let algoId = Int(id) else { return nil }
        let name: String
        switch algoId {
        case 1: name = "RSA"
        case 16: name = "ElGamal"
        case 17: name = "DSA"
        case 18: name = "ECDH"
        case 19: name = "ECDSA"
        case 22: name = "EdDSA"
        default: return nil
        }
        // ECC keys prefer the curve name when it's present — "Ed25519" is
        // more useful than "EdDSA 255".
        if [18, 19, 22].contains(algoId), !curve.isEmpty {
            return curve.capitalized
        }
        if !bits.isEmpty {
            return "\(name) \(bits)"
        }
        return name
    }
}
