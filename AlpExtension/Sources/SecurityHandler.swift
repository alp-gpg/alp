import CryptoKit
import Foundation
import MailKit
import os.log

private let log = Logger(subsystem: "app.alp.Alp.extension", category: "SecurityHandler")

/// Handles GPG encrypt/sign/decrypt/verify for Apple Mail.
///
/// MailKit delivers all calls via XPC on its own private queue, not the main
/// thread. Every protocol method is explicitly `nonisolated` to prevent
/// dispatch_assert_queue crashes under Swift 6 strict concurrency.
final class SecurityHandler: NSObject, MEMessageSecurityHandler {
    private nonisolated let parser = PGPMessageParser()

    /// "Encrypt to my own key" toggle (default ON). Read on demand — a local
    /// `UserDefaults` keeps this `nonisolated`-safe without a shared instance.
    private nonisolated static func encryptToSelfEnabled() -> Bool {
        UserDefaults(suiteName: BuildConfig.appGroup)?
            .object(forKey: BuildConfig.DefaultsKey.encryptToSelf) as? Bool ?? true
    }

    override nonisolated init() {
        super.init()
    }

    // MARK: – MEMessageSecurityHandler (optional UI)

    nonisolated func extensionViewController(signers _: [MEMessageSigner]) -> MEExtensionViewController? {
        nil
    }

    nonisolated func extensionViewController(messageContext _: Data) -> MEExtensionViewController? {
        nil
    }

    nonisolated func primaryActionClicked(forMessageContext _: Data) async -> MEExtensionViewController? {
        nil
    }

    // MARK: – MEMessageDecoder

    nonisolated func decodedMessage(forMessageData data: Data) -> MEDecodedMessage? {
        // Mail is storing a draft Alp just encrypted: see FreshDrafts.
        if FreshDrafts.contains(data) { return nil }
        let sema = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var decoded: MEDecodedMessage?
        let parser = parser
        Task.detached {
            decoded = await Self.decrypt(data: data, parser: parser)
            sema.signal()
        }
        // Bound the wait so a stuck gpg/gpg-agent cannot freeze Mail's XPC
        // thread indefinitely. Must exceed the inner interactive timeout
        // (pinentry can legitimately take that long) so the inner call times
        // out first.
        if sema.wait(timeout: .now() + HelperConnection.interactiveCallTimeout + 15) == .timedOut {
            log.error("decodedMessage timed out")
            // Never hand back the ciphertext as an unsecured message.
            return MEDecodedMessage(
                data: nil,
                securityInformation: MEMessageSecurityInformation(
                    signers: [], isEncrypted: false, signingError: nil,
                    encryptionError: Self.mailKitError(code: 1, description: "Decryption timed out"),
                ),
                context: nil,
            )
        }
        return decoded
    }

    // MARK: – MEMessageEncoder

    /// Whether to sign this message now: never a draft. A sign-only draft is
    /// plaintext either way and is signed when sent, and Mail's message store
    /// deadlocked autosaving a `multipart/signed` draft (macOS 26.6). An
    /// encrypted draft is stored encrypted, never refused: an error makes Mail
    /// abort or misroute the send that follows (macOS 27).
    nonisolated static func signsNow(state: MEMessageState, shouldSign: Bool) -> Bool {
        shouldSign && state != .draft
    }

    nonisolated func getEncodingStatus(
        for message: MEMessage,
        composeContext: MEComposeContext,
        completionHandler: @escaping (MEOutgoingMessageEncodingStatus) -> Void,
    ) {
        // Extract values synchronously on the calling thread, then do async work.
        let allAddresses = message.allRecipientAddresses
        let emails = allAddresses.map { $0.addressString ?? $0.rawString }
        // Encrypt/sign intent comes from Mail's native security UI — the single
        // source of truth — not from any Alp-side toggle.
        let shouldEncrypt = composeContext.shouldEncrypt
        let contextID = composeContext.contextID
        // MailKit's completion handlers aren't annotated @Sendable but are
        // designed to be invoked from arbitrary XPC callback queues. Use
        // nonisolated(unsafe) so the detached Task can capture the handler
        // without unsafeBitCast lying about the type.
        nonisolated(unsafe) let handler = completionHandler

        Task.detached {
            // Signing needs a signer; report it honestly so Mail doesn't offer
            // a signature the encode step would have to refuse.
            let canSign = await MainActor.run {
                ComposeSessionStore.shared.state(forContextID: contextID).signerFingerprint != nil
            }
            // A missing-key error is only meaningful when the user actually
            // intends to encrypt (§5.3).

            var missingEmails: [String] = []
            var lookupFailure: Error? // e.g. ambiguousRecipient: say why, not just "missing"
            var helperDown = false
            for email in emails {
                do {
                    let (found, _) = try await GPGXPCClient.shared.publicKeyExists(email: email)
                    if !found {
                        missingEmails.append(email)
                    }
                } catch GPGError.xpcUnavailable {
                    helperDown = true
                    break
                } catch {
                    missingEmails.append(email)
                    lookupFailure = lookupFailure ?? error
                }
            }

            // Helper not running: surface the actionable "helper not running"
            // text rather than the cryptic "Missing public keys for: <everyone>".
            if helperDown {
                handler(MEOutgoingMessageEncodingStatus(
                    canSign: canSign,
                    canEncrypt: false,
                    securityError: shouldEncrypt ? GPGError.xpcUnavailable.asNSError : nil,
                    addressesFailingEncryption: [],
                ))
                return
            }

            let missingAddresses = missingEmails.map { MEEmailAddress(rawString: $0) }
            let encryptionError: NSError? = (shouldEncrypt && !missingEmails.isEmpty) ?
                NSError(domain: MEMessageSecurityErrorDomain,
                        code: 0,
                        userInfo: [NSLocalizedDescriptionKey: lookupFailure?.localizedDescription
                            ?? "Missing public keys for: \(missingEmails.joined(separator: ", "))"]) : nil
            handler(MEOutgoingMessageEncodingStatus(
                canSign: canSign,
                canEncrypt: missingEmails.isEmpty,
                securityError: encryptionError,
                addressesFailingEncryption: missingAddresses,
            ))
        }
    }

    nonisolated func encode(
        _ message: MEMessage,
        composeContext: MEComposeContext,
        completionHandler: @escaping (MEMessageEncodingResult) -> Void,
    ) {
        // Extract all needed values synchronously before the async boundary.
        let rawData = message.rawData
        let state = message.state
        let recipientEmails = message.allRecipientAddresses.map { $0.addressString ?? $0.rawString }
        let bccEmails = message.bccAddresses.map { $0.addressString ?? $0.rawString }
        let contextID = composeContext.contextID
        // Sign/encrypt decision = Mail's native security UI (source of truth).
        // The popover only contributes the signer key + inline-PGP choice.
        let shouldEncrypt = composeContext.shouldEncrypt
        let shouldSign = Self.signsNow(state: message.state, shouldSign: composeContext.shouldSign)
        nonisolated(unsafe) let handler = completionHandler

        Task.detached {
            let (signerFP, useInlinePGP) = await MainActor.run {
                ComposeSessionStore.shared.state(forContextID: contextID)
            }

            // "Encrypt to my own key" (default ON): add the user's own key as a
            // recipient so their Sent items remain decryptable. The signer
            // fingerprint is the user's own key and is populated even when
            // signing is off, so it doubles as the self-encryption key.
            let encryptToSelf = Self.encryptToSelfEnabled()

            do {
                let encoded = try await Self.buildOutgoing(
                    rawData: rawData,
                    recipientEmails: recipientEmails,
                    bccEmails: bccEmails,
                    shouldSign: shouldSign,
                    shouldEncrypt: shouldEncrypt,
                    signerFingerprint: signerFP,
                    useInlinePGP: useInlinePGP,
                    selfFingerprint: encryptToSelf ? signerFP : nil,
                )
                if state == .draft, shouldEncrypt { FreshDrafts.record(encoded.rawData) }
                handler(MEMessageEncodingResult(
                    encodedMessage: encoded, signingError: nil, encryptionError: nil,
                ))
            } catch {
                // Log the error TYPE only — never its message, which can carry a
                // recipient address or key detail. This is the one place we learn
                // why an encode failed.
                log.error("encode failed: \(String(describing: type(of: error)), privacy: .public)")
                let nsError = Self.mailKitError(for: error, isEncoding: true)
                // Classify by intent: a sign-only message has no encryption step,
                // so its failure must surface as a signing error — otherwise Mail
                // shows the misleading "couldn't encrypt" alert on a sign action.
                handler(MEMessageEncodingResult(
                    encodedMessage: nil,
                    signingError: shouldEncrypt ? nil : nsError,
                    encryptionError: shouldEncrypt ? nsError : nil,
                ))
            }
        }
    }

    // MARK: – Decode implementation

    private nonisolated static func decrypt(data: Data, parser: PGPMessageParser) async -> MEDecodedMessage? {
        guard let pgp = parser.parse(data) else {
            // Not a PGP message: return nil so Mail keeps its own rendering
            // path instead of routing the message through the extension's
            // re-serialization for nothing (§3.3).
            return nil
        }
        log.info("PGP content detected")
        do {
            switch pgp {
            case let .mime(cipher), let .inline(cipher):
                let (plain, signer, signerName, signatureInvalid) = try await GPGXPCClient.shared.decrypt(cipher)
                log.info("Decrypted successfully")
                // gpg returns only the decrypted MIME entity (Content-* +
                // body). Mail parses the bytes we return as the *complete*
                // message — its post-send indexer reads sender/subject out of
                // them and aborts on nil (-[__NSSetM addObject:]) if the
                // envelope is missing. Re-attach the original envelope.
                let senderBanner = await senderBanner(data, signer: signer, signerName: signerName)
                return MEDecodedMessage(
                    data: OutgoingMIMEParser.mergingEnvelope(of: data, withEntity: plain),
                    securityInformation: MEMessageSecurityInformation(
                        signers: makeSigner(signer, displayName: signerName), isEncrypted: true,
                        signingError: signatureInvalid ? mailKitError(code: 1, description: "Invalid signature") : nil,
                        encryptionError: nil,
                    ),
                    context: nil,
                    banner: signatureInvalid ? invalidSignatureBanner : senderBanner,
                )

            case let .inlineSigned(body):
                let (valid, signer, signerName) = try await GPGXPCClient.shared.verify(body)
                let banner = valid ? await senderBanner(data, signer: signer, signerName: signerName) : nil
                // The verified block as plain text: the top-level transfer
                // encoding and charset are unsigned, and Mail decoding the block
                // with them shows text gpg never checked.
                let shown = valid ? OutgoingMIMEParser.mergingEnvelope(of: data, withEntity: plainEntity(body)) : data
                return verifiedMessage(shown, valid: valid, signer: signer, signerName: signerName, banner: banner)

            case let .mimeSignature(body, sig):
                let (valid, signer, signerName) = try await GPGXPCClient.shared.verify(body, signature: sig)
                let banner = valid ? await senderBanner(data, signer: signer, signerName: signerName) : nil
                // Mail gets only the bytes gpg verified (as for decrypted mail):
                // the original's preamble, epilogue and boundaries go to Mail's
                // own parser, and any way it reads them differently would put
                // unsigned text under "Signed".
                let shown = valid ? OutgoingMIMEParser.mergingEnvelope(of: data, withEntity: body) : data
                return verifiedMessage(shown, valid: valid, signer: signer, signerName: signerName, banner: banner)
            }
        } catch {
            log.error("Decrypt failed")
            switch pgp {
            case .inlineSigned, .mimeSignature:
                // Signed-only: the body is plaintext and stays readable; only
                // the verification failed.
                return MEDecodedMessage(
                    data: data,
                    securityInformation: MEMessageSecurityInformation(
                        signers: [], isEncrypted: false,
                        signingError: mailKitError(for: error, isEncoding: false),
                        encryptionError: nil,
                    ),
                    context: nil,
                )
            case .mime, .inline:
                break
            }
            // Per MEDecodedMessage.h: when decryption fails rawData "should be
            // left nil and an error message will be displayed to the user".
            // Returning the original bytes instead makes Mail render raw
            // armored ciphertext as the message body.
            return MEDecodedMessage(
                data: nil,
                securityInformation: MEMessageSecurityInformation(
                    signers: [], isEncrypted: false,
                    signingError: nil,
                    encryptionError: mailKitError(for: error, isEncoding: false),
                ),
                context: nil,
            )
        }
    }

    // MARK: – Encode implementation

    nonisolated static func buildOutgoing(
        rawData: Data?,
        recipientEmails: [String],
        bccEmails: [String] = [],
        shouldSign: Bool,
        shouldEncrypt: Bool,
        signerFingerprint: String?,
        useInlinePGP: Bool = false,
        selfFingerprint: String? = nil,
    ) async throws -> MEEncodedOutgoingMessage {
        guard let rawData else {
            throw GPGError.encodingError("MEMessage has no rawData")
        }

        // Strip Bcc before anything is signed or encrypted: the result is read
        // by every recipient, so a Bcc header riding inside the signed visible
        // part or the encrypted payload would leak the blind-copy list to all
        // of them. Mail delivers Bcc via the compose session's recipient list,
        // not via a header in the bytes we return, so removing it here is safe
        // (§5.5). The plaintext passthrough below keeps the original rawData.
        let payload = (shouldSign || shouldEncrypt)
            ? OutgoingMIMEParser.removingHeader("Bcc", from: rawData)
            : rawData

        // Everything below emits the compose message's own line endings — see
        // OutgoingMIMEParser.detectEOL for why Mail requires that. The detached
        // signature stays valid either way because the helper signs in
        // canonical text mode (--textmode).
        let eol = OutgoingMIMEParser.detectEOL(in: rawData)

        // Inline mode is only viable for single-part text bodies because
        // armored ciphertext has to land in a plain text/plain part —
        // multipart messages with attachments fall back to PGP/MIME
        // silently rather than refuse to send.
        let inlineCandidate = useInlinePGP ? OutgoingMIMEParser.split(payload) : nil

        // A requested signature must never be silently dropped while the result
        // is labelled signed.
        if shouldSign, signerFingerprint == nil { throw GPGError.noSigningKey }

        if shouldEncrypt {
            // Bcc recipients go in as --hidden-recipient so the ciphertext does
            // not reveal their key IDs to the other recipients.
            let bcc = Set(bccEmails.map { $0.lowercased() })
            var fingerprints: [String] = []
            var hiddenFingerprints: [String] = []
            for email in recipientEmails {
                let (found, fp) = try await GPGXPCClient.shared.publicKeyExists(email: email)
                guard found, let fp else { throw GPGError.missingKeys([email]) }
                if bcc.contains(email.lowercased()) {
                    hiddenFingerprints.append(fp)
                } else {
                    fingerprints.append(fp)
                }
            }
            // Encrypt-to-self: append the user's own key so their Sent copy is
            // decryptable. Deduplicated so a user who is also an explicit
            // recipient isn't added twice.
            if let selfFingerprint, !fingerprints.contains(selfFingerprint) {
                fingerprints.append(selfFingerprint)
            }
            // A key that is also a visible recipient gains nothing from hiding.
            hiddenFingerprints.removeAll { fingerprints.contains($0) }
            if let parsed = inlineCandidate {
                let ciphertext = try await GPGXPCClient.shared.encrypt(
                    parsed.body,
                    recipients: fingerprints,
                    hiddenRecipients: hiddenFingerprints,
                    signer: shouldSign ? signerFingerprint : nil,
                )
                return MEEncodedOutgoingMessage(
                    rawData: inlinePGPMessage(headers: parsed.headers, body: ciphertext, eol: eol),
                    isSigned: shouldSign, isEncrypted: true,
                )
            }
            // PGP/MIME: the original envelope (To/From/Subject/Date/…) stays on
            // the outer message; only the content entity is encrypted (RFC 3156).
            guard let envelope = OutgoingMIMEParser.splitEnvelope(payload) else {
                throw GPGError.encodingError("could not split outgoing message headers")
            }
            let ciphertext = try await GPGXPCClient.shared.encrypt(
                envelope.contentEntity,
                recipients: fingerprints,
                hiddenRecipients: hiddenFingerprints,
                signer: shouldSign ? signerFingerprint : nil,
            )
            return MEEncodedOutgoingMessage(
                rawData: pgpMIMEEncrypted(ciphertext, envelopeHeaders: envelope.outerHeaders, eol: eol),
                isSigned: shouldSign, isEncrypted: true,
            )
        }

        if shouldSign {
            guard let fp = signerFingerprint else { throw GPGError.noSigningKey }
            guard let envelope = OutgoingMIMEParser.splitEnvelope(payload) else {
                throw GPGError.encodingError("could not split outgoing message headers")
            }
            // Normalize the signed part to the shipping EOL and sign those
            // exact bytes. The helper signs with --textmode (canonical text,
            // RFC 4880 class 0x01), so verification is EOL-independent — the
            // signature survives SMTP re-normalizing LF to CRLF on the wire.
            let canonicalBody = OutgoingMIMEParser.normalizingEOL(envelope.contentEntity, to: eol)
            let (signature, micalg) = try await GPGXPCClient.shared.sign(canonicalBody, signer: fp)
            return MEEncodedOutgoingMessage(
                rawData: pgpMIMESigned(
                    canonicalBody, signature: signature, micalg: micalg,
                    envelopeHeaders: envelope.outerHeaders, eol: eol,
                ),
                isSigned: true, isEncrypted: false,
            )
        }

        return MEEncodedOutgoingMessage(rawData: rawData, isSigned: false, isEncrypted: false)
    }

    /// Replaces the body of an outgoing RFC 822 message with `body`, rewriting
    /// the Content-Type and Content-Transfer-Encoding headers to text/plain.
    /// Original headers like Subject, From, To, Date, Message-ID survive.
    /// Internal, not private: the test target compiles these sources directly,
    /// and `private` is file-scoped so the byte-level assertions couldn't see it.
    nonisolated static func inlinePGPMessage(headers: Data, body: Data, eol: String) -> Data {
        var out = OutgoingMIMEParser.rewriteContentTypeHeaders(in: headers, eol: eol)
        out.append(Data((eol + eol).utf8))
        out.append(OutgoingMIMEParser.normalizingEOL(body, to: eol))
        return out
    }

    // MARK: – PGP/MIME builders

    /// Builds a multipart/encrypted RFC 3156 message with the routing envelope
    /// on the outer message (Mail reads the sender from it to pick an account).
    /// Every line terminator is `eol` — the compose message's own, which Mail's
    /// serializer requires (see OutgoingMIMEParser.detectEOL).
    nonisolated static func pgpMIMEEncrypted(_ ciphertext: Data, envelopeHeaders: Data, eol: String) -> Data {
        let ciphertext = OutgoingMIMEParser.normalizingEOL(ciphertext, to: eol)
        let boundary = "AlpBoundary\(UUID().uuidString.replacingOccurrences(of: "-", with: ""))"
        let header = [
            "MIME-Version: 1.0",
            "Content-Type: multipart/encrypted; boundary=\"\(boundary)\"; protocol=\"application/pgp-encrypted\"",
            "",
            "--\(boundary)",
            "Content-Type: application/pgp-encrypted",
            "Content-Description: PGP/MIME version identification",
            "",
            "Version: 1",
            "",
            "--\(boundary)",
            "Content-Type: application/octet-stream; name=\"encrypted.asc\"",
            "Content-Description: OpenPGP encrypted message",
            "Content-Disposition: inline; filename=\"encrypted.asc\"",
            "",
            "", // trailing empty = extra EOL before body
        ].joined(separator: eol)
        var out = Data()
        out.append(envelopeHeaders)
        out.append(Data(eol.utf8))
        out.append(Data(header.utf8))
        out.append(ciphertext)
        out.append(Data("\(eol)--\(boundary)--\(eol)".utf8))
        return out
    }

    /// Builds a multipart/signed RFC 3156 message with `eol` terminators.
    /// - `body` must already be normalized to `eol` — the same bytes were
    ///   hashed by gpg (in canonical text mode) for the signature.
    /// - `micalg` must match the actual hash algorithm used by gpg; we pass it
    ///   through from the SIG_CREATED status line rather than hardcoding it.
    nonisolated static func pgpMIMESigned(
        _ body: Data, signature: Data, micalg: String, envelopeHeaders: Data, eol: String,
    ) -> Data {
        let signature = OutgoingMIMEParser.normalizingEOL(signature, to: eol)
        let boundary = "AlpSigBoundary\(UUID().uuidString.replacingOccurrences(of: "-", with: ""))"
        let header = [
            "MIME-Version: 1.0",
            "Content-Type: multipart/signed; boundary=\"\(boundary)\"; protocol=\"application/pgp-signature\"; micalg=\"\(micalg)\"",
            "",
            "--\(boundary)",
            "",
        ].joined(separator: eol)
        var out = Data()
        out.append(envelopeHeaders)
        out.append(Data(eol.utf8))
        out.append(Data(header.utf8))
        out.append(body)
        let sigHeader = [
            "",
            "--\(boundary)",
            "Content-Type: application/pgp-signature; name=\"signature.asc\"",
            "Content-Description: OpenPGP digital signature",
            "Content-Disposition: attachment; filename=\"signature.asc\"",
            "",
            "",
        ].joined(separator: eol)
        out.append(Data(sigHeader.utf8))
        out.append(signature)
        out.append(Data("\(eol)--\(boundary)--\(eol)".utf8))
        return out
    }

    // MARK: – Helpers

    /// A verified (not encrypted) message. An invalid signature also gets a
    /// banner: without a signer, Mail would show it like unsigned mail. A valid
    /// one shows `banner` (the sender check's), if any.
    nonisolated static func verifiedMessage(
        _ data: Data, valid: Bool, signer: String?, signerName: String?, banner: MEDecodedMessageBanner? = nil,
    ) -> MEDecodedMessage {
        MEDecodedMessage(
            data: data,
            securityInformation: verifiedSecurityInformation(valid: valid, signer: signer, signerName: signerName),
            context: nil,
            banner: valid ? banner : invalidSignatureBanner,
        )
    }

    /// `text` as a text/plain entity without transfer encoding. UTF-8 when it
    /// is valid UTF-8, else Latin-1, which keeps an older client's 8-bit text readable.
    nonisolated static func plainEntity(_ text: Data) -> Data {
        let charset = String(data: text, encoding: .utf8) != nil ? "utf-8" : "iso-8859-1"
        return Data("Content-Type: text/plain; charset=\(charset)\r\n\r\n".utf8) + text
    }

    /// Mail does not compare the signer with From itself. For a valid
    /// signature, looks up the signing key and warns when it does not vouch for
    /// the sender address. No banner when the lookup fails (an older helper).
    private nonisolated static func senderBanner(
        _ message: Data, signer: String?, signerName: String?,
    ) async -> MEDecodedMessageBanner? {
        guard let signer, let key = try? await GPGXPCClient.shared.signerKey(fingerprint: signer) else { return nil }
        let labelVerified = !(signerName ?? "").hasSuffix(" (unverified key)")
        return senderWarning(from: senderAddress(of: message), key: key, labelVerified: labelVerified).map {
            MEDecodedMessageBanner(title: $0, primaryActionTitle: "", dismissable: true)
        }
    }

    /// Why the signing key does not vouch for `from`, or nil when it does. The
    /// address must be on a live user ID of the key; and when the label shows
    /// a certified name, that user ID must be certified too (anyone can add
    /// Bob's address to a key someone certified for another name). When the
    /// label is already marked unverified, the mark says enough.
    nonisolated static func senderWarning(from: String?, key: GPGKeyInfo, labelVerified: Bool) -> String? {
        guard let from else {
            return "This message does not name one sender address, so Alp cannot match it to the signature."
        }
        let shown = displaySafe(from)
        let validities = key.uidValidity(forEmail: from)
        if validities.isEmpty {
            return "The signing key does not include the sender address \(shown). The message may come from "
                + "someone else, or through a mailing list or alias."
        }
        if labelVerified, !validities.contains(where: { ["f", "u"].contains($0) }) {
            return "The sender address \(shown) is on the signing key, but nobody certified it. "
                + "The message may come from someone else."
        }
        return nil
    }

    /// The lowercased address of the message's single top-level From header,
    /// or nil when there is not exactly one, or it holds more than one mailbox
    /// (a list or a group) or none.
    nonisolated static func senderAddress(of message: Data) -> String? {
        guard let (headerEnd, _) = OutgoingMIMEParser.findHeaderBoundary(in: message) else { return nil }
        let block = message.prefix(headerEnd)
        let text = String(data: block, encoding: .utf8) ?? String(data: block, encoding: .isoLatin1) ?? ""
        // Lines end only at LF (as for Mail, which reads bytes): Swift's
        // isNewline would also split at U+2028 and hide a second mailbox.
        var headers: [String] = []
        for rawLine in text.unicodeScalars.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = rawLine.last == "\r" ? rawLine.dropLast() : rawLine
            if let first = line.first, first == " " || first == "\t", !headers.isEmpty {
                headers[headers.count - 1] += String(String.UnicodeScalarView(line))
            } else {
                headers.append(String(String.UnicodeScalarView(line)))
            }
        }
        let froms = headers.compactMap { header -> Substring? in
            guard let colon = header.firstIndex(of: ":"),
                  header[..<colon].trimmingCharacters(in: .whitespaces).lowercased() == "from" else { return nil }
            return header[header.index(after: colon)...]
        }
        guard froms.count == 1, let value = froms.first, !hasSeparator(value),
              let address = MEEmailAddress(rawString: String(value)).addressString?.lowercased(),
              address.contains("@") else { return nil }
        return address
    }

    /// A "," or ";" outside quotes, comments and angle brackets: several
    /// mailboxes or a group.
    private nonisolated static func hasSeparator(_ value: Substring) -> Bool {
        var quoted = false, escaped = false, comment = 0, angle = 0
        for char in value.unicodeScalars { // a "," with a combining mark is still a ","
            if escaped { escaped = false; continue }
            switch char {
            case "\\" where quoted || comment > 0: escaped = true // quoted-pair exists only there
            case "\"" where comment == 0: quoted.toggle()
            case "(" where !quoted: comment += 1
            case ")" where !quoted && comment > 0: comment -= 1
            case "<" where !quoted && comment == 0: angle += 1
            case ">" where !quoted && comment == 0 && angle > 0: angle -= 1
            case ",", ";": if !quoted, comment == 0, angle == 0 { return true }
            default: break
            }
        }
        return false
    }

    /// Text from a message, as a banner may show it: no control or format
    /// characters (a bidi override could reorder the line), at most 80.
    private nonisolated static func displaySafe(_ text: String) -> String {
        let clean = String(String.UnicodeScalarView(text.unicodeScalars.filter {
            ![.control, .format].contains($0.properties.generalCategory)
        }))
        return clean.count > 80 ? clean.prefix(79) + "…" : clean
    }

    /// Without a signer Mail would show such a message like unsigned mail.
    private nonisolated static var invalidSignatureBanner: MEDecodedMessageBanner {
        MEDecodedMessageBanner(
            title: "The signature on this message is not valid. It may have been altered, "
                + "or the signing key is expired, revoked or unknown.",
            primaryActionTitle: "",
            dismissable: true,
        )
    }

    /// Security information for a verified (not encrypted) message. Names the
    /// signer only for a valid signature: Mail shows "Signed (<signer>)" for
    /// any named signer and ignores `signingError` when one is present, so a
    /// tampered or forged signature would render exactly like a good one.
    nonisolated static func verifiedSecurityInformation(
        valid: Bool, signer: String?, signerName: String?,
    ) -> MEMessageSecurityInformation {
        MEMessageSecurityInformation(
            signers: valid ? makeSigner(signer, displayName: signerName) : [],
            isEncrypted: false,
            signingError: valid ? nil : mailKitError(code: 1, description: "Invalid signature"),
            encryptionError: nil,
        )
    }

    private nonisolated static func makeSigner(_ fingerprint: String?, displayName: String?) -> [MEMessageSigner] {
        guard let fingerprint else { return [] }
        let label = displayName ?? String(fingerprint.prefix(16))
        return [MEMessageSigner(
            emailAddresses: [],
            signatureLabel: label,
            context: fingerprint.data(using: .utf8),
        )]
    }

    private nonisolated static func mailKitError(for error: any Error, isEncoding: Bool) -> NSError {
        let code = isEncoding ? 0 : 1
        return mailKitError(code: code, description: error.localizedDescription)
    }

    private nonisolated static func mailKitError(code: Int, description: String) -> NSError {
        NSError(
            domain: MEMessageSecurityErrorDomain,
            code: code,
            userInfo: [NSLocalizedDescriptionKey: description],
        )
    }
}

/// Ciphertexts of the drafts Alp encrypted in the last minute. Mail decodes a
/// draft while it stores it, and on macOS 27 its message store deadlocks when
/// the decoded draft has an attachment: Spotlight writes the attachment out
/// while the store holds its lock, until Mail is force-quit. So the decoder
/// leaves a fresh draft of its own undecoded; Mail decrypts it as usual when
/// the draft is opened later (opened within the minute, it shows encrypted).
enum FreshDrafts {
    nonisolated static let window: TimeInterval = 60
    private nonisolated static let lock = NSLock()
    private nonisolated(unsafe) static var seen: [Data: Date] = [:]

    nonisolated static func record(_ message: Data, now: Date = .now) {
        guard let key = key(message) else { return }
        lock.withLock {
            seen = seen.filter { now.timeIntervalSince($0.value) < window }
            seen[key] = now
        }
    }

    nonisolated static func contains(_ message: Data, now: Date = .now) -> Bool {
        // Prune here too, so every decode after the minute takes this exit.
        let none = lock.withLock {
            seen = seen.filter { now.timeIntervalSince($0.value) < window }
            return seen.isEmpty
        }
        guard !none, let key = key(message) else { return false }
        return lock.withLock { seen[key] != nil }
    }

    /// SHA-256 of the armored ciphertext without whitespace: Mail rewrites
    /// headers and may change line endings when it stores the draft.
    private nonisolated static func key(_ message: Data) -> Data? {
        guard let begin = message.range(of: Data("-----BEGIN PGP MESSAGE-----".utf8)),
              let end = message.range(
                  of: Data("-----END PGP MESSAGE-----".utf8),
                  in: begin.upperBound ..< message.endIndex,
              )
        else { return nil }
        return Data(SHA256.hash(data: message[begin.lowerBound ..< end.upperBound].filter { $0 > 0x20 }))
    }
}
