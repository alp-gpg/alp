import Foundation

/// Lightweight XPC client for the main Alp app (settings UI key listing).
/// @unchecked Sendable: NSXPCConnection proxy calls are thread-safe; no actor isolation
/// so CheckedContinuation is not bound to any actor and cont.resume() can be called
/// from NSXPCConnection's private serial queue without a dispatch_assert_queue crash.
final class HelperXPCClient: @unchecked Sendable {
    static let shared = HelperXPCClient()

    /// Re-exported so the wrappers below can request the longer pinentry
    /// timeout without naming `HelperConnection` at every call site.
    static let interactiveCallTimeout = HelperConnection.interactiveCallTimeout

    private let conn = HelperConnection()

    private init() {}

    private typealias Proxy = any GPGHelperProtocol

    /// Forwards to the shared connection. See `HelperConnection.call`.
    private func call<T: Sendable>(
        timeout: TimeInterval = HelperConnection.callTimeout,
        _ body: @Sendable (Proxy, @escaping @Sendable (Result<T, any Error>) -> Void) -> Void,
    ) async throws -> T {
        try await conn.call(timeout: timeout, body)
    }

    /// For helper methods whose reply is just `(NSError?)`.
    private func callVoid(
        timeout: TimeInterval = HelperConnection.callTimeout,
        _ body: @Sendable (Proxy, @escaping @Sendable (NSError?) -> Void) -> Void,
    ) async throws {
        let _: Bool = try await call(timeout: timeout) { proxy, resume in
            body(proxy) { error in
                resume(error.map { .failure($0) } ?? .success(true))
            }
        }
    }

    /// For helper methods whose reply is `(Data?, NSError?)`; a nil payload
    /// without an error is treated as the helper being unavailable.
    private func callData(
        timeout: TimeInterval = HelperConnection.callTimeout,
        _ body: @Sendable (Proxy, @escaping @Sendable (Data?, NSError?) -> Void) -> Void,
    ) async throws -> Data {
        try await call(timeout: timeout) { proxy, resume in
            body(proxy) { data, error in
                if let error {
                    resume(.failure(error))
                } else if let data {
                    resume(.success(data))
                } else {
                    resume(.failure(GPGError.xpcUnavailable))
                }
            }
        }
    }

    // MARK: – Keys

    func listAllKeys() async throws -> [GPGKeyInfo] {
        try await call { proxy, resume in
            proxy.listAllKeys { dataList, error in
                resume(error.map { .failure($0) } ?? Result { try Self.decodeKeys(dataList) })
            }
        }
    }

    /// Decodes the JSON-encoded [GPGKeyInfo] preview from the helper's reply.
    /// Mirror of the sibling client in AlpExtension — keep them in sync.
    func previewKey(_ armoredKey: Data) async throws -> [GPGKeyInfo] {
        try await call { proxy, resume in
            proxy.previewKey(armoredKey: armoredKey) { dataList, error in
                resume(error.map { .failure($0) } ?? Result { try Self.decodeKeys(dataList) })
            }
        }
    }

    /// Decodes the JSON-encoded GPGImportResult from the helper's reply.
    /// Mirror of the sibling client in the other target — keep them in sync.
    func importKey(_ armoredKey: Data) async throws -> GPGImportResult {
        let data = try await callData { $0.importKey(armoredKey: armoredKey, reply: $1) }
        return try JSONDecoder().decode(GPGImportResult.self, from: data)
    }

    func exportPublicKey(fingerprint: String) async throws -> Data {
        try await callData { $0.exportPublicKey(fingerprint: fingerprint, reply: $1) }
    }

    /// Long timeout because gpg-agent will prompt for the passphrase via
    /// pinentry. The user might leave the prompt open for a while.
    func exportSecretKey(fingerprint: String) async throws -> Data {
        try await callData(timeout: Self.interactiveCallTimeout) {
            $0.exportSecretKey(fingerprint: fingerprint, reply: $1)
        }
    }

    func deletePublicKey(fingerprint: String) async throws {
        try await callVoid { $0.deletePublicKey(fingerprint: fingerprint, reply: $1) }
    }

    func deleteSecretKey(fingerprint: String) async throws {
        try await callVoid { $0.deleteSecretKey(fingerprint: fingerprint, reply: $1) }
    }

    func generatePrimaryKey(
        name: String,
        email: String,
        comment: String?,
        expiryDays: Int,
    ) async throws -> String {
        try await call(timeout: Self.interactiveCallTimeout) { proxy, resume in
            proxy.generatePrimaryKey(
                name: name,
                email: email,
                comment: comment,
                expiryDays: expiryDays,
            ) { fp, error in
                if let error {
                    resume(.failure(error))
                } else if let fp {
                    resume(.success(fp))
                } else {
                    resume(.failure(GPGError.xpcUnavailable))
                }
            }
        }
    }

    func changePassphrase(fingerprint: String) async throws {
        try await callVoid(timeout: Self.interactiveCallTimeout) {
            $0.changePassphrase(fingerprint: fingerprint, reply: $1)
        }
    }

    func setExpiry(fingerprint: String, expiryDays: Int) async throws {
        try await callVoid(timeout: Self.interactiveCallTimeout) {
            $0.setExpiry(fingerprint: fingerprint, expiryDays: expiryDays, reply: $1)
        }
    }

    func addSubkey(
        fingerprint: String,
        algoTag: String,
        expiryDays: Int,
    ) async throws {
        try await callVoid(timeout: Self.interactiveCallTimeout) {
            $0.addSubkey(fingerprint: fingerprint, algoTag: algoTag, expiryDays: expiryDays, reply: $1)
        }
    }

    /// Subkeys are named by fingerprint; the helper resolves them against the
    /// live keyring, so a stale copy of the key can't select the wrong one.
    /// `reasonCode` is gpg's menu choice: 0 none, 1 compromised, 2 superseded,
    /// 3 no longer used.
    func revokeSubkey(
        fingerprint: String,
        subkeyFingerprint: String,
        reasonCode: Int,
    ) async throws {
        try await callVoid(timeout: Self.interactiveCallTimeout) {
            $0.revokeSubkey(
                fingerprint: fingerprint,
                subkeyFingerprint: subkeyFingerprint,
                reasonCode: reasonCode,
                reply: $1,
            )
        }
    }

    func deleteSubkey(
        fingerprint: String,
        subkeyFingerprint: String,
    ) async throws {
        try await callVoid(timeout: Self.interactiveCallTimeout) {
            $0.deleteSubkey(fingerprint: fingerprint, subkeyFingerprint: subkeyFingerprint, reply: $1)
        }
    }

    func deleteSubkeys(
        fingerprint: String,
        subkeyFingerprints: [String],
    ) async throws {
        try await callVoid(timeout: Self.interactiveCallTimeout) {
            $0.deleteSubkeys(fingerprint: fingerprint, subkeyFingerprints: subkeyFingerprints, reply: $1)
        }
    }

    func addUserID(
        fingerprint: String,
        name: String,
        email: String,
        comment: String?,
    ) async throws {
        try await callVoid(timeout: Self.interactiveCallTimeout) {
            $0.addUserID(fingerprint: fingerprint, name: name, email: email, comment: comment, reply: $1)
        }
    }

    /// `expectedUserID` is the UID text the user chose; the helper refuses if
    /// the live key no longer carries exactly that UID.
    func revokeUserID(fingerprint: String, expectedUserID: String) async throws {
        try await callVoid(timeout: Self.interactiveCallTimeout) {
            $0.revokeUserID(fingerprint: fingerprint, expectedUserID: expectedUserID, reply: $1)
        }
    }

    func signKey(
        fingerprint: String,
        signer: String,
        exportable: Bool,
    ) async throws {
        try await callVoid(timeout: Self.interactiveCallTimeout) {
            $0.signKey(fingerprint: fingerprint, signerFingerprint: signer, exportable: exportable, reply: $1)
        }
    }

    func setOwnerTrust(fingerprint: String, level: Int) async throws {
        try await callVoid { $0.setOwnerTrust(fingerprint: fingerprint, level: level, reply: $1) }
    }

    func revokePrimaryKey(
        fingerprint: String,
        reasonCode: Int,
        description: String?,
    ) async throws -> Data {
        try await callData(timeout: Self.interactiveCallTimeout) {
            $0.revokePrimaryKey(fingerprint: fingerprint, reasonCode: reasonCode, description: description, reply: $1)
        }
    }

    func generateRevocationCertificate(fingerprint: String) async throws -> Data {
        try await callData(timeout: Self.interactiveCallTimeout) {
            $0.generateRevocationCertificate(fingerprint: fingerprint, reply: $1)
        }
    }

    // MARK: – Pinentry, health, backup

    struct PinentryConfig {
        /// Path written in `~/.gnupg/gpg-agent.conf`, or nil when no
        /// `pinentry-program` directive is present.
        let configuredPath: String?
        /// True when the configured path equals the Alp shim location.
        let isAlpPinentry: Bool
    }

    func pinentryConfigStatus() async throws -> PinentryConfig {
        try await call { proxy, resume in
            proxy.pinentryConfigStatus { path, isAlp, error in
                if let error {
                    resume(.failure(error))
                } else {
                    resume(.success(PinentryConfig(configuredPath: path, isAlpPinentry: isAlp)))
                }
            }
        }
    }

    /// The helper locates the Alp.app it lives in and verifies the bundled
    /// AlpPinentry's signature itself; the app passes no path.
    func installAlpPinentry() async throws {
        try await callVoid { $0.installAlpPinentry(reply: $1) }
    }

    func uninstallAlpPinentry() async throws {
        try await callVoid { $0.uninstallAlpPinentry(reply: $1) }
    }

    /// Produce a passphrase-protected backup bundle for a key. The
    /// helper drives two pinentry prompts: secret-key passphrase to
    /// export, then archive passphrase to symmetric-encrypt the
    /// bundle. Returns the armored bundle bytes for the caller to
    /// write to disk. Long timeout because two pinentry prompts.
    func backupKey(fingerprint: String) async throws -> Data {
        try await callData(timeout: Self.interactiveCallTimeout) { $0.backupKey(fingerprint: fingerprint, reply: $1) }
    }

    /// Decrypt + import the bundle at `bundlePath`. Returns the
    /// fingerprints of every key the import touched. Long timeout —
    /// pinentry collects the archive passphrase.
    func restoreBackup(bundlePath: String) async throws -> [String] {
        try await call(timeout: Self.interactiveCallTimeout) { proxy, resume in
            proxy.restoreBackup(bundlePath: bundlePath) { fps, error in
                resume(error.map { .failure($0) } ?? .success(fps ?? []))
            }
        }
    }

    func checkHealth() async throws -> GPGHealthStatus {
        let data = try await callData { $0.checkHealth(reply: $1) }
        return try JSONDecoder().decode(GPGHealthStatus.self, from: data)
    }

    // MARK: – Crypto

    /// `signatureInvalid`: the message decrypted, but carries a signature that
    /// is not valid.
    func decrypt(_ data: Data) async throws
        -> (plaintext: Data, signer: String?, signerName: String?, signatureInvalid: Bool)
    {
        try await call(timeout: Self.interactiveCallTimeout) { proxy, resume in
            proxy.decrypt(data: data) { plain, signer, signerName, error in
                if let plain, let error, GPGError.isInvalidSignature(error) {
                    resume(.success((plain, nil, nil, true)))
                } else if let error {
                    resume(.failure(error))
                } else if let plain {
                    resume(.success((plain, signer, signerName, false)))
                } else {
                    resume(.failure(GPGError.decryptionFailed("nil plaintext")))
                }
            }
        }
    }

    func verify(
        _ data: Data,
        signature: Data? = nil,
    ) async throws -> (valid: Bool, signer: String?, signerName: String?) {
        try await call { proxy, resume in
            proxy.verify(data: data, signatureData: signature) { valid, signer, signerName, error in
                resume(error.map { .failure($0) } ?? .success((valid, signer, signerName)))
            }
        }
    }

    /// File-level decrypt. The helper streams ciphertext from `inputPath` to
    /// plaintext at `outputPath`, so the XPC payload stays tiny regardless
    /// of file size. Returns the signer info parsed from gpg's status output
    /// (both nil when the source was unsigned).
    func decryptFile(
        inputPath: String,
        outputPath: String,
    ) async throws -> (signer: String?, signerName: String?) {
        try await call(timeout: Self.interactiveCallTimeout) { proxy, resume in
            proxy.decryptFile(inputPath: inputPath, outputPath: outputPath) { signer, signerName, error in
                resume(error.map { .failure($0) } ?? .success((signer, signerName)))
            }
        }
    }

    /// File-level verify. Pass `signaturePath` for detached signatures, or
    /// nil for clearsigned / standalone armored signature files. `trust`
    /// is the local ownertrust label on the signing key (lowercase
    /// "ultimate", "fully", "marginal", "never", "undefined") or nil.
    func verifyFile(
        inputPath: String,
        signaturePath: String? = nil,
    ) async throws -> (valid: Bool, signer: String?, signerName: String?, trust: String?) {
        try await call { proxy, resume in
            proxy
                .verifyFile(inputPath: inputPath,
                            signaturePath: signaturePath)
                { valid, signer, signerName, trust, error in
                    resume(error.map { .failure($0) } ?? .success((valid, signer, signerName, trust)))
                }
        }
    }

    /// File-level detached signature.
    func signFile(
        inputPath: String,
        outputPath: String,
        signer: String,
    ) async throws {
        try await callVoid(timeout: Self.interactiveCallTimeout) {
            $0.signFile(inputPath: inputPath, outputPath: outputPath, signingFingerprint: signer, reply: $1)
        }
    }

    /// File-level encrypt to one or more recipients, optionally also signing.
    func encryptFile(
        inputPath: String,
        outputPath: String,
        recipients: [String],
        signer: String?,
    ) async throws {
        try await callVoid(timeout: Self.interactiveCallTimeout) {
            $0.encryptFile(
                inputPath: inputPath,
                outputPath: outputPath,
                recipientFingerprints: recipients,
                signingFingerprint: signer,
                reply: $1,
            )
        }
    }

    // MARK: – Private

    /// Throws on a malformed entry instead of silently dropping keys: a
    /// missing key in the list reads to the user as data loss.
    private static func decodeKeys(_ dataList: [Data]?) throws -> [GPGKeyInfo] {
        try (dataList ?? []).map { try JSONDecoder().decode(GPGKeyInfo.self, from: $0) }
    }
}
