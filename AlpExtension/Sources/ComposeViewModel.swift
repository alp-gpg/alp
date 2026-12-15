import MailKit
import Observation

@Observable @MainActor
final class ComposeViewModel {
    // Sign/encrypt intent is owned by Mail's native security UI (read from
    // MEComposeContext in SecurityHandler), not this popover. The popover only
    // carries the extras Mail can't express: which key signs, and inline-PGP.
    var missingKeyEmails: [String] = []
    var availableSecretKeys: [GPGKeyInfo] = []
    var selectedSignerFingerprint: String?
    /// Per-message override: send as inline ASCII-armored PGP (RFC 4880)
    /// instead of PGP/MIME. Off by default; on for legacy recipients.
    var useInlinePGP: Bool = false

    var selectedKey: GPGKeyInfo? {
        availableSecretKeys.first { $0.fingerprint == selectedSignerFingerprint }
    }

    private let session: MEComposeSession
    static let sharedDefaults = UserDefaults(suiteName: BuildConfig.appGroup)

    init(session: MEComposeSession) {
        self.session = session
    }

    /// Bumped per refresh() so a slow, older run can't overwrite a newer one.
    private var refreshGeneration = 0

    /// After a recipient's key was imported: Mail asks again whether it can
    /// encrypt (and enables Encrypt) only when the session reloads.
    func keysImported() async {
        await refresh()
        session.reload()
    }

    func refresh() async {
        refreshGeneration += 1
        let generation = refreshGeneration
        // Load secret keys for the signer picker. On failure keep what we have
        // and fall back to the saved/global choice unchecked (available == nil).
        let keys = try? await GPGXPCClient.shared.listSecretKeys()
        guard generation == refreshGeneration else { return }
        if let keys { availableSecretKeys = keys }
        if selectedSignerFingerprint == nil {
            selectedSignerFingerprint = Self.preferredSigner(for: senderEmail, available: keys)
        }

        // Check recipient keys
        let message = session.mailMessage
        let allAddresses = message.toAddresses + message.ccAddresses + message.bccAddresses
        var missing: [String] = []
        for addr in allAddresses {
            // A failed lookup counts as missing — it must not hide the warning.
            // Except ambiguity: "Find Key" would only import yet another match;
            // encode refuses and says why.
            let email = addr.addressString ?? addr.rawString
            do {
                if try await !GPGXPCClient.shared.publicKeyExists(email: email).found { missing.append(email) }
            } catch {
                if !GPGError.isAmbiguousRecipient(error) { missing.append(email) }
            }
        }
        guard generation == refreshGeneration else { return }
        missingKeyEmails = missing

        syncStateToStore()
    }

    /// Lowercased sender address from the compose session's mail message,
    /// or nil when the From line is missing or unparseable. Used to look up
    /// the per-account signing-key preference.
    private var senderEmail: String? {
        let address = session.mailMessage.fromAddress
        let candidate = address.addressString ?? address.rawString
        let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed.lowercased()
    }

    /// Returns the fingerprint that should sign messages from `email`, in this
    /// priority order:
    ///   1. A saved per-account preference (last user choice for that From).
    ///   2. A secret key whose UID email matches `email` exactly.
    ///   3. The global "Default Signing Key" picked in Settings.
    ///   4. The first available secret key.
    /// Expired keys and keys without signing capability are never chosen.
    /// `available == nil` means the key list could not be loaded: return the
    /// saved or global choice without validating it.
    static func preferredSigner(
        for email: String?, available: [GPGKeyInfo]?, defaults: UserDefaults? = sharedDefaults,
    ) -> String? {
        let saved = email.flatMap { defaults?.string(forKey: defaultsKey(forSender: $0)) }
        let global = defaults?.string(forKey: "defaultSignerFingerprint")
        guard let available else { return saved ?? global }
        // Uppercase `S` = the key as a whole can still sign (revoked, expired and
        // disabled keys keep only the lowercase letter).
        let usable = available.filter { $0.isUsable && $0.capabilities.contains("S") }
        if let saved, usable.contains(where: { $0.fingerprint == saved }) {
            return saved
        }
        if let email, let match = usable.first(where: { $0.emails.contains(email) }) {
            return match.fingerprint
        }
        if let global, usable.contains(where: { $0.fingerprint == global }) {
            return global
        }
        return usable.first?.fingerprint
    }

    static func defaultsKey(forSender email: String) -> String {
        "signerForFrom.\(email.lowercased())"
    }

    /// Never called with nil: a nil selection comes from a failed or empty key
    /// load, and persisting it would wipe the user's saved per-account choice.
    fileprivate static func saveSigner(_ fingerprint: String, for email: String) {
        sharedDefaults?.set(fingerprint, forKey: defaultsKey(forSender: email))
    }

    /// Push current toggle state to the session store without re-running the
    /// XPC keyserver/recipient checks. Cheap; safe to call on every toggle.
    func syncStateToStore() {
        ComposeSessionStore.shared.register(
            session: session,
            signer: selectedSignerFingerprint,
            useInlinePGP: useInlinePGP,
        )
        // Persist per-account signer so the next compose window from the
        // same address picks the same key without the user re-selecting.
        if let senderEmail, let selectedSignerFingerprint {
            Self.saveSigner(selectedSignerFingerprint, for: senderEmail)
        }
    }
}
