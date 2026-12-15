import Foundation
import os.log
import Security

private let log = Logger(subsystem: "app.alp.Alp.helper", category: "GPGHelper")

/// Unsandboxed actor that drives the gpg(1) binary.
///
/// All Process launches inherit the user's environment so gpg-agent socket,
/// GNUPGHOME, and pinentry-mac are resolved automatically.
actor GPGHelper: NSObject, GPGHelperProtocol {
    private let gpgPath: String

    /// Maximum message payload accepted over XPC (50 MB).
    static let maxPayloadSize = 50 * 1024 * 1024
    /// Upper bound on plaintext gpg may emit for an in-memory decrypt.
    /// Ciphertext is already capped at `maxPayloadSize`, but an OpenPGP
    /// message can carry a highly compressed literal packet that expands to
    /// many gigabytes ("decompression bomb"). Because incoming mail is
    /// attacker-controlled and decoded automatically, we pass this to gpg as
    /// `--max-output` so it aborts instead of exhausting helper memory.
    /// 4× the input cap leaves ample headroom for legitimately compressible
    /// mail while still bounding the blast radius.
    static let maxDecryptOutput = 4 * maxPayloadSize
    /// Upper bound on a detached signature sent to `verify`; real ones are a
    /// few KB, and it is written to a temp file.
    static let maxSignatureSize = 1024 * 1024
    /// Maximum recipients per encrypt call.
    static let maxRecipients = 100

    /// Full fingerprints are 40 (v4) or 64 (v6, RFC 9580) hex chars. Reject anything else before
    /// passing to gpg so a malicious caller cannot smuggle flags like
    /// `--homedir /evil` through the --recipient / --local-user arguments.
    static func isValidFingerprint(_ value: String) -> Bool {
        guard value.count == 40 || value.count == 64 else { return false } // v4 / v6
        return value.allSatisfy { $0.isASCII && $0.isHexDigit }
    }

    /// Validation for file-op paths sent over XPC. Rejects relative
    /// paths, empty strings, and any embedded control character
    /// (null, tab, newline, etc.). Process(1) tolerates control chars
    /// in argv, but a path that carries one is overwhelmingly a
    /// smuggling attempt — real macOS paths don't contain them. We do
    /// not resolve symlinks or canonicalize: the caller (a Services
    /// menu invocation) hands us a user-selected URL whose path is
    /// already absolute.
    static func isValidAbsolutePath(_ value: String) -> Bool {
        guard !value.isEmpty, value.hasPrefix("/") else { return false }
        for scalar in value.unicodeScalars {
            if scalar.value < 0x20 || scalar.value == 0x7F {
                return false
            }
        }
        return true
    }

    /// Stricter validation for a path we interpolate into a `/bin/sh` script
    /// that is persisted and later executed by gpg-agent on every passphrase
    /// prompt. Beyond `isValidAbsolutePath`, reject any character that has
    /// meaning inside a double-quoted shell string — a quote, `$`, or backtick
    /// would let a caller break out and inject arbitrary commands into the
    /// shim. The helper derives the path from its own location, which never
    /// contains these. We also require a `.app` bundle so a stray path
    /// can't redirect the shim somewhere unexpected.
    static func isValidBundlePathForShim(_ value: String) -> Bool {
        guard isValidAbsolutePath(value), value.hasSuffix(".app") else { return false }
        for scalar in value.unicodeScalars {
            switch scalar.value {
            case 0x22, 0x24, 0x5C, 0x60: // " $ \ `
                return false
            default:
                continue
            }
        }
        return true
    }

    override init() {
        gpgPath = GPGHelper.detectGPGPath()
        super.init()
    }

    /// Allowlist of environment variables forwarded to gpg.
    /// Prevents GNUPGHOME redirection and DYLD_INSERT_LIBRARIES injection.
    private static func sanitizedEnvironment() -> [String: String] {
        let inherited = ProcessInfo.processInfo.environment
        let allowed = ["HOME", "USER", "LANG", "LC_ALL", "LC_CTYPE", "DISPLAY", "GPG_TTY",
                       "DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "TERM"]
        var env: [String: String] = [:]
        for key in allowed {
            if let val = inherited[key] {
                env[key] = val
            }
        }
        env["HOME"] = env["HOME"] ?? NSHomeDirectory()
        env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/opt/local/bin:/nix/var/nix/profiles/default/bin:/usr/local/MacGPG2/bin:/usr/bin:/bin"
        return env
    }

    // MARK: – GPG binary detection

    private static func detectGPGPath() -> String {
        let candidates = [
            "/opt/homebrew/bin/gpg", // Homebrew (Apple Silicon)
            "/usr/local/bin/gpg", // Homebrew (Intel) / manual install
            "/opt/local/bin/gpg", // MacPorts
            "/nix/var/nix/profiles/default/bin/gpg", // Nix
            "/usr/local/MacGPG2/bin/gpg", // GPG Suite (GPGTools)
        ]
        // No fallback to bare "gpg": Process.run with a relative path fails on
        // macOS, and isExecutableFile against "gpg" always returns false.
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0) } ?? ""
    }

    // MARK: – Core runner

    /// Hard upper bound on any single gpg invocation. Set just above the
    /// interactive XPC client timeout (300 s, for pinentry-driven calls) so the
    /// watchdog never kills a call the client still cares about, while still
    /// guaranteeing a wedged gpg/gpg-agent/pinentry can't orphan a process or
    /// pin a thread forever (§2.3).
    private static let processWatchdogTimeout: TimeInterval = 310

    /// Shared serial queue for the per-call watchdog timers — reused across
    /// invocations rather than allocated per call. The timer work items stay
    /// per-call; only the queue is shared.
    private static let watchdogQueue = DispatchQueue(label: "app.alp.Alp.gpg-watchdog")

    /// Blocking process I/O (pipe reads, `waitUntilExit`) runs here, never on
    /// the Swift cooperative pool: a gpg call parked behind a pinentry prompt
    /// would otherwise pin a pool thread for minutes and stall every other
    /// call on the connection. Concurrent so calls don't queue behind each other.
    private static let ioQueue = DispatchQueue(label: "app.alp.Alp.gpg-io", attributes: .concurrent)

    /// A write to a pipe whose reader already exited (gpg rejecting its input
    /// early) must surface as EPIPE, not kill the helper with SIGPIPE.
    private static let ignoreSIGPIPE: Void = { signal(SIGPIPE, SIG_IGN) }()

    /// Raw runner returning stdout, stderr, and exit code without throwing on non-zero exit.
    func runGPGRaw(_ args: [String],
                   input: Data? = nil,
                   timeout: TimeInterval = GPGHelper.processWatchdogTimeout)
        async throws -> (stdout: Data, stderr: Data, exitCode: Int32)
    {
        guard !gpgPath.isEmpty, FileManager.default.isExecutableFile(atPath: gpgPath) else {
            throw GPGError.gpgNotFound
        }
        return try await Self.execute(path: gpgPath, args: args, input: input, timeout: timeout)
    }

    /// Runs `path` off the cooperative pool and bridges the result back.
    static func execute(
        path: String,
        args: [String],
        input: Data?,
        timeout: TimeInterval,
    ) async throws -> (stdout: Data, stderr: Data, exitCode: Int32) {
        try await withCheckedThrowingContinuation { continuation in
            ioQueue.async {
                continuation.resume(with: Result {
                    try executeBlocking(path: path, args: args, input: input, timeout: timeout)
                })
            }
        }
    }

    private static func executeBlocking(
        path: String,
        args: [String],
        input: Data?,
        timeout: TimeInterval,
    ) throws -> (stdout: Data, stderr: Data, exitCode: Int32) {
        _ = ignoreSIGPIPE
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = args
        process.environment = sanitizedEnvironment()

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe
        let stdinPipe = input == nil ? nil : Pipe()
        process.standardInput = stdinPipe
        try process.run()

        // Watchdog first: SIGTERM at `timeout`, then SIGKILL 5 s later.
        // Terminating the process closes its pipes, which unblocks the reads
        // below — otherwise a gpg waiting on a stuck pinentry produces no
        // output and the read blocks until the (never-arriving) exit.
        nonisolated(unsafe) var didTimeOut = false
        let terminateItem = DispatchWorkItem {
            if process.isRunning {
                didTimeOut = true; process.terminate()
            }
        }
        let killItem = DispatchWorkItem {
            if process.isRunning {
                didTimeOut = true; kill(process.processIdentifier, SIGKILL)
            }
        }
        watchdogQueue.asyncAfter(deadline: .now() + timeout, execute: terminateItem)
        watchdogQueue.asyncAfter(deadline: .now() + timeout + 5, execute: killItem)

        // stdin, stdout and stderr all move concurrently: gpg starts emitting
        // output long before it has consumed all of its input, so writing
        // everything first deadlocks as soon as either pipe buffer (~64 KB) fills.
        // Dedicated threads, not GCD workers: each call blocks up to three
        // threads, and with many concurrent decrypts (Mail indexing a folder)
        // the capped GCD pool could run out before a call's stdin writer starts,
        // deadlocking every call until the watchdog fires.
        let group = DispatchGroup()
        nonisolated(unsafe) var stderrData = Data()
        group.enter()
        Thread.detachNewThread {
            stderrData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        if let input, let stdinPipe {
            group.enter()
            Thread.detachNewThread {
                // EPIPE means gpg stopped reading (it failed early); its exit
                // status and stderr carry the real error.
                try? stdinPipe.fileHandleForWriting.write(contentsOf: input)
                try? stdinPipe.fileHandleForWriting.close()
                group.leave()
            }
        }
        let stdoutData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
        group.wait()

        process.waitUntilExit()
        terminateItem.cancel()
        killItem.cancel()
        // Serialize the read against the watchdog work items on their own queue.
        if watchdogQueue.sync(execute: { didTimeOut }) {
            throw GPGError.processError(
                exitCode: process.terminationStatus,
                stderr: "gpg timed out after \(Int(timeout))s and was terminated",
            )
        }
        return (stdoutData, stderrData, process.terminationStatus)
    }

    /// Convenience that throws on non-zero exit.
    func runGPG(_ args: [String], input: Data? = nil) async throws -> Data {
        let (stdout, stderr, exitCode) = try await runGPGRaw(args, input: input)
        guard exitCode == 0 else {
            let errText = GPGHelper.gpgText(stderr)
            throw GPGError.processError(exitCode: exitCode, stderr: errText)
        }
        return stdout
    }

    // MARK: – Protocol implementations (async internals)

    func _encrypt(
        _ data: Data,
        _ recipients: [String],
        _ signer: String?,
        hidden: [String] = [],
    ) async throws -> Data {
        if let signer, !Self.isValidFingerprint(signer) {
            throw GPGError.encodingError("invalid signer fingerprint")
        }
        for fp in recipients + hidden {
            guard Self.isValidFingerprint(fp) else {
                throw GPGError.encodingError("invalid recipient fingerprint")
            }
        }
        var args = [
            "--batch", "--yes", "--armor",
            "--trust-model", "tofu+pgp",
            "--encrypt",
        ]
        if let signer {
            args += ["--sign", "--local-user", signer]
        }
        for fp in recipients {
            args += ["--recipient", fp]
        }
        for fp in hidden {
            args += ["--hidden-recipient", fp]
        }
        args += ["--output", "-"]
        return try await runGPG(args, input: data)
    }

    /// Mail decodes every new message as it arrives and retries a failed
    /// decode several times, and each gpg call can prompt for a passphrase.
    /// So decrypts run one at a time, and for `cancelQuietPeriod` after the
    /// user cancels a prompt they run with `--pinentry-mode cancel`: a cached
    /// or passphrase-less key still decrypts, the cancelled key stays silent,
    /// and any other key still prompts.
    var decryptBusy = false
    var decryptWaiters: [CheckedContinuation<Void, Never>] = []
    var quietUntil = Date.distantPast
    var quietKeyIDs: Set<String> = []
    static let cancelQuietPeriod: TimeInterval = 30 // GPGError.cancelled names this value

    /// Returns (signature, micalgHashName). micalg is derived from the SIG_CREATED
    /// status line so the outgoing PGP/MIME header matches the actual hash algorithm
    /// (RFC 3156 §5). Falls back to "pgp-sha256" if the status line is missing.
    func _sign(_ data: Data, signer: String) async throws -> (Data, String) {
        guard Self.isValidFingerprint(signer) else {
            throw GPGError.encodingError("invalid signer fingerprint")
        }
        // --textmode makes a canonical-text signature (RFC 4880 class 0x01):
        // gpg hashes the input with line endings normalized to CRLF, and
        // verifiers do the same. The signature therefore stays valid whether
        // the multipart/signed body ships with LF (what Mail's serializer
        // requires locally when the compose bytes are LF) or CRLF (what SMTP
        // puts on the wire). A binary signature over LF bytes would fail for
        // every recipient once transport normalizes to CRLF.
        let args = [
            "--batch", "--yes", "--armor", "--textmode",
            "--status-fd", "2",
            "--detach-sign", "--local-user", signer,
            "--output", "-",
        ]
        let (stdout, stderr, exitCode) = try await runGPGRaw(args, input: data)
        guard exitCode == 0 else {
            let errText = GPGHelper.gpgText(stderr)
            throw GPGError.processError(exitCode: exitCode, stderr: errText)
        }
        let stderrText = GPGHelper.gpgText(stderr)
        let micalg = Self.parseMicalg(from: stderrText) ?? "pgp-sha256"
        return (stdout, micalg)
    }

    /// Parses the RFC 4880 hash algorithm number from gpg's SIG_CREATED status line
    /// and maps it to the RFC 3156 micalg name. Format:
    ///   [GNUPG:] SIG_CREATED <type> <pubkey_algo> <hash_algo> <class> <timestamp> <keyfpr>
    static func parseMicalg(from statusText: String) -> String? {
        for (keyword, args) in statusRecords(statusText) where keyword == "SIG_CREATED" {
            guard args.count > 2, let algoNum = Int(args[2]) else { continue }
            switch algoNum {
            case 2: return "pgp-sha1"
            case 8: return "pgp-sha256"
            case 9: return "pgp-sha384"
            case 10: return "pgp-sha512"
            case 11: return "pgp-sha224"
            default: return nil
            }
        }
        return nil
    }

    /// Parses gpg's `IMPORT_OK <reason> <fingerprint>` status line.
    ///
    /// Returns the **first** IMPORT_OK line encountered. For bundle imports
    /// that emit multiple IMPORT_OK lines, callers should invoke gpg per-key
    /// if they need per-key results. Returns nil when no IMPORT_OK line is
    /// present (e.g., gpg emitted IMPORT_PROBLEM instead) — callers should
    /// treat nil as a parse failure and inspect stderr directly.
    static func parseImportResult(from statusText: String) -> GPGImportResult? {
        for (keyword, args) in statusRecords(statusText) where keyword == "IMPORT_OK" {
            guard args.count > 1, let reason = Int(args[0]), isValidFingerprint(args[1]) else { continue }
            let fingerprint = args[1]
            // Bits ≥ 16 (e.g., 16 = contains secret key, 32 = contains sub secret)
            // are intentionally ignored; Alp only imports public key material.
            return GPGImportResult(
                fingerprint: fingerprint,
                newKey: reason & 1 != 0,
                newUserIDs: reason & 2 != 0,
                updatedSignatures: reason & 4 != 0,
                newSubkeys: reason & 8 != 0,
            )
        }
        return nil
    }

    func _verify(_ data: Data, signature: Data?) async throws -> (Bool, String?, String?) {
        // gpg --verify exits non-zero for bad/untrusted signatures, which is a
        // valid result (not an error). Use runGPGRaw and parse status output
        // regardless of exit code. Status goes to stderr via --status-fd 2.
        if let signature {
            let sigURL = FileManager.default.temporaryDirectory
                .appendingPathComponent(UUID().uuidString + ".asc")
            // Create with 0600 so another local user cannot read the signature
            // during the verify window.
            guard FileManager.default.createFile(
                atPath: sigURL.path,
                contents: signature,
                attributes: [.posixPermissions: 0o600],
            ) else {
                throw GPGError.encodingError("could not write signature tempfile")
            }
            defer {
                do {
                    try FileManager.default.removeItem(at: sigURL)
                } catch {
                    log
                        .error(
                            "Failed to remove signature tempfile \(sigURL.path, privacy: .public): \(error.localizedDescription, privacy: .public)",
                        )
                }
            }
            let args = ["--batch", "--verify", "--status-fd", "2", sigURL.path, "-"]
            let (_, stderr, _) = try await runGPGRaw(args, input: data)
            let statusText = GPGHelper.gpgText(stderr)
            let verdict = signatureVerdict(from: statusText)
            return (verdict.isValid, verdict.fingerprint, Self.shownSignerName(verdict.displayName, statusText))
        } else {
            let args = ["--batch", "--verify", "--status-fd", "2"]
            let (_, stderr, _) = try await runGPGRaw(args, input: data)
            let statusText = GPGHelper.gpgText(stderr)
            let verdict = signatureVerdict(from: statusText)
            return (verdict.isValid, verdict.fingerprint, Self.shownSignerName(verdict.displayName, statusText))
        }
    }

    func _listSecretKeys() async throws -> [GPGKeyInfo] {
        let args = ["--list-secret-keys", "--with-colons", "--with-fingerprint"]
        let output = try await runGPG(args)
        let text = GPGHelper.gpgText(output)
        return parseColonKeyListing(text)
    }

    func _listAllKeys() async throws -> [GPGKeyInfo] {
        let pubOut = try await runGPG(["--list-keys", "--with-colons", "--with-fingerprint"])
        var keys = parseColonKeyListing(GPGHelper.gpgText(pubOut))
        // Cross-reference with secret keys to set hasSecretKey. Mutating
        // hasSecretKey in place preserves every other field — earlier
        // versions rebuilt each GPGKeyInfo via the minimal init and silently
        // dropped subkeys / ownerTrustCode / creationDate / algorithm.
        if let secOut = try? await runGPG(["--list-secret-keys", "--with-colons", "--with-fingerprint"]) {
            let secFPs = Set(parseColonKeyListing(GPGHelper.gpgText(secOut)).map(\.fingerprint))
            for index in keys.indices {
                keys[index].hasSecretKey = secFPs.contains(keys[index].fingerprint)
            }
        }
        return keys
    }

    func _previewKey(_ armoredKey: Data) async throws -> [GPGKeyInfo] {
        // --show-keys reads key material without importing it (GnuPG ≥ 2.2.14)
        let args = ["--batch", "--show-keys", "--with-colons", "--with-fingerprint", "-"]
        let out = try await runGPG(args, input: armoredKey)
        return parseColonKeyListing(GPGHelper.gpgText(out))
    }

    func _importKey(_ armoredKey: Data) async throws -> GPGImportResult {
        let args = ["--batch", "--yes", "--status-fd", "2", "--import"]
        let (_, stderr, exitCode) = try await runGPGRaw(args, input: armoredKey)
        let stderrText = GPGHelper.gpgText(stderr)
        guard exitCode == 0 else {
            throw GPGError.processError(exitCode: exitCode, stderr: stderrText)
        }
        // parseImportResult returns nil when IMPORT_OK is missing (e.g., gpg
        // emitted IMPORT_PROBLEM instead). Treat that as a genuine failure —
        // the caller shouldn't see a silent success.
        guard let result = Self.parseImportResult(from: stderrText) else {
            throw GPGError.importRejected(stderrText)
        }
        return result
    }

    func _exportPublicKey(_ fingerprint: String) async throws -> Data {
        guard Self.isValidFingerprint(fingerprint) else {
            throw GPGError.encodingError("invalid fingerprint")
        }
        let args = ["--batch", "--yes", "--armor", "--export", fingerprint]
        return try await runGPG(args)
    }

    func _exportSecretKey(_ fingerprint: String) async throws -> Data {
        guard Self.isValidFingerprint(fingerprint) else {
            throw GPGError.encodingError("invalid fingerprint")
        }
        // gpg-agent will trigger pinentry on the user's session for the
        // passphrase. We do not need stdin input here.
        let args = ["--armor", "--export-secret-keys", fingerprint]
        return try await runGPG(args)
    }

    func _deletePublicKey(_ fingerprint: String) async throws {
        guard Self.isValidFingerprint(fingerprint) else {
            throw GPGError.encodingError("invalid fingerprint")
        }
        // gpg refuses --delete-keys on a key that still has a secret half;
        // remove the secret first so the public delete cannot leave a half-pair
        // dangling. _deleteSecretKey is a no-op when there is no secret key.
        try? await _deleteSecretKey(fingerprint)
        let args = ["--batch", "--yes", "--delete-keys", fingerprint]
        _ = try await runGPG(args)
    }

    func _deleteSecretKey(_ fingerprint: String) async throws {
        guard Self.isValidFingerprint(fingerprint) else {
            throw GPGError.encodingError("invalid fingerprint")
        }
        let args = ["--batch", "--yes", "--delete-secret-keys", fingerprint]
        _ = try await runGPG(args)
    }

    func _generatePrimaryKey(
        name: String,
        email: String,
        comment: String?,
        expiryDays: Int,
    ) async throws -> String {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        // Reject a leading "-": the name is the first token of the positional
        // `userID` argument to `--quick-gen-key`, which has no `--` terminator,
        // so a name like "--homedir" is defense-in-depth-risky as a smuggled
        // option even though gpg currently rejects the malformed token.
        guard (1 ... 100).contains(trimmedName.count),
              !trimmedName.hasPrefix("-"),
              Self.isValidUserIDComponent(trimmedName)
        else {
            throw GPGError
                .encodingError("name must be 1..100 chars, not start with '-', and omit <>() or control characters")
        }
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isValidEmail(trimmedEmail) else {
            throw GPGError.encodingError("invalid email")
        }
        let trimmedComment = comment?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let trimmedComment, !trimmedComment.isEmpty {
            guard trimmedComment.count <= 100, Self.isValidUserIDComponent(trimmedComment) else {
                throw GPGError.encodingError("comment must be ≤ 100 chars without <>() or control characters")
            }
        }
        guard (0 ... 36500).contains(expiryDays) else {
            throw GPGError.encodingError("expiryDays must be 0..36500")
        }

        let userID = if let trimmedComment, !trimmedComment.isEmpty {
            "\(trimmedName) (\(trimmedComment)) <\(trimmedEmail)>"
        } else {
            "\(trimmedName) <\(trimmedEmail)>"
        }
        let expire = expiryDays == 0 ? "0" : "\(expiryDays)d"

        // Require gpg ≥ 2.4 and use `future-default` so the generated key is
        // always Ed25519 primary + Cv25519 subkey — matching what the UI
        // promises. The old `default default` args silently produced RSA on
        // gpg 2.2/2.3, contradicting the "Ed25519 + Cv25519" label.
        let version = try await gpgVersion()
        guard compareVersion(version, isAtLeast: "2.4") else {
            throw GPGError.encodingError(
                "Alp requires gpg ≥ 2.4 to generate Ed25519 keys. Your gpg is \(version). Run `brew upgrade gnupg`.",
            )
        }
        let args = [
            "--batch", "--status-fd", "2",
            "--quick-gen-key", userID, "future-default", "default", expire,
        ]
        let (_, stderr, exitCode) = try await runGPGRaw(args)
        let stderrText = GPGHelper.gpgText(stderr)
        guard exitCode == 0 else {
            throw GPGError.processError(exitCode: exitCode, stderr: stderrText)
        }
        guard let fingerprint = Self.parseKeyCreatedFingerprint(from: stderrText) else {
            throw GPGError.processError(exitCode: 0, stderr: "no KEY_CREATED line in: \(stderrText)")
        }
        return fingerprint
    }

    /// Algorithm tags accepted by `_addSubkey`. Mapped to gpg's
    /// `--quick-add-key` algorithm + usage syntax internally.
    static let allowedSubkeyAlgoTags: Set<String> = [
        "ed25519/sign",
        "cv25519/encr",
        "ed25519/auth",
    ]

    func _addSubkey(
        fingerprint: String,
        algoTag: String,
        expiryDays: Int,
    ) async throws {
        guard Self.isValidFingerprint(fingerprint) else {
            throw GPGError.encodingError("invalid fingerprint")
        }
        guard Self.allowedSubkeyAlgoTags.contains(algoTag) else {
            throw GPGError.encodingError("unsupported subkey algorithm tag")
        }
        guard (0 ... 36500).contains(expiryDays) else {
            throw GPGError.encodingError("expiryDays must be 0..36500")
        }
        // algoTag is "<curve>/<usage>"; gpg accepts that exact shape.
        let parts = algoTag.split(separator: "/", maxSplits: 1).map(String.init)
        guard parts.count == 2 else {
            throw GPGError.encodingError("malformed algoTag")
        }
        let expire = expiryDays == 0 ? "0" : "\(expiryDays)d"
        let args = [
            "--batch", "--status-fd", "2",
            "--quick-add-key", fingerprint, parts[0], parts[1], expire,
        ]
        _ = try await runGPG(args)
    }

    /// Re-lists `fingerprint` and checks that every wanted subkey is really one
    /// of its subkeys. Returns them upper-cased and deduplicated. Callers hold
    /// a copy of the key that can be stale, so the subkeys are named by
    /// fingerprint and verified here against the keyring as it is right now.
    func resolveSubkeys(of fingerprint: String, wanted: [String]) async throws -> [String] {
        guard Self.isValidFingerprint(fingerprint) else {
            throw GPGError.encodingError("invalid fingerprint")
        }
        for fp in wanted {
            guard Self.isValidFingerprint(fp) else {
                throw GPGError.encodingError("invalid subkey fingerprint")
            }
        }
        let listing = try await runGPG(["--list-keys", "--with-colons", "--with-fingerprint", fingerprint])
        let keys = parseColonKeyListing(GPGHelper.gpgText(listing))
        guard let key = keys.first(where: { $0.fingerprint.caseInsensitiveCompare(fingerprint) == .orderedSame }) else {
            throw GPGError.encodingError("key not found")
        }
        let known = Set(key.subkeys.map { $0.fingerprint.uppercased() })
        var seen = Set<String>()
        var resolved: [String] = []
        for fp in wanted.map({ $0.uppercased() }) {
            guard known.contains(fp) else {
                throw GPGError.encodingError("subkey not found on this key")
            }
            if seen.insert(fp).inserted {
                resolved.append(fp)
            }
        }
        return resolved
    }

    /// Runs `gpg --edit-key` with the given menu commands. `key <fingerprint>`
    /// selects a subkey by fingerprint, which gpg matches exactly, so there is
    /// no positional index to go stale between listing and editing.
    private func editKey(_ fingerprint: String, commands: String) async throws {
        let args = [
            "--no-tty",
            "--command-fd", "0", "--status-fd", "2",
            "--edit-key", fingerprint,
        ]
        _ = try await runGPG(args, input: Data(commands.utf8))
    }

    func _revokeSubkey(
        _ fingerprint: String,
        subkeyFingerprint: String,
        reasonCode: Int,
    ) async throws {
        guard (0 ... 3).contains(reasonCode) else {
            throw GPGError.encodingError("reasonCode must be 0..3")
        }
        let subkeys = try await resolveSubkeys(of: fingerprint, wanted: [subkeyFingerprint])
        // revkey then prompts: y → reason code → empty description → y final
        // confirm → save.
        try await editKey(fingerprint, commands: "key \(subkeys[0])\nrevkey\ny\n\(reasonCode)\n\ny\nsave\n")
    }

    func _deleteSubkey(
        _ fingerprint: String,
        subkeyFingerprint: String,
    ) async throws {
        try await _deleteSubkeys(fingerprint, subkeyFingerprints: [subkeyFingerprint])
    }

    func _deleteSubkeys(
        _ fingerprint: String,
        subkeyFingerprints: [String],
    ) async throws {
        guard Self.isValidFingerprint(fingerprint) else {
            throw GPGError.encodingError("invalid fingerprint")
        }
        guard !subkeyFingerprints.isEmpty else { return }
        let subkeys = try await resolveSubkeys(of: fingerprint, wanted: subkeyFingerprints)
        // Each `key <fpr>` selects one more subkey; delkey then removes every
        // selected subkey in one go. y confirms, save persists. Single
        // pinentry prompt for the whole batch.
        let selectLines = subkeys.map { "key \($0)" }.joined(separator: "\n")
        try await editKey(fingerprint, commands: "\(selectLines)\ndelkey\ny\nsave\n")
    }

    func _addUserID(
        fingerprint: String,
        name: String,
        email: String,
        comment: String?,
    ) async throws {
        guard Self.isValidFingerprint(fingerprint) else {
            throw GPGError.encodingError("invalid fingerprint")
        }
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1 ... 100).contains(trimmedName.count),
              Self.isValidUserIDComponent(trimmedName)
        else {
            throw GPGError.encodingError("invalid name")
        }
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isValidEmail(trimmedEmail) else {
            throw GPGError.encodingError("invalid email")
        }
        let trimmedComment = comment?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !trimmedComment.isEmpty {
            guard trimmedComment.count <= 100, Self.isValidUserIDComponent(trimmedComment) else {
                throw GPGError.encodingError("invalid comment")
            }
        }
        // adduid menu: name → email → comment → O (okay) → save.
        let commands = "adduid\n\(trimmedName)\n\(trimmedEmail)\n\(trimmedComment)\nO\nsave\n"
        let args = [
            "--no-tty",
            "--command-fd", "0", "--status-fd", "2",
            "--edit-key", fingerprint,
        ]
        _ = try await runGPG(args, input: Data(commands.utf8))
    }

    func _revokeUserID(_ fingerprint: String, expectedUserID: String) async throws {
        guard Self.isValidFingerprint(fingerprint) else {
            throw GPGError.encodingError("invalid fingerprint")
        }
        // The UI's copy of the key may be stale, and `--edit-key uid <n>` also
        // counts photo IDs (`uat`): resolve gpg's own index for the UID the
        // user chose from the live listing.
        let listing = try await runGPG(["--list-keys", "--with-colons", "--with-fingerprint", fingerprint])
        guard let gpgIndex = Self.editKeyUIDIndex(
            in: GPGHelper.gpgText(listing), fingerprint: fingerprint, userID: expectedUserID,
        ) else {
            throw GPGError.encodingError("user ID list changed; reload the key and try again")
        }
        // uid <n> selects, revuid revokes, y confirms, 4 = "User ID is no
        // longer valid" reason code, empty description, y final confirm,
        // save persists. The reason number tracks RFC 4880 §5.2.3.23 too —
        // 4 maps to "user id no longer valid" in gpg's revuid prompt.
        try await editKey(fingerprint, commands: "uid \(gpgIndex)\nrevuid\ny\n4\n\ny\nsave\n")
    }

    /// 1-based `--edit-key` index of `userID` on the key `fingerprint`, counting
    /// `uid` and `uat` records in listing order like gpg does; nil when the UID
    /// is absent or appears more than once.
    static func editKeyUIDIndex(in colonListing: String, fingerprint: String, userID: String) -> Int? {
        var inKey = false, awaitingFpr = false, position = 0
        var matches: [Int] = []
        for line in colonListing.split(separator: "\n") {
            let fields = line.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            switch fields.first {
            case "pub", "sec":
                inKey = false; awaitingFpr = true; position = 0
            case "fpr" where awaitingFpr:
                awaitingFpr = false
                inKey = fields.count > 9 && fields[9].caseInsensitiveCompare(fingerprint) == .orderedSame
            case "uid", "uat":
                guard inKey else { continue }
                position += 1
                if fields[0] == "uid", fields.count > 9, decodeColonField(fields[9]) == userID {
                    matches.append(position)
                }
            default:
                continue
            }
        }
        return matches.count == 1 ? matches[0] : nil
    }

    func _signKey(
        fingerprint: String,
        signer: String,
        exportable: Bool,
    ) async throws {
        guard Self.isValidFingerprint(fingerprint) else {
            throw GPGError.encodingError("invalid target fingerprint")
        }
        guard Self.isValidFingerprint(signer) else {
            throw GPGError.encodingError("invalid signer fingerprint")
        }
        // --quick-sign-key produces an exportable cert; --quick-lsign-key a
        // local non-exportable one. gpg-agent prompts via pinentry for the
        // signer's passphrase as usual.
        let subcommand = exportable ? "--quick-sign-key" : "--quick-lsign-key"
        let args = [
            "--batch", "--yes", "--status-fd", "2",
            "--local-user", signer,
            subcommand, fingerprint,
        ]
        _ = try await runGPG(args)
    }

    func _setOwnerTrust(_ fingerprint: String, level: Int) async throws {
        guard Self.isValidFingerprint(fingerprint) else {
            throw GPGError.encodingError("invalid fingerprint")
        }
        guard (2 ... 5).contains(level) else {
            throw GPGError.encodingError("trust level must be 2..5")
        }
        // `--import-ownertrust` reads `<fingerprint>:<level>:` lines from
        // stdin. This is the documented non-interactive path; the
        // alternative (`--edit-key trust`) is menu-driven.
        let payload = "\(fingerprint):\(level):\n"
        let args = ["--batch", "--yes", "--import-ownertrust"]
        _ = try await runGPG(args, input: Data(payload.utf8))
    }

    func _changePassphrase(_ fingerprint: String) async throws {
        guard Self.isValidFingerprint(fingerprint) else {
            throw GPGError.encodingError("invalid fingerprint")
        }
        // `passwd` triggers gpg-agent → pinentry for both the current and the
        // new passphrases. `--command-fd` only carries the menu commands; the
        // passphrases themselves never traverse the helper.
        let commands = "passwd\nsave\n"
        let args = [
            "--no-tty",
            "--command-fd", "0", "--status-fd", "2",
            "--edit-key", fingerprint,
        ]
        _ = try await runGPG(args, input: Data(commands.utf8))
    }

    func _setExpiry(_ fingerprint: String, expiryDays: Int) async throws {
        guard Self.isValidFingerprint(fingerprint) else {
            throw GPGError.encodingError("invalid fingerprint")
        }
        guard (0 ... 36500).contains(expiryDays) else {
            throw GPGError.encodingError("expiryDays must be 0..36500")
        }
        let expireArg = expiryDays == 0 ? "0" : "\(expiryDays)d"
        let commands = "expire\n\(expireArg)\nsave\n"
        let args = [
            "--no-tty",
            "--command-fd", "0", "--status-fd", "2",
            "--edit-key", fingerprint,
        ]
        _ = try await runGPG(args, input: Data(commands.utf8))
    }

    func _revokePrimaryKey(
        _ fingerprint: String,
        reasonCode: Int,
        description: String?,
    ) async throws -> Data {
        guard Self.isValidFingerprint(fingerprint) else {
            throw GPGError.encodingError("invalid fingerprint")
        }
        guard (0 ... 3).contains(reasonCode) else {
            throw GPGError.encodingError("reasonCode must be 0..3")
        }
        let trimmedDescription = description?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let trimmedDescription, !trimmedDescription.isEmpty {
            guard trimmedDescription.count <= 200, Self.isValidUserIDComponent(trimmedDescription) else {
                throw GPGError.encodingError("invalid description")
            }
        }
        // gpg --gen-revoke prompts via --command-fd:
        //   y           → confirm "Create a revocation certificate for this key?"
        //   <code>      → reason code (0..3)
        //   <desc>      → description (optional single line)
        //   <empty>     → terminate description
        //   y           → confirm "Is this okay?"
        //
        // The description line is emitted only when there is one. An empty
        // description is already terminated by the blank line below, so
        // unconditionally writing `descLine` sent *two* blanks: gpg consumed
        // the second as the answer to "Is this okay?", then re-asked for the
        // reason code and died on EOF, leaving the key unrevoked.
        let descriptionLine = trimmedDescription.map { $0.isEmpty ? "" : "\($0)\n" } ?? ""
        let commands = "y\n\(reasonCode)\n\(descriptionLine)\ny\n"
        // `--no-tty` is load-bearing inside the helper: see the
        // matching comment in GPGHelper+Backup.swift. Without it gpg
        // tries to write its menu prompts to /dev/tty even when fed
        // via --command-fd.
        let args = [
            "--no-tty",
            "--armor", "--command-fd", "0", "--status-fd", "2",
            "--gen-revoke", fingerprint,
        ]
        let cert = try await runGPG(args, input: Data(commands.utf8))

        // Importing the freshly-generated cert flips the local key's revoke
        // state. We return the armored cert so the UI can also offer to save
        // it to disk for offline backup.
        let importArgs = ["--batch", "--yes", "--import"]
        _ = try await runGPG(importArgs, input: cert)
        return cert
    }

    static func isValidUserIDComponent(_ value: String) -> Bool {
        for scalar in value.unicodeScalars {
            if scalar.value < 0x20 || scalar.value == 0x7F {
                return false
            }
            if scalar == "<" || scalar == ">" || scalar == "(" || scalar == ")" {
                return false
            }
        }
        return true
    }

    static func isValidEmail(_ value: String) -> Bool {
        guard (5 ... 254).contains(value.count),
              value.firstMatch(of: #/^[^\s<>()@]+@[^\s<>()@]+\.[^\s<>()@]+$/#) != nil
        else {
            return false
        }
        return true
    }

    /// Parses the new key's fingerprint from gpg's `KEY_CREATED` status line.
    /// Format: `[GNUPG:] KEY_CREATED <type> <fingerprint> [handle]`.
    /// Type is `B` (both primary+sub), `P` (primary only), or `S` (sub).
    static func parseKeyCreatedFingerprint(from statusText: String) -> String? {
        for (keyword, args) in statusRecords(statusText) where keyword == "KEY_CREATED" {
            if args.count > 1, isValidFingerprint(args[1]) {
                return args[1]
            }
        }
        return nil
    }

    func _publicKeyExists(email: String) async throws -> (Bool, String?) {
        guard Self.isValidEmail(email) else {
            throw GPGError.encodingError("invalid email")
        }
        let args = ["--list-keys", "--with-colons", "--", email]
        do {
            let output = try await runGPG(args)
            let text = GPGHelper.gpgText(output)
            let keys = parseColonKeyListing(text)
            // gpg `--list-keys <email>` matches UID SUBSTRINGS, so a query for
            // "bob@x.com" also matches a key whose UID is "bob@x.com.evil". Pick
            // only a key that carries an EXACT (case-insensitive) live UID
            // address — otherwise we would silently encrypt to an attacker's
            // look-alike key. `GPGKeyInfo.emails` is already lowercased and
            // skips revoked UIDs. Revoked / expired / disabled keys and keys
            // that cannot encrypt are not candidates at all: gpg would refuse
            // them, and listing order must not decide which key wins.
            let target = email.lowercased()
            let candidates = keys.filter { $0.isUsable && $0.canEncrypt && $0.emails.contains(target) }
            switch candidates.count {
            case 0:
                return (false, nil)
            case 1:
                return (true, candidates[0].fingerprint)
            default:
                // Several usable keys claim this address. Take one only if
                // exactly one has a fully/ultimately valid UID for it (the
                // user signed or owns it); never pick by position.
                let trusted = candidates.filter {
                    !Set($0.uidValidity(forEmail: target)).isDisjoint(with: ["f", "u"])
                }
                guard trusted.count == 1 else {
                    throw GPGError.ambiguousRecipient(email)
                }
                return (true, trusted[0].fingerprint)
            }
        } catch GPGError.processError {
            return (false, nil)
        }
    }

    // MARK: – Pinentry installer

    /// Stable path the shim script lives at. gpg-agent.conf points here
    /// so app moves don't break the reference.
    static var pinentryShimPath: String {
        let home = NSHomeDirectory()
        return "\(home)/Library/Application Support/Alp/pinentry"
    }

    static var gpgAgentConfPath: String {
        "\(NSHomeDirectory())/.gnupg/gpg-agent.conf"
    }

    /// Reads the current `pinentry-program` line from gpg-agent.conf.
    /// Returns nil when the file or directive is missing.
    func _readPinentryProgram() -> String? {
        guard let text = try? String(contentsOfFile: Self.gpgAgentConfPath, encoding: .utf8) else {
            return nil
        }
        for line in text.components(separatedBy: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("pinentry-program") {
                let parts = trimmed.split(separator: " ", maxSplits: 1)
                if parts.count == 2 {
                    return String(parts[1]).trimmingCharacters(in: .whitespaces)
                }
            }
        }
        return nil
    }

    /// True when `pinentry-program` points at our shim AND the shim's target
    /// still exists (Alp.app may have moved since install).
    func _isAlpPinentryConfigured() -> Bool {
        _readPinentryProgram() == Self.pinentryShimPath && Self.shimTargetIsExecutable()
    }

    /// Rewrites our shim when gpg-agent.conf points at it but it is outdated or
    /// its target is gone. Best effort: a failure leaves the health check to
    /// flag pinentry as unconfigured.
    func repairConfiguredPinentryShim() async {
        guard _readPinentryProgram() == Self.pinentryShimPath, !Self.shimTargetIsExecutable() else { return }
        do {
            try await _installAlpPinentry(appBundlePath: Self.embeddingAppBundlePath())
            log.info("Rewrote outdated pinentry shim")
        } catch {
            log.error("Could not rewrite outdated pinentry shim")
        }
    }

    /// Whether the binary the shim execs (its `PINENTRY="…"` line) is present.
    static func shimTargetIsExecutable(shim: String = pinentryShimPath) -> Bool {
        guard let text = try? String(contentsOfFile: shim, encoding: .utf8),
              let line = text.split(separator: "\n").first(where: { $0.hasPrefix("PINENTRY=\"") })
        else { return false }
        let target = line.dropFirst("PINENTRY=\"".count).dropLast()
        return FileManager.default.isExecutableFile(atPath: String(target))
    }

    /// Marker under which the user's own `pinentry-program` line is kept in
    /// gpg-agent.conf while ours is active, so uninstall can put it back.
    private static let previousPinentryMarker = "# alp-previous-pinentry: "

    /// Path of the Alp.app this helper is embedded in, derived from the
    /// helper's own location (`Alp.app/Contents/MacOS/AlpHelper`) — never from
    /// anything a caller sends. Nil when the helper is not running from inside
    /// an app bundle.
    static func embeddingAppBundlePath(helperExecutable: URL? = Bundle.main.executableURL) -> String? {
        guard let helperExecutable else { return nil }
        let app = helperExecutable.resolvingSymlinksInPath()
            .deletingLastPathComponent() // MacOS
            .deletingLastPathComponent() // Contents
            .deletingLastPathComponent() // Alp.app
        return isValidBundlePathForShim(app.path) ? app.path : nil
    }

    /// True when `url` is a code-signed binary satisfying `requirement`.
    static func isSigned(_ url: URL, requirement: String) -> Bool {
        var code: SecStaticCode?
        var req: SecRequirement?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess, let req
        else { return false }
        return SecStaticCodeCheckValidity(code, [], req) == errSecSuccess
    }

    /// Writes the shim script (POSIX shell), edits gpg-agent.conf, and restarts
    /// gpg-agent. The shim execs `<bundle>/Contents/Helpers/AlpPinentry`, and
    /// every passphrase flows through that binary, so it is refused unless it
    /// sits inside the app bundle and carries our team's signature. There is
    /// deliberately no search for the app elsewhere: if Alp.app moves, the shim
    /// fails and the app's pinentry health check prompts a reinstall.
    func _installAlpPinentry(appBundlePath: String?) async throws {
        guard let appBundlePath, Self.isValidBundlePathForShim(appBundlePath) else {
            throw GPGError.encodingError("helper is not running from inside Alp.app")
        }
        let appURL = URL(fileURLWithPath: appBundlePath).resolvingSymlinksInPath()
        let pinentry = appURL.appendingPathComponent("Contents/Helpers/AlpPinentry").resolvingSymlinksInPath()
        guard Self.isValidBundlePathForShim(appURL.path),
              pinentry.path.hasPrefix(appURL.path + "/"),
              Self.isValidAbsolutePath(pinentry.path), !pinentry.path.contains(where: { "\"$\\`'".contains($0) }),
              FileManager.default.isExecutableFile(atPath: pinentry.path),
              Self.isSigned(pinentry, requirement: BuildConfig.pinentryRequirement)
        else {
            throw GPGError.encodingError("bundled AlpPinentry failed its code-signature check")
        }
        // The shim re-checks the signature on every launch: the binary could
        // be swapped after install.
        let shimContent = """
        #!/bin/sh
        # Alp Pinentry shim. gpg-agent invokes this and every passphrase flows
        # through the program it execs, so it is verified on each launch.
        PINENTRY="\(pinentry.path)"
        /usr/bin/codesign --verify -R='\(BuildConfig.pinentryRequirement)' "$PINENTRY" 2>/dev/null || {
            # GPG_ERR_ASS_GENERAL, not the "cancelled" code: this is no user cancel.
            echo "AlpPinentry failed its code-signature check; reinstall Alp Pinentry in Alp settings" >&2
            echo "ERR 83886337 AlpPinentry failed its code-signature check"
            exit 1
        }
        exec "$PINENTRY" "$@"
        """
        let shimPath = Self.pinentryShimPath
        let shimDir = (shimPath as NSString).deletingLastPathComponent
        try FileManager.default.createDirectory(
            atPath: shimDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700],
        )
        try shimContent.write(toFile: shimPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o755], ofItemAtPath: shimPath,
        )
        try Self.upsertPinentryProgram(shimPath)
        try await restartGpgAgent()
    }

    /// Put the user's previous `pinentry-program` line back (or drop ours when
    /// there was none) and restart gpg-agent. Leaves the shim file in place
    /// for re-enable.
    func _uninstallAlpPinentry() async throws {
        try Self.removePinentryProgram()
        try await restartGpgAgent()
    }

    /// Points `pinentry-program` at `path` in gpg-agent.conf, creating the file
    /// if needed. A different existing directive is kept as a marker comment
    /// rather than overwritten.
    static func upsertPinentryProgram(_ path: String, conf: String = gpgAgentConfPath) throws {
        let confDir = (conf as NSString).deletingLastPathComponent
        try FileManager.default.createDirectory(
            atPath: confDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700],
        )
        let existing = (try? String(contentsOfFile: conf, encoding: .utf8)) ?? ""
        var lines = existing.components(separatedBy: "\n")
        let ours = "pinentry-program \(path)"
        if let index = lines
            .firstIndex(where: { $0.trimmingCharacters(in: .whitespaces).hasPrefix("pinentry-program") })
        {
            let current = lines[index].trimmingCharacters(in: .whitespaces)
            // Only stash a genuinely different program, and never overwrite a
            // marker from an earlier install.
            let alreadyStashed = lines.contains { $0.hasPrefix(previousPinentryMarker) }
            if current != ours, !alreadyStashed {
                lines.insert(previousPinentryMarker + current.dropFirst("pinentry-program".count)
                    .trimmingCharacters(in: .whitespaces), at: index)
                lines[index + 1] = ours
            } else {
                lines[index] = ours
            }
        } else {
            // Drop trailing blank line, then append + restore one.
            while lines.last == "" {
                lines.removeLast()
            }
            lines.append(ours)
            lines.append("")
        }
        try lines.joined(separator: "\n").write(
            toFile: conf, atomically: true, encoding: .utf8,
        )
    }

    static func removePinentryProgram(conf: String = gpgAgentConfPath) throws {
        guard let existing = try? String(contentsOfFile: conf, encoding: .utf8) else {
            return
        }
        var lines: [String] = []
        for line in existing.components(separatedBy: "\n") {
            if line.hasPrefix(previousPinentryMarker) {
                let previous = line.dropFirst(previousPinentryMarker.count).trimmingCharacters(in: .whitespaces)
                if !previous.isEmpty {
                    lines.append("pinentry-program \(previous)")
                }
            } else if !line.trimmingCharacters(in: .whitespaces).hasPrefix("pinentry-program") {
                lines.append(line)
            }
        }
        try lines.joined(separator: "\n").write(
            toFile: conf, atomically: true, encoding: .utf8,
        )
    }

    /// `gpgconf` ships next to `gpg`; resolving it from PATH could pick up an
    /// unrelated binary.
    private var gpgconfPath: String {
        URL(fileURLWithPath: gpgPath).deletingLastPathComponent().appendingPathComponent("gpgconf").path
    }

    private func restartGpgAgent() async throws {
        // `gpgconf --kill gpg-agent` is the documented way to force a
        // reload of gpg-agent.conf. The next gpg invocation respawns it.
        guard !gpgPath.isEmpty else { return }
        // We don't check exit status — gpgconf returns non-zero when
        // gpg-agent isn't running, which is fine: the next gpg call
        // will spawn a fresh one with the new conf.
        _ = try await Self.execute(path: gpgconfPath, args: ["--kill", "gpg-agent"], input: nil, timeout: 30)
    }

    // MARK: – Health check

    func _checkHealth() async -> GPGHealthStatus {
        var status = GPGHealthStatus()

        // 1. GPG binary
        let path = gpgPath
        let found = !path.isEmpty && FileManager.default.isExecutableFile(atPath: path)
        status.gpgPath = found ? path : nil

        // 2. Version
        if found, let versionData = try? await runGPGRaw(["--version"]).stdout,
           let versionText = String(data: versionData, encoding: .utf8)
        {
            // First line: "gpg (GnuPG) 2.4.7"
            if let firstLine = versionText.components(separatedBy: "\n").first,
               let match = firstLine.range(of: #"\d+\.\d+(\.\d+)?"#, options: .regularExpression)
            {
                let ver = String(firstLine[match])
                status.gpgVersion = ver
                status.versionSufficient = compareVersion(ver, isAtLeast: "2.2.14")
                status.rfc9580Ready = compareVersion(ver, isAtLeast: "2.4.5")
            }
        }

        // sanitizedEnvironment() deliberately drops GNUPGHOME, so gpg always
        // resolves its home to ~/.gnupg. Mirror that here — reading the current
        // process's GNUPGHOME would report success against a different keyring
        // than gpg actually uses.
        let gnupgHome = NSHomeDirectory() + "/.gnupg"

        // 3. gpg-agent
        if found {
            let agentCheck = try? await Self.execute(
                path: gpgconfPath,
                args: ["--check-programs"],
                input: nil,
                timeout: 30,
            )
            if let data = agentCheck?.stdout, let text = String(data: data, encoding: .utf8) {
                status.agentRunning = text.contains("gpg-agent") && !text.contains(":0:")
            }
            // Fallback: just check the socket exists
            if !status.agentRunning {
                let socketPath = gnupgHome + "/S.gpg-agent"
                status.agentRunning = FileManager.default.fileExists(atPath: socketPath)
            }
        }

        // 4. pinentry-mac
        let agentConf = gnupgHome + "/gpg-agent.conf"
        if let confText = try? String(contentsOfFile: agentConf, encoding: .utf8) {
            for line in confText.components(separatedBy: "\n") {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.hasPrefix("pinentry-program") {
                    // Split once on the first space (same as _readPinentryProgram)
                    // so a path containing spaces isn't truncated. Alp's own shim
                    // lives under "Application Support"; the old
                    // components(separatedBy:)[1] parse cut it at the space and
                    // falsely reported pinentry as unconfigured.
                    let parts = trimmed.split(separator: " ", maxSplits: 1)
                    if parts.count == 2 {
                        let path = String(parts[1]).trimmingCharacters(in: .whitespaces)
                        status.pinentryPath = path
                        // Accept any executable pinentry (pinentry-mac, Alp's shim, …).
                        // For Alp's shim, also require its target: a moved
                        // Alp.app leaves a shim that fails at prompt time.
                        status.pinentryConfigured = FileManager.default.isExecutableFile(atPath: path)
                            && (path != Self.pinentryShimPath || Self.shimTargetIsExecutable())
                    }
                }
            }
        }

        // 5. Secret keys
        if found, let keys = try? await _listSecretKeys() {
            status.hasSecretKeys = !keys.isEmpty
            status.secretKeyCount = keys.count
        }

        // 6. TOFU trust model support
        if found {
            // gpg --with-colons --trust-model tofu+pgp --list-keys returns 0 if supported
            let tofuResult = try? await runGPGRaw([
                "--batch",
                "--trust-model",
                "tofu+pgp",
                "--list-keys",
                "--with-colons",
            ])
            status.tofuSupported = tofuResult?.exitCode == 0
        }

        return status
    }

    /// Simple semver comparison: "2.4.7" isAtLeast "2.2.14" → true
    func compareVersion(_ version: String, isAtLeast minimum: String) -> Bool {
        let v = version.split(separator: ".").compactMap { Int($0) }
        let m = minimum.split(separator: ".").compactMap { Int($0) }
        for i in 0 ..< max(v.count, m.count) {
            let a = i < v.count ? v[i] : 0
            let b = i < m.count ? m[i] : 0
            if a > b {
                return true
            }
            if a < b {
                return false
            }
        }
        return true // equal
    }

    /// Returns the gpg version string ("2.4.7") by parsing `gpg --version`.
    /// Used by key generation to refuse Ed25519 creation on gpg < 2.4, and
    /// by backup to decide whether to use AEAD.
    func gpgVersion() async throws -> String {
        let (stdout, _, _) = try await runGPGRaw(["--version"])
        guard let text = String(data: stdout, encoding: .utf8),
              let firstLine = text.components(separatedBy: "\n").first,
              let match = firstLine.range(of: #"\d+\.\d+(\.\d+)?"#, options: .regularExpression)
        else {
            throw GPGError.gpgNotFound
        }
        return String(firstLine[match])
    }

    // MARK: – Helpers

    /// Exit 0 alone is not proof of decryption: gpg also exits 0 for input that
    /// was merely signed, or whose integrity check it only warned about.
    /// `DECRYPTION_OKAY` is the status gpg prints once the (MDC/AEAD-checked)
    /// message decrypted cleanly.
    static func requireDecryptionOkay(_ statusText: String) throws {
        guard statusRecords(statusText).contains(where: { $0.keyword == "DECRYPTION_OKAY" }) else {
            throw GPGError.decryptionFailed("gpg did not confirm a successful decryption")
        }
    }

    /// Run gpg and capture stdout (plaintext) while parsing status-fd on stderr (signer info).
    func runGPGWithStatus(
        _ args: [String], input: Data? = nil,
    ) async throws -> (Data, String?, String?) {
        let (stdout, stderr, exitCode) = try await runGPGRaw(args, input: input)
        let stderrText = GPGHelper.gpgText(stderr)

        guard exitCode == 0 else {
            if let keyIDs = Self.cancelledKeyIDs(stderrText) { throw GPGError.cancelled(keyIDs: keyIDs) }
            throw GPGError.processError(exitCode: exitCode, stderr: stderrText)
        }
        try Self.requireDecryptionOkay(stderrText)

        // Only surface a signer for a fully-valid (GOODSIG) inner signature.
        // A decrypted-but-signed message whose signature is from a revoked or
        // expired key must not present that signer as authenticated.
        let verdict = signatureVerdict(from: stderrText)
        return (
            stdout,
            verdict.isValid ? verdict.fingerprint : nil,
            verdict.isValid ? Self.shownSignerName(verdict.displayName, stderrText) : nil,
        )
    }

    // Pure parsers (signatureVerdict / parseColonKeyListing / formatAlgorithm)
    // live in GPGHelper+Parsing.swift.

    // MARK: – nonisolated XPC bridge methods

    nonisolated func encrypt(
        data: Data,
        recipientFingerprints: [String],
        hiddenRecipientFingerprints: [String],
        signingFingerprint: String?,
        reply: @escaping @Sendable (Data?, NSError?) -> Void,
    ) {
        guard data.count <= Self.maxPayloadSize else {
            reply(nil, GPGError.encodingError("payload too large").asNSError); return
        }
        guard recipientFingerprints.count + hiddenRecipientFingerprints.count <= Self.maxRecipients else {
            reply(nil, GPGError.encodingError("too many recipients").asNSError); return
        }
        Task {
            do {
                let result = try await self._encrypt(
                    data, recipientFingerprints, signingFingerprint, hidden: hiddenRecipientFingerprints,
                )
                reply(result, nil)
            } catch let e as GPGError {
                reply(nil, e.asNSError)
            } catch {
                reply(nil, error as NSError)
            }
        }
    }

    nonisolated func decrypt(
        data: Data,
        reply: @escaping @Sendable (Data?, String?, String?, NSError?) -> Void,
    ) {
        guard data.count <= Self.maxPayloadSize else {
            reply(nil, nil, nil, GPGError.encodingError("payload too large").asNSError); return
        }
        Task {
            do {
                let (plain, signer, signerName) = try await self._decrypt(data)
                reply(plain, signer, signerName, nil)
            } catch let e as GPGError {
                reply(nil, nil, nil, e.asNSError)
            } catch {
                reply(nil, nil, nil, error as NSError)
            }
        }
    }

    nonisolated func sign(
        data: Data,
        signingFingerprint: String,
        reply: @escaping @Sendable (Data?, String?, NSError?) -> Void,
    ) {
        guard data.count <= Self.maxPayloadSize else {
            reply(nil, nil, GPGError.encodingError("payload too large").asNSError); return
        }
        Task {
            do {
                let (sig, micalg) = try await self._sign(data, signer: signingFingerprint)
                reply(sig, micalg, nil)
            } catch let e as GPGError {
                reply(nil, nil, e.asNSError)
            } catch {
                reply(nil, nil, error as NSError)
            }
        }
    }

    nonisolated func verify(
        data: Data,
        signatureData: Data?,
        reply: @escaping @Sendable (Bool, String?, String?, NSError?) -> Void,
    ) {
        guard data.count <= Self.maxPayloadSize, (signatureData?.count ?? 0) <= Self.maxSignatureSize else {
            reply(false, nil, nil, GPGError.encodingError("payload too large").asNSError); return
        }
        Task {
            do {
                let (valid, signer, signerName) = try await self._verify(data, signature: signatureData)
                reply(valid, signer, signerName, nil)
            } catch let e as GPGError {
                reply(false, nil, nil, e.asNSError)
            } catch {
                reply(false, nil, nil, error as NSError)
            }
        }
    }

    nonisolated func listSecretKeys(reply: @escaping @Sendable ([Data]?, NSError?) -> Void) {
        Task {
            do {
                let keys = try await self._listSecretKeys()
                let encoded = try keys.map { try JSONEncoder().encode($0) }
                reply(encoded, nil)
            } catch let e as GPGError {
                reply(nil, e.asNSError)
            } catch {
                reply(nil, error as NSError)
            }
        }
    }

    nonisolated func listAllKeys(reply: @escaping @Sendable ([Data]?, NSError?) -> Void) {
        Task {
            do {
                let keys = try await self._listAllKeys()
                let encoded = try keys.map { try JSONEncoder().encode($0) }
                reply(encoded, nil)
            } catch let e as GPGError {
                reply(nil, e.asNSError)
            } catch {
                reply(nil, error as NSError)
            }
        }
    }

    nonisolated func previewKey(
        armoredKey: Data,
        reply: @escaping @Sendable ([Data]?, NSError?) -> Void,
    ) {
        guard armoredKey.count <= Self.maxPayloadSize else {
            reply(nil, GPGError.encodingError("payload too large").asNSError); return
        }
        Task {
            do {
                let keys = try await self._previewKey(armoredKey)
                let encoded = try keys.map { try JSONEncoder().encode($0) }
                reply(encoded, nil)
            } catch let e as GPGError {
                reply(nil, e.asNSError)
            } catch {
                reply(nil, error as NSError)
            }
        }
    }

    nonisolated func importKey(
        armoredKey: Data,
        reply: @escaping @Sendable (Data?, NSError?) -> Void,
    ) {
        guard armoredKey.count <= Self.maxPayloadSize else {
            reply(nil, GPGError.encodingError("payload too large").asNSError); return
        }
        Task {
            do {
                let result = try await self._importKey(armoredKey)
                let encoded = try JSONEncoder().encode(result)
                reply(encoded, nil)
            } catch let e as GPGError {
                reply(nil, e.asNSError)
            } catch {
                reply(nil, error as NSError)
            }
        }
    }

    nonisolated func publicKeyExists(
        email: String,
        reply: @escaping @Sendable (Bool, String?, NSError?) -> Void,
    ) {
        guard email.count <= 254 else {
            reply(false, nil, GPGError.encodingError("email too long").asNSError); return
        }
        Task {
            do {
                let (found, fp) = try await self._publicKeyExists(email: email)
                reply(found, fp, nil)
            } catch let e as GPGError {
                reply(false, nil, e.asNSError)
            } catch {
                reply(false, nil, error as NSError)
            }
        }
    }

    nonisolated func checkHealth(reply: @escaping @Sendable (Data?, NSError?) -> Void) {
        Task {
            let status = await self._checkHealth()
            do {
                let data = try JSONEncoder().encode(status)
                reply(data, nil)
            } catch {
                reply(nil, error as NSError)
            }
        }
    }

    nonisolated func pinentryConfigStatus(
        reply: @escaping @Sendable (String?, Bool, NSError?) -> Void,
    ) {
        Task {
            let path = await self._readPinentryProgram()
            let isAlp = await self._isAlpPinentryConfigured()
            reply(path, isAlp, nil)
        }
    }

    nonisolated func installAlpPinentry(reply: @escaping @Sendable (NSError?) -> Void) {
        Task {
            do {
                try await self._installAlpPinentry(appBundlePath: Self.embeddingAppBundlePath())
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func uninstallAlpPinentry(reply: @escaping @Sendable (NSError?) -> Void) {
        Task {
            do {
                try await self._uninstallAlpPinentry()
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func exportPublicKey(
        fingerprint: String,
        reply: @escaping @Sendable (Data?, NSError?) -> Void,
    ) {
        Task {
            do {
                let armored = try await self._exportPublicKey(fingerprint)
                reply(armored, nil)
            } catch let e as GPGError {
                reply(nil, e.asNSError)
            } catch {
                reply(nil, error as NSError)
            }
        }
    }

    nonisolated func exportSecretKey(
        fingerprint: String,
        reply: @escaping @Sendable (Data?, NSError?) -> Void,
    ) {
        Task {
            do {
                let armored = try await self._exportSecretKey(fingerprint)
                reply(armored, nil)
            } catch let e as GPGError {
                reply(nil, e.asNSError)
            } catch {
                reply(nil, error as NSError)
            }
        }
    }

    nonisolated func deletePublicKey(
        fingerprint: String,
        reply: @escaping @Sendable (NSError?) -> Void,
    ) {
        Task {
            do {
                try await self._deletePublicKey(fingerprint)
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func deleteSecretKey(
        fingerprint: String,
        reply: @escaping @Sendable (NSError?) -> Void,
    ) {
        Task {
            do {
                try await self._deleteSecretKey(fingerprint)
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func generatePrimaryKey(
        name: String,
        email: String,
        comment: String?,
        expiryDays: Int,
        reply: @escaping @Sendable (String?, NSError?) -> Void,
    ) {
        Task {
            do {
                let fp = try await self._generatePrimaryKey(
                    name: name,
                    email: email,
                    comment: comment,
                    expiryDays: expiryDays,
                )
                reply(fp, nil)
            } catch let e as GPGError {
                reply(nil, e.asNSError)
            } catch {
                reply(nil, error as NSError)
            }
        }
    }

    nonisolated func addSubkey(
        fingerprint: String,
        algoTag: String,
        expiryDays: Int,
        reply: @escaping @Sendable (NSError?) -> Void,
    ) {
        Task {
            do {
                try await self._addSubkey(
                    fingerprint: fingerprint,
                    algoTag: algoTag,
                    expiryDays: expiryDays,
                )
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func revokeSubkey(
        fingerprint: String,
        subkeyFingerprint: String,
        reasonCode: Int,
        reply: @escaping @Sendable (NSError?) -> Void,
    ) {
        Task {
            do {
                try await self._revokeSubkey(
                    fingerprint,
                    subkeyFingerprint: subkeyFingerprint,
                    reasonCode: reasonCode,
                )
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func deleteSubkey(
        fingerprint: String,
        subkeyFingerprint: String,
        reply: @escaping @Sendable (NSError?) -> Void,
    ) {
        Task {
            do {
                try await self._deleteSubkey(fingerprint, subkeyFingerprint: subkeyFingerprint)
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func deleteSubkeys(
        fingerprint: String,
        subkeyFingerprints: [String],
        reply: @escaping @Sendable (NSError?) -> Void,
    ) {
        Task {
            do {
                try await self._deleteSubkeys(fingerprint, subkeyFingerprints: subkeyFingerprints)
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func addUserID(
        fingerprint: String,
        name: String,
        email: String,
        comment: String?,
        reply: @escaping @Sendable (NSError?) -> Void,
    ) {
        Task {
            do {
                try await self._addUserID(
                    fingerprint: fingerprint,
                    name: name,
                    email: email,
                    comment: comment,
                )
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func revokeUserID(
        fingerprint: String,
        expectedUserID: String,
        reply: @escaping @Sendable (NSError?) -> Void,
    ) {
        Task {
            do {
                try await self._revokeUserID(fingerprint, expectedUserID: expectedUserID)
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func signKey(
        fingerprint: String,
        signerFingerprint: String,
        exportable: Bool,
        reply: @escaping @Sendable (NSError?) -> Void,
    ) {
        Task {
            do {
                try await self._signKey(
                    fingerprint: fingerprint,
                    signer: signerFingerprint,
                    exportable: exportable,
                )
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func setOwnerTrust(
        fingerprint: String,
        level: Int,
        reply: @escaping @Sendable (NSError?) -> Void,
    ) {
        Task {
            do {
                try await self._setOwnerTrust(fingerprint, level: level)
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func changePassphrase(
        fingerprint: String,
        reply: @escaping @Sendable (NSError?) -> Void,
    ) {
        Task {
            do {
                try await self._changePassphrase(fingerprint)
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func setExpiry(
        fingerprint: String,
        expiryDays: Int,
        reply: @escaping @Sendable (NSError?) -> Void,
    ) {
        Task {
            do {
                try await self._setExpiry(fingerprint, expiryDays: expiryDays)
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func revokePrimaryKey(
        fingerprint: String,
        reasonCode: Int,
        description: String?,
        reply: @escaping @Sendable (Data?, NSError?) -> Void,
    ) {
        Task {
            do {
                let cert = try await self._revokePrimaryKey(
                    fingerprint,
                    reasonCode: reasonCode,
                    description: description,
                )
                reply(cert, nil)
            } catch let e as GPGError {
                reply(nil, e.asNSError)
            } catch {
                reply(nil, error as NSError)
            }
        }
    }

    nonisolated func generateRevocationCertificate(
        fingerprint: String,
        reply: @escaping @Sendable (Data?, NSError?) -> Void,
    ) {
        Task {
            do {
                let cert = try await self._generateRevocationCert(fingerprint: fingerprint)
                reply(cert, nil)
            } catch let e as GPGError {
                reply(nil, e.asNSError)
            } catch {
                reply(nil, error as NSError)
            }
        }
    }
}

#if DEBUG
    extension GPGHelper {
        /// Test-only hook into the colon listing parser. Kept inside `#if DEBUG`
        /// so it does not ship in Release builds.
        func testParseColonKeyListing(_ text: String) -> [GPGKeyInfo] {
            parseColonKeyListing(text)
        }

        /// Test-only hook into the signature status parser.
        func testSignatureVerdict(_ statusText: String) -> (isValid: Bool, fingerprint: String?, displayName: String?) {
            signatureVerdict(from: statusText)
        }

        /// Test-only hook into the colon-field escape decoder.
        static func testDecodeColonField(_ field: String) -> String {
            decodeColonField(field)
        }
    }
#endif
