import Foundation

/// File-level gpg operations (encrypt / decrypt / sign / verify against a
/// path instead of an in-memory `Data`). Lives in its own file so the
/// main `GPGHelper.swift` stays under SwiftLint's file_length limit. All
/// methods stream gpg via `--output <path>` so the XPC payload stays
/// constant regardless of file size.
extension GPGHelper {
    /// Decrypt a file on disk. Streams through gpg via `--output <out>`
    /// and a trailing `<in>` argument, so memory use is independent of
    /// file size. Returns the signer info parsed from `--status-fd 2`
    /// (nil when the ciphertext was unsigned).
    /// Output cap for file decrypt: large enough for any real file (64× the
    /// ciphertext, at least 1 GiB) but stops a compression bomb from filling
    /// the disk.
    static func maxFileDecryptOutput(inputPath: String) -> UInt64 {
        let inputSize = (try? FileManager.default.attributesOfItem(atPath: inputPath)[.size] as? UInt64) ?? 0
        let (scaled, overflow) = inputSize.multipliedReportingOverflow(by: 64)
        return max(1 << 30, overflow ? .max : scaled)
    }

    func _decryptFile(
        inputPath: String,
        outputPath: String,
    ) async throws -> (String?, String?, badSignature: Bool) {
        try Self.validateFileOpPaths(inputPath: inputPath, outputPath: outputPath, requireInputExists: true)
        // Decrypt into a fresh sibling file and rename it over the target only
        // after DECRYPTION_OKAY: a cancelled/failed decrypt must neither leave
        // partial plaintext behind nor delete a file the user chose to replace.
        let tmpPath = (outputPath as NSString).deletingLastPathComponent
            + "/.alp-decrypt-\(UUID().uuidString)"
        let args = [
            "--yes", "--status-fd", "2",
            "--decrypt",
            "--max-output", String(Self.maxFileDecryptOutput(inputPath: inputPath)),
            "--output", tmpPath,
            "--", inputPath,
        ]
        let (_, stderr, exitCode) = try await runGPGRaw(args)
        let statusText = GPGHelper.gpgText(stderr)
        do {
            guard exitCode == 0 || Self.onlySignatureFailed(statusText) else {
                throw GPGError.processError(exitCode: exitCode, stderr: statusText)
            }
            try Self.requireDecryptionOkay(statusText)
            // Decrypted plaintext is for the user alone, whatever the umask said.
            guard chmod(tmpPath, 0o600) == 0, rename(tmpPath, outputPath) == 0 else {
                throw GPGError.decryptionFailed("could not write \((outputPath as NSString).lastPathComponent)")
            }
        } catch {
            unlink(tmpPath)
            throw error
        }
        // Only report a signer for a fully-valid (GOODSIG) signature; a
        // revoked/expired-key signature must not surface as an authenticated
        // signer on the decrypted file.
        let verdict = signatureVerdict(from: statusText)
        return await (
            verdict.isValid ? verdict.fingerprint : nil,
            verdict.isValid ? signerLabel(verdict.displayName, verdict.fingerprint) : nil,
            !verdict.isValid && Self.carriesSignature(statusText),
        )
    }

    /// Verify a signature on disk. When `signaturePath` is nil, gpg is
    /// asked to verify the file in isolation — that covers clearsigned
    /// documents and standalone armored signatures. When non-nil, gpg
    /// is given the signature first and the data file second, which is
    /// the standard detached-signature flow.
    func _verifyFile(
        inputPath: String,
        signaturePath: String?,
    ) async throws -> (Bool, String?, String?, String?) {
        try Self.validateFileOpPaths(inputPath: inputPath, outputPath: nil, requireInputExists: true)
        var args = ["--batch", "--verify", "--status-fd", "2"]
        if let signaturePath {
            guard Self.isValidAbsolutePath(signaturePath),
                  FileManager.default.isReadableFile(atPath: signaturePath)
            else {
                throw GPGError.encodingError("invalid signature path")
            }
            args.append(contentsOf: ["--", signaturePath, inputPath])
        } else {
            args.append(contentsOf: ["--", inputPath])
        }
        // gpg --verify exits non-zero for bad/untrusted signatures, which is
        // a valid outcome rather than a hard error. Mirror _verify(data:).
        let (_, stderr, _) = try await runGPGRaw(args)
        let statusText = GPGHelper.gpgText(stderr)
        let verdict = signatureVerdict(from: statusText)
        let trust = Self.parseTrustLevel(from: statusText)
        return (verdict.isValid, verdict.fingerprint, verdict.displayName.map(Self.displaySafe), trust)
    }

    /// In Unicode scalars, so stacked combining marks count too.
    static let maxSignerNameLength = 64

    /// The signer's name as Mail and Services show it: without control and
    /// format characters (a bidi override could reorder the line), at most
    /// `maxSignerNameLength` characters, and marked unless this user ID itself
    /// is fully or ultimately valid. Anyone can make a key with Bob's user ID,
    /// or add it to a key someone certified for another name: an uncertified
    /// one must not look like Bob's.
    static func shownSignerName(_ name: String?, uidValidity: String?) -> String? {
        guard let name else { return nil }
        return ["f", "u"].contains(uidValidity) ? displaySafe(name) : displaySafe(name) + " (unverified key)"
    }

    /// A user ID without control and format characters, cut to `maxSignerNameLength`.
    static func displaySafe(_ name: String) -> String {
        let clean = name.unicodeScalars.filter { ![.control, .format].contains($0.properties.generalCategory) }
        return clean.count > maxSignerNameLength
            ? String(String.UnicodeScalarView(clean.prefix(maxSignerNameLength - 1))) + "…"
            : String(String.UnicodeScalarView(clean))
    }

    /// Map gpg's `TRUST_*` status line to a lowercase label. Returns nil
    /// when no trust line is present (e.g. unsigned input or gpg refused
    /// to evaluate trust). The return values match `OwnerTrust`'s title
    /// vocabulary in lowercase form.
    static func parseTrustLevel(from statusText: String) -> String? {
        for (tag, _) in statusRecords(statusText) where tag.hasPrefix("TRUST_") {
            switch tag {
            case "TRUST_ULTIMATE": return "ultimate"
            case "TRUST_FULLY": return "fully"
            case "TRUST_MARGINAL": return "marginal"
            case "TRUST_NEVER": return "never"
            case "TRUST_UNDEFINED": return "undefined"
            default: return nil
            }
        }
        return nil
    }

    /// ASCII-armored detached signature for the file at `inputPath`,
    /// written to `outputPath`. Detached because that's the only useful
    /// shape for file signing — clearsign is text-only and inline sign
    /// rewrites the document.
    func _signFile(
        inputPath: String,
        outputPath: String,
        signer: String,
    ) async throws {
        guard Self.isValidFingerprint(signer) else {
            throw GPGError.encodingError("invalid signer fingerprint")
        }
        try Self.validateFileOpPaths(inputPath: inputPath, outputPath: outputPath, requireInputExists: true)
        let args = [
            "--batch", "--yes", "--armor",
            "--status-fd", "2",
            "--detach-sign", "--local-user", signer,
            "--output", outputPath,
            "--", inputPath,
        ]
        _ = try await runGPG(args)
    }

    /// Encrypt the file at `inputPath` to one or more recipient fingerprints.
    /// Binary OpenPGP output (no `--armor`) because file encryption is the
    /// one workflow where armor's 33% size penalty is rarely worth paying.
    /// Output suffix should be `.gpg` by convention; that's the caller's
    /// responsibility, not ours.
    func _encryptFile(
        inputPath: String,
        outputPath: String,
        recipients: [String],
        signer: String?,
    ) async throws {
        guard !recipients.isEmpty else {
            throw GPGError.encodingError("no recipients")
        }
        guard recipients.count <= Self.maxRecipients else {
            throw GPGError.encodingError("too many recipients")
        }
        for fp in recipients {
            guard Self.isValidFingerprint(fp) else {
                throw GPGError.encodingError("invalid recipient fingerprint")
            }
        }
        if let signer, !Self.isValidFingerprint(signer) {
            throw GPGError.encodingError("invalid signer fingerprint")
        }
        try Self.validateFileOpPaths(inputPath: inputPath, outputPath: outputPath, requireInputExists: true)
        var args = [
            "--batch", "--yes",
            "--trust-model", "tofu+pgp",
            "--encrypt",
        ]
        if let signer {
            args += ["--sign", "--local-user", signer] + Self.signDigest
        }
        for fp in recipients {
            args += ["--recipient", fp]
        }
        args += ["--output", outputPath, "--", inputPath]
        _ = try await runGPG(args)
    }

    /// Shared input/output validation for the file-ops surface.
    /// `outputPath == nil` skips the output checks for verify, which has
    /// no output file. `requireInputExists` is on for everything except
    /// future stream-from-stdin variants.
    static func validateFileOpPaths(
        inputPath: String,
        outputPath: String?,
        requireInputExists: Bool,
    ) throws {
        guard isValidAbsolutePath(inputPath) else {
            throw GPGError.encodingError("invalid input path")
        }
        if requireInputExists {
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: inputPath, isDirectory: &isDir), !isDir.boolValue else {
                throw GPGError.encodingError("input file not found")
            }
        }
        if let outputPath {
            guard isValidAbsolutePath(outputPath) else {
                throw GPGError.encodingError("invalid output path")
            }
            // Refuse to clobber the source by accident. Path strings can't be
            // trusted to tell files apart (case-insensitive APFS aliases,
            // hard links, symlinks), so compare the files themselves by
            // (st_dev, st_ino), and refuse an output that is a symlink at all
            // — gpg would write through it to wherever it points (§2.7).
            guard outputPath != inputPath else {
                throw GPGError.encodingError("input and output paths must differ")
            }
            var outLink = stat()
            if lstat(outputPath, &outLink) == 0 {
                guard (outLink.st_mode & S_IFMT) != S_IFLNK else {
                    throw GPGError.encodingError("output path is a symbolic link")
                }
                var input = stat()
                if stat(inputPath, &input) == 0, input.st_dev == outLink.st_dev, input.st_ino == outLink.st_ino {
                    throw GPGError.encodingError("input and output paths resolve to the same file")
                }
            }
            // Output parent directory must exist + be writable. We don't
            // create it: the caller picked the location via NSSavePanel.
            let parent = (outputPath as NSString).deletingLastPathComponent
            guard FileManager.default.isWritableFile(atPath: parent) else {
                throw GPGError.encodingError("output directory not writable")
            }
        }
    }

    // MARK: – nonisolated XPC bridges

    nonisolated func decryptFile(
        inputPath: String,
        outputPath: String,
        reply: @escaping @Sendable (String?, String?, NSError?) -> Void,
    ) {
        Task {
            do {
                let (signer, signerName, badSignature) = try await self._decryptFile(
                    inputPath: inputPath,
                    outputPath: outputPath,
                )
                // The file is written either way; the error only reports the signature.
                reply(signer, signerName, badSignature ? GPGError.invalidSignature.asNSError : nil)
            } catch let e as GPGError {
                reply(nil, nil, e.asNSError)
            } catch {
                reply(nil, nil, error as NSError)
            }
        }
    }

    nonisolated func verifyFile(
        inputPath: String,
        signaturePath: String?,
        reply: @escaping @Sendable (Bool, String?, String?, String?, NSError?) -> Void,
    ) {
        Task {
            do {
                let (valid, signer, signerName, trust) = try await self._verifyFile(
                    inputPath: inputPath,
                    signaturePath: signaturePath,
                )
                reply(valid, signer, signerName, trust, nil)
            } catch let e as GPGError {
                reply(false, nil, nil, nil, e.asNSError)
            } catch {
                reply(false, nil, nil, nil, error as NSError)
            }
        }
    }

    nonisolated func signFile(
        inputPath: String,
        outputPath: String,
        signingFingerprint: String,
        reply: @escaping @Sendable (NSError?) -> Void,
    ) {
        Task {
            do {
                try await self._signFile(
                    inputPath: inputPath,
                    outputPath: outputPath,
                    signer: signingFingerprint,
                )
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }

    nonisolated func encryptFile(
        inputPath: String,
        outputPath: String,
        recipientFingerprints: [String],
        signingFingerprint: String?,
        reply: @escaping @Sendable (NSError?) -> Void,
    ) {
        Task {
            do {
                try await self._encryptFile(
                    inputPath: inputPath,
                    outputPath: outputPath,
                    recipients: recipientFingerprints,
                    signer: signingFingerprint,
                )
                reply(nil)
            } catch let e as GPGError {
                reply(e.asNSError)
            } catch {
                reply(error as NSError)
            }
        }
    }
}
