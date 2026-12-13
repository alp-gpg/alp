import Foundation

/// Result of attempting to refresh a single key from keys.openpgp.org.
enum KeyserverRefreshOutcome: Equatable {
    /// Upstream returned a newer self-signature or new subkey material;
    /// the local keyring has been updated.
    case updated
    /// Upstream has the key but it matches what we already have.
    case alreadyCurrent
    /// The key is not published on the keyserver.
    case notPublished
}

/// Errors specific to the keyserver refresh path. Generic network errors
/// bubble up as the underlying URLError / NSError from the URLSession call.
enum KeyserverRefreshError: Error, Equatable {
    /// The keyserver returned a key whose primary fingerprint does not match
    /// the one we requested. Treated as a *security* failure: the local
    /// keyring is never touched in this case.
    case fingerprintMismatch(requested: String, got: String?)
    /// The fingerprint to refresh is not 40 or 64 hex characters.
    case invalidFingerprint
}

/// Network-facing seam for tests. Production uses `LiveKeyserverFetcher`
/// which wraps `KeyserverSession.shared`.
protocol KeyserverFetcher: Sendable {
    func fetch(fingerprint: String) async throws -> FetchedKey
}

enum FetchedKey {
    case notPublished
    case found(Data)
}

/// Production fetcher against https://keys.openpgp.org over the pinned session.
struct LiveKeyserverFetcher: KeyserverFetcher {
    func fetch(fingerprint: String) async throws -> FetchedKey {
        guard KeyserverRefreshService.isValidFingerprint(fingerprint) else {
            throw KeyserverRefreshError.invalidFingerprint
        }
        var components = URLComponents()
        components.scheme = "https"
        components.host = "keys.openpgp.org"
        components.percentEncodedPath = "/vks/v1/by-fingerprint/" + fingerprint
        guard let url = components.url, url.scheme == "https" else {
            throw KeyserverRefreshError.invalidFingerprint
        }
        let (data, response) = try await KeyserverSession.load(from: url, maxBytes: 1024 * 1024)
        guard let http = response as? HTTPURLResponse else { return .notPublished }
        switch http.statusCode {
        case 200: return .found(data)
        case 404: return .notPublished
        default: throw URLError(.badServerResponse)
        }
    }
}

/// Seam for the helper's preview + import calls, so tests can inject a fake
/// without spinning up real gpg. `HelperXPCClient` satisfies it directly — its
/// `previewKey`/`importKey` already have these signatures, so no wrapper.
protocol KeyPreviewImporter: Sendable {
    func previewKey(_ data: Data) async throws -> [GPGKeyInfo]
    func importKey(_ data: Data) async throws -> GPGImportResult
}

extension HelperXPCClient: KeyPreviewImporter {}

/// Orchestrates: fetch → preview verify → import.
///
/// The preview step is the security guarantee: certificate pinning prevents
/// in-transit tampering, and fingerprint-matching catches the remaining case
/// where anything upstream returns an unexpected key.
struct KeyserverRefreshService {
    let fetcher: KeyserverFetcher
    let importer: KeyPreviewImporter

    init(
        fetcher: KeyserverFetcher = LiveKeyserverFetcher(),
        importer: KeyPreviewImporter = HelperXPCClient.shared,
    ) {
        self.fetcher = fetcher
        self.importer = importer
    }

    /// 40 (v4) or 64 (v6) hex characters.
    static func isValidFingerprint(_ fingerprint: String) -> Bool {
        [40, 64].contains(fingerprint.utf8.count) && fingerprint.utf8
            .allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || (0x61 ... 0x66).contains($0 | 0x20) }
    }

    func refresh(fingerprint expected: String) async throws -> KeyserverRefreshOutcome {
        guard Self.isValidFingerprint(expected) else { throw KeyserverRefreshError.invalidFingerprint }
        let fetched = try await fetcher.fetch(fingerprint: expected)
        switch fetched {
        case .notPublished:
            return .notPublished
        case let .found(data):
            let previewed = try await importer.previewKey(data)
            // Exactly one key, and it must be the one we asked for: the blob is
            // imported whole, so any extra key in it would be imported too.
            guard previewed.count == 1, previewed[0].fingerprint.uppercased() == expected.uppercased() else {
                throw KeyserverRefreshError.fingerprintMismatch(
                    requested: expected,
                    got: previewed.first?.fingerprint,
                )
            }
            let result = try await importer.importKey(data)
            if result.updatedSignatures || result.newSubkeys || result.newUserIDs {
                return .updated
            }
            return .alreadyCurrent
        }
    }
}
