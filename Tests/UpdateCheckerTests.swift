import CryptoKit
import Foundation
import Testing

@Suite("UpdateChecker")
@MainActor
struct UpdateCheckerTests {
    /// A throwaway Ed25519 keypair + a signed manifest for the happy path.
    private func signed(_ manifest: Data) -> (sig: String, pubB64: String, otherPubB64: String) {
        let key = Curve25519.Signing.PrivateKey()
        let sig = (try? key.signature(for: manifest)) ?? Data()
        let other = Curve25519.Signing.PrivateKey()
        return (
            sig.base64EncodedString(),
            key.publicKey.rawRepresentation.base64EncodedString(),
            other.publicKey.rawRepresentation.base64EncodedString(),
        )
    }

    private let manifest = Data(#"{"version":"1.2.0","minOS":"26.0","url":"https://github.com/alp-gpg/alp/releases/download/v1.2.0/Alp-1.2.0.dmg","sha256":"abc","notes":"hi","expires":"2099-01-01T00:00:00Z"}"#
        .utf8)

    @Test
    func `valid signature verifies`() {
        let s = signed(manifest)
        #expect(UpdateChecker.verify(manifest: manifest, signatureBase64: s.sig, publicKeyBase64: s.pubB64))
    }

    @Test
    func `tampered manifest fails verification`() {
        let s = signed(manifest)
        let tampered = Data(#"{"version":"9.9.9","minOS":"26.0","url":"https://evil.com","sha256":"abc","notes":"hi"}"#
            .utf8)
        #expect(!UpdateChecker.verify(manifest: tampered, signatureBase64: s.sig, publicKeyBase64: s.pubB64))
    }

    @Test
    func `wrong key fails verification`() {
        let s = signed(manifest)
        #expect(!UpdateChecker.verify(manifest: manifest, signatureBase64: s.sig, publicKeyBase64: s.otherPubB64))
    }

    @Test
    func `truncated and garbage signatures fail`() {
        let s = signed(manifest)
        let truncated = String(s.sig.dropLast(8))
        #expect(!UpdateChecker.verify(manifest: manifest, signatureBase64: truncated, publicKeyBase64: s.pubB64))
        #expect(!UpdateChecker.verify(manifest: manifest, signatureBase64: "not base64!!", publicKeyBase64: s.pubB64))
        #expect(!UpdateChecker.verify(manifest: manifest, signatureBase64: "", publicKeyBase64: s.pubB64))
    }

    @Test
    func `version comparison incl downgrade and equality`() {
        #expect(UpdateChecker.isVersion("1.2.1", newerThan: "1.2.0"))
        #expect(UpdateChecker.isVersion("1.3.0", newerThan: "1.2.9"))
        #expect(UpdateChecker.isVersion("2.0.0", newerThan: "1.9.9"))
        #expect(UpdateChecker.isVersion("1.2.1", newerThan: "1.2"))
        #expect(!UpdateChecker.isVersion("1.2.0", newerThan: "1.2.0")) // equal → not newer
        #expect(!UpdateChecker.isVersion("1.2.0", newerThan: "1.2.1")) // downgrade
        #expect(!UpdateChecker.isVersion("1.2", newerThan: "1.2.0"))
    }

    @Test
    func `OS gate respects minimum`() {
        let os26 = OperatingSystemVersion(majorVersion: 26, minorVersion: 0, patchVersion: 0)
        let osLater = OperatingSystemVersion(majorVersion: 26, minorVersion: 2, patchVersion: 0)
        #expect(UpdateChecker.osMeets("26.0", current: os26))
        #expect(UpdateChecker.osMeets("26.0", current: osLater))
        #expect(!UpdateChecker.osMeets("26.3", current: osLater))
        #expect(!UpdateChecker.osMeets("27.0", current: osLater))
    }

    @Test
    func `decode rejects malformed JSON`() {
        #expect(UpdateChecker.decode(manifest) != nil)
        #expect(UpdateChecker.decode(Data("{not json".utf8)) == nil)
        #expect(UpdateChecker.decode(Data(#"{"version":"1.0"}"#.utf8)) == nil) // missing fields
    }

    private func checker(version: String, os: OperatingSystemVersion, pubKey: String) -> UpdateChecker {
        UpdateChecker(publicKeyBase64: pubKey, feedURL: nil, currentVersion: version, currentOS: os)
    }

    @Test
    func `evaluate offers a newer, OS-compatible release`() {
        let s = signed(manifest)
        let vm = checker(version: "1.1.0",
                         os: OperatingSystemVersion(majorVersion: 26, minorVersion: 1, patchVersion: 0),
                         pubKey: s.pubB64)
        guard case let .updateAvailable(release) = vm.evaluate(manifest: manifest, signatureBase64: s.sig) else {
            Issue.record("Expected updateAvailable")
            return
        }
        #expect(release.version == "1.2.0")
    }

    @Test
    func `evaluate reports up-to-date for same or older version`() {
        let s = signed(manifest)
        let vm = checker(version: "1.2.0",
                         os: OperatingSystemVersion(majorVersion: 26, minorVersion: 1, patchVersion: 0),
                         pubKey: s.pubB64)
        #expect(vm.evaluate(manifest: manifest, signatureBase64: s.sig) == .upToDate)
    }

    @Test
    func `evaluate fails closed on a bad signature`() {
        let s = signed(manifest)
        let vm = checker(version: "1.0.0",
                         os: OperatingSystemVersion(majorVersion: 26, minorVersion: 1, patchVersion: 0),
                         pubKey: s.otherPubB64) // wrong key
        guard case .failed = vm.evaluate(manifest: manifest, signatureBase64: s.sig) else {
            Issue.record("Expected failed for bad signature")
            return
        }
    }

    @Test
    func `evaluate suppresses a newer release that needs a newer macOS`() {
        let s = signed(manifest)
        let vm = checker(version: "1.0.0",
                         os: OperatingSystemVersion(majorVersion: 25, minorVersion: 0, patchVersion: 0),
                         pubKey: s.pubB64)
        #expect(vm.evaluate(manifest: manifest, signatureBase64: s.sig) == .upToDate)
    }

    @Test
    func `isAllowedDownloadURL accepts github and github.io https URLs`() {
        #expect(UpdateChecker.isAllowedDownloadURL("https://github.com/alp-gpg/alp/releases/tag/v1.0.0"))
        #expect(UpdateChecker.isAllowedDownloadURL("https://alp-gpg.github.io/alp/"))
        #expect(UpdateChecker
            .isAllowedDownloadURL("https://github.com/alp-gpg/alp/releases/download/v1.0.0/Alp-1.0.0.dmg"))
    }

    @Test
    func `isAllowedDownloadURL rejects http, non-github hosts, and malformed URLs`() {
        #expect(!UpdateChecker.isAllowedDownloadURL("http://github.com/alp-gpg/alp"))
        #expect(!UpdateChecker.isAllowedDownloadURL("https://evil.com/phish"))
        #expect(!UpdateChecker.isAllowedDownloadURL("https://github.evil.com/"))
        #expect(!UpdateChecker.isAllowedDownloadURL("not-a-url"))
        #expect(!UpdateChecker.isAllowedDownloadURL(""))
        // Dot segments / encoded separators that a browser resolves elsewhere.
        #expect(!UpdateChecker.isAllowedDownloadURL("https://github.com/alp-gpg/alp/releases/../../evil/x"))
        #expect(!UpdateChecker.isAllowedDownloadURL("https://github.com/alp-gpg/alp/issues/1"))
        #expect(!UpdateChecker.isAllowedDownloadURL("https://github.com/alp-gpg/alp/%2e%2e/%2e%2e/evil"))
        #expect(!UpdateChecker.isAllowedDownloadURL("https://alp-gpg.github.io/alp/..%2Fevil"))
    }

    @Test
    func `evaluate fails closed on a signed manifest with a disallowed URL`() {
        let badManifest = Data(#"{"version":"9.9.9","minOS":"26.0","url":"https://evil.com","sha256":"abc","notes":"hi","expires":"2099-01-01T00:00:00Z"}"#
            .utf8)
        let s = signed(badManifest)
        let vm = checker(version: "1.0.0",
                         os: OperatingSystemVersion(majorVersion: 26, minorVersion: 0, patchVersion: 0),
                         pubKey: s.pubB64)
        guard case .failed = vm.evaluate(manifest: badManifest, signatureBase64: s.sig) else {
            Issue.record("Expected failed for disallowed URL")
            return
        }
    }

    @Test
    func `isAllowedDownloadURL pins exact hosts and project paths`() {
        #expect(!UpdateChecker.isAllowedDownloadURL("https://github.com/evil/repo/releases/download/v1/x.dmg"))
        #expect(!UpdateChecker.isAllowedDownloadURL("https://evil.github.io/alp/"))
        #expect(!UpdateChecker.isAllowedDownloadURL("https://alp-gpg.github.io/other/"))
        #expect(!UpdateChecker.isAllowedDownloadURL("https://api.github.com/alp-gpg/alp/x"))
        #expect(!UpdateChecker.isAllowedDownloadURL("https://github.com:8443/alp-gpg/alp/x"))
        #expect(!UpdateChecker.isAllowedDownloadURL("https://github.com@evil.com/alp-gpg/alp/x"))
    }

    private func expiring(_ expires: String) -> Data {
        Data(#"{"version":"1.2.0","minOS":"26.0","url":"https://github.com/alp-gpg/alp/releases/download/v1.2.0/Alp-1.2.0.dmg","sha256":"abc","notes":"hi","expires":"\#(expires)"}"#
            .utf8)
    }

    @Test
    func `evaluate rejects an expired manifest and accepts a fresh one`() {
        let os = OperatingSystemVersion(majorVersion: 26, minorVersion: 1, patchVersion: 0)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let expired = expiring("2020-01-01T00:00:00Z")
        let se = signed(expired)
        let vmE = checker(version: "1.1.0", os: os, pubKey: se.pubB64)
        guard case .failed = vmE.evaluate(manifest: expired, signatureBase64: se.sig, now: now) else {
            Issue.record("Expected failed for expired manifest")
            return
        }
        let fresh = expiring("2099-01-01T00:00:00Z")
        let sf = signed(fresh)
        let vmF = checker(version: "1.1.0", os: os, pubKey: sf.pubB64)
        guard case .updateAvailable = vmF.evaluate(manifest: fresh, signatureBase64: sf.sig, now: now) else {
            Issue.record("Expected updateAvailable for unexpired manifest")
            return
        }
        let noExpiry = Data(#"{"version":"1.2.0","minOS":"26.0","url":"https://github.com/alp-gpg/alp/releases/download/v1.2.0/Alp-1.2.0.dmg","sha256":"abc","notes":"hi"}"#
            .utf8)
        let sn = signed(noExpiry)
        let vmN = checker(version: "1.1.0", os: os, pubKey: sn.pubB64)
        #expect(vmN.evaluate(manifest: noExpiry, signatureBase64: sn.sig, now: now)
            == .failed("Update manifest was malformed."))
        let junk = expiring("tomorrow")
        let sj = signed(junk)
        let vmJ = checker(version: "1.1.0", os: os, pubKey: sj.pubB64)
        guard case .failed = vmJ.evaluate(manifest: junk, signatureBase64: sj.sig, now: now) else {
            Issue.record("Expected failed for unparseable expires")
            return
        }
    }
}
