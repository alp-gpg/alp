# Reproducible Builds

Goal: anyone building the same tag with the same Xcode version gets a
binary that behaves identically to the released DMG. Bit-for-bit
reproducibility is not achievable on Apple platforms (signatures,
notarization tickets, and build UUIDs differ between machines); this
document lists what matches and what does not.

## What should match

Given the same tag and Xcode version, these inputs are identical:

- **Compiler settings.** Swift 6.3, `-strict-concurrency=complete`, and
  every other build setting come from `Project.swift`.
- **Tuist project generation.** `tuist generate` is deterministic given
  the same `Project.swift`.
- **Dependencies.** None. Alp has no third-party Swift packages; the
  updater (`UpdateChecker`, CryptoKit) is in-house.
- **Assets and Info.plist.** Committed to the repo; with the version
  settings passed as in the command below, Info.plist differs only in the
  `DT_*` keys listed below.

## What differs (and why)

- **Code signature.** Each build is signed with the operator's
  Developer ID certificate. Two operators using different certs will
  produce different signatures.
- **Notarization stapling.** The notary service issues a per-submission
  ticket. Different submissions of the same binary produce different
  stapled tickets.
- **Build UUID** (`LC_UUID` Mach-O load command). Generated per link;
  no stable input.
- **`DT_*` keys in Info.plist** that record Xcode build numbers.

For the released DMG these last items are baked in by the release
machine. They do not affect runtime behavior or expose any secret —
they are bookkeeping the OS uses.

## Reproducing a release locally

```bash
git fetch --tags
git checkout v<VERSION>
./scripts/setup.sh
xcodebuild build \
    -workspace Alp.xcworkspace \
    -scheme Alp \
    -configuration Release \
    -destination 'platform=macOS' \
    CURRENT_PROJECT_VERSION=<VERSION> MARKETING_VERSION=<VERSION> \
    CODE_SIGN_IDENTITY="-" CODE_SIGNING_REQUIRED=NO CODE_SIGNING_ALLOWED=NO
```

`scripts/build-release.sh` injects the release version as
`MARKETING_VERSION` and `CURRENT_PROJECT_VERSION`; the committed defaults
differ, so omit them and `CFBundleShortVersionString` / `CFBundleVersion`
will not match the release.

`CODE_SIGNING_ALLOWED=NO` skips signing (and the provisioning-profile
resolution that would otherwise fail without the maintainer's team
account), so the build is independent of any Developer ID. You can
then:

1. Run the resulting `Alp.app` and confirm it behaves identically to
   the released DMG.
2. Compare the app's bundle layout and binaries against the release:
   `Contents/MacOS/Alp`, `Contents/MacOS/AlpHelper`,
   `Contents/Helpers/AlpPinentry`,
   `Contents/PlugIns/AlpExtension.appex`, and
   `Contents/Library/LaunchAgents/app.alp.Alp.helper.plist` — same
   structure, same architectures (`lipo -archs`), comparable sizes.
3. Inspect the gpg invocations the helper makes (every one is
   constructed in `AlpHelper/Sources/GPGHelper.swift` and
   `AlpHelper/Sources/GPGHelper+FileOps.swift`).

## Verifying a released DMG against the source

```bash
# 1. Confirm the DMG is signed by the published Team ID
codesign -dvv /Volumes/Alp/Alp.app 2>&1 | grep TeamIdentifier
# Expect: TeamIdentifier=3G6WR6H4M5

# 2. Confirm Apple notarized it
spctl --assess --type execute --verbose /Volumes/Alp/Alp.app
# Expect: accepted, source=Notarized Developer ID

# 3. Build from the matching git tag (see above) and run side by side.
# Any behavioral divergence is a finding; file an issue.
```

## Not yet implemented

SLSA build-provenance attestations. Releases are built and signed on a
maintainer's Mac, not in CI (see [BUILDING.md → Releasing](../BUILDING.md#releasing)).
