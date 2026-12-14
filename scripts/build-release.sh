#!/usr/bin/env bash
# Build, sign, notarize, and package Alp into a DMG.
# Usage: ./scripts/build-release.sh [version]
#   version: e.g. "1.0.0" — defaults to git tag (v prefix stripped)
#
# Signing happens on THIS machine — no secrets in CI. Credentials come from
# the local keychain, not env vars / GitHub secrets.
#
# Required environment:
#   DEVELOPER_ID_APPLICATION  — signing identity, e.g. "Developer ID Application: Name (TEAMID)"
#                               (the matching cert + key live in your login keychain)
#   GPG_SIGNING_KEY           — key id/fingerprint to detached-sign SHA256SUMS
#                               (docs/VERIFYING.md promises SHA256SUMS.asc with every release)
#   ALP_UPDATE_PRIVATE_KEY    — base64 Ed25519 update key; falls back to keychain
#                               item "alp-update" (security add-generic-password -s alp-update -w '<key>')
# Optional environment:
#   NOTARY_PROFILE            — notarytool keychain profile (default "alp-notary").
#                               Create once: xcrun notarytool store-credentials alp-notary \
#                                 --apple-id you@example.com --team-id 3G6WR6H4M5
#   APPLE_TEAM_ID             — Team ID for the archive (default 3G6WR6H4M5; not secret)
#   RELEASE_VALID_DAYS        — how long the signed release.json stays valid (default 90);
#                               after that the updater ignores it, so re-sign before then
set -euo pipefail

VERSION="${1:-$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//')}"
if [[ -z "$VERSION" ]]; then
    echo "Error: No version provided and no git tag found." >&2
    exit 1
fi

NOTARY_PROFILE="${NOTARY_PROFILE:-alp-notary}"
APPLE_TEAM_ID="${APPLE_TEAM_ID:-3G6WR6H4M5}"
# Pull the update key from the keychain unless already in env. It is NOT
# exported: only the signing step below receives it, never xcodebuild & co.
UPDATE_KEY="${ALP_UPDATE_PRIVATE_KEY:-$(security find-generic-password -s alp-update -w 2>/dev/null || true)}"
unset ALP_UPDATE_PRIVATE_KEY
RELEASE_VALID_DAYS="${RELEASE_VALID_DAYS:-90}"

# Fail before the long build + notarization, not after it.
: "${DEVELOPER_ID_APPLICATION:?DEVELOPER_ID_APPLICATION is not set}"
: "${GPG_SIGNING_KEY:?GPG_SIGNING_KEY is not set (SHA256SUMS.asc is mandatory)}"
[[ -n "$UPDATE_KEY" ]] || { echo "Error: ALP_UPDATE_PRIVATE_KEY not set and keychain item 'alp-update' missing." >&2; exit 1; }
[[ "$RELEASE_VALID_DAYS" =~ ^[0-9]+$ ]] || { echo "Error: RELEASE_VALID_DAYS must be a number." >&2; exit 1; }
for tool in tuist create-dmg gpg python3 swift; do
    command -v "$tool" >/dev/null || { echo "Error: required tool '$tool' not found." >&2; exit 1; }
done
gpg --list-secret-keys "$GPG_SIGNING_KEY" >/dev/null 2>&1 \
    || { echo "Error: no secret key for GPG_SIGNING_KEY in the keyring." >&2; exit 1; }

echo "==> Building Alp $VERSION"

ARCHIVE_PATH="build/Alp.xcarchive"
EXPORT_PATH="build/export"
DMG_PATH="build/Alp-${VERSION}.dmg"

rm -rf build
mkdir -p build

# Generate Xcode project
tuist generate --no-open

# Archive
#
# Inject the real version into both CFBundleVersion (CURRENT_PROJECT_VERSION)
# and CFBundleShortVersionString (MARKETING_VERSION). The committed defaults are
# "1"/last-release; without this injection every release would ship build "1" and the
# update checker would never see a newer build to offer.
# Archive with AUTOMATIC signing: Xcode 16+ requires provisioning profiles
# for macOS app groups, and -allowProvisioningUpdates lets Xcode register the
# app IDs and mint the profiles itself (uses the account signed into Xcode).
# The export step below re-signs everything with the Developer ID identity.
xcodebuild archive \
    -workspace Alp.xcworkspace \
    -scheme Alp \
    -configuration Release \
    -archivePath "$ARCHIVE_PATH" \
    -destination 'generic/platform=macOS' \
    -allowProvisioningUpdates \
    CURRENT_PROJECT_VERSION="$VERSION" \
    MARKETING_VERSION="$VERSION" \
    DEVELOPMENT_TEAM="${APPLE_TEAM_ID}"

# Export — re-signs for Developer ID distribution per ExportOptions.plist.
xcodebuild -exportArchive \
    -archivePath "$ARCHIVE_PATH" \
    -exportPath "$EXPORT_PATH" \
    -allowProvisioningUpdates \
    -exportOptionsPlist scripts/ExportOptions.plist

APP_PATH="$EXPORT_PATH/Alp.app"

# Notarize
#
# notarytool only accepts .zip/.dmg/.pkg — never a bare .app. Zip the app
# (keeping the parent so the bundle structure is preserved), submit the zip,
# then staple the original .app. The DMG is notarized+stapled separately below.
echo "==> Notarizing app..."
APP_ZIP="build/Alp-app.zip"
ditto -c -k --keepParent "$APP_PATH" "$APP_ZIP"
xcrun notarytool submit "$APP_ZIP" \
    --keychain-profile "$NOTARY_PROFILE" \
    --wait

# Staple
xcrun stapler staple "$APP_PATH"

# Create DMG
echo "==> Creating DMG..."
create-dmg \
    --volname "Alp" \
    --volicon "$APP_PATH/Contents/Resources/AppIcon.icns" \
    --window-pos 200 120 \
    --window-size 600 400 \
    --icon-size 100 \
    --icon "Alp.app" 150 200 \
    --app-drop-link 450 200 \
    --no-internet-enable \
    "$DMG_PATH" \
    "$APP_PATH"

# Sign DMG
codesign --force --timestamp --sign "${DEVELOPER_ID_APPLICATION}" "$DMG_PATH"

# Notarize and staple the DMG itself so Gatekeeper clears it offline (the
# common case: a user downloads the DMG directly from the release page).
echo "==> Notarizing DMG..."
xcrun notarytool submit "$DMG_PATH" \
    --keychain-profile "$NOTARY_PROFILE" \
    --wait
xcrun stapler staple "$DMG_PATH"

# SHA256 manifest. Lets users verify download integrity independently — useful
# when fetching via curl/wget or comparing against the GitHub release page.
SHASUM_PATH="build/Alp-${VERSION}.SHA256SUMS"
( cd build && shasum -a 256 "Alp-${VERSION}.dmg" ) > "$SHASUM_PATH"
echo "==> SHA256 manifest at $SHASUM_PATH"
cat "$SHASUM_PATH"
DMG_SHA="$(awk '{print $1}' "$SHASUM_PATH")"

# Detached GPG signature on the checksums. Unlike a bare SHA256SUMS (which only
# defends against corruption, not substitution), a detached GPG signature lets
# users confirm the checksums came from us — fitting for a GPG app. Mandatory:
# GPG_SIGNING_KEY is checked at the top, and `set -e` aborts if signing fails.
gpg --local-user "$GPG_SIGNING_KEY" --armor --detach-sign \
    --output "${SHASUM_PATH}.asc" "$SHASUM_PATH"
echo "==> Signed checksums at ${SHASUM_PATH}.asc"

# release.json — the manifest the in-app notification-only updater fetches and
# verifies (Ed25519 over the raw JSON bytes). Emitted with python3 so the JSON
# is well-formed and stable; do NOT reformat it after signing.
RELEASE_JSON="build/release.json"
DOWNLOAD_URL="${RELEASE_DOWNLOAD_URL:-https://github.com/alp-gpg/alp/releases/download/v${VERSION}/Alp-${VERSION}.dmg}"
# Condense CHANGELOG.md's Unreleased section into this before releasing.
RELEASE_NOTES="${RELEASE_NOTES:-Bug fixes and improvements.}"
MIN_OS="${MIN_OS:-26.0}"
# `expires` bounds how long a captured manifest can be replayed (freeze attack).
python3 - "$VERSION" "$MIN_OS" "$DOWNLOAD_URL" "$DMG_SHA" "$RELEASE_NOTES" "$RELEASE_VALID_DAYS" > "$RELEASE_JSON" <<'PY'
import json, sys, datetime
version, min_os, url, sha, notes, days = sys.argv[1:7]
expires = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=int(days))).strftime("%Y-%m-%dT%H:%M:%SZ")
json.dump({"version": version, "minOS": min_os, "url": url, "sha256": sha, "notes": notes, "expires": expires}, sys.stdout)
PY
echo "==> Wrote $RELEASE_JSON"
cat "$RELEASE_JSON"; echo

# Sign release.json with Ed25519 using CryptoKit (no dependencies).
# The private key is a base64-encoded 32-byte raw Ed25519 seed, provided
# via the ALP_UPDATE_PRIVATE_KEY env var (set for this one command only). The matching public key is
# embedded in the app as AlpUpdatePublicKey in Info.plist; UpdateChecker
# verifies this base64 signature over the raw release.json bytes.
ALP_UPDATE_PRIVATE_KEY="$UPDATE_KEY" swift scripts/sign-release.swift "$RELEASE_JSON" > "build/release.json.sig"
echo "==> release.json.sig:"; cat "build/release.json.sig"
echo "==> Commit build/release.json + build/release.json.sig to /docs and push (GitHub Pages serves the feed)."
echo "==> The manifest expires in ${RELEASE_VALID_DAYS} days; re-run the signing step before then."

echo "==> Done: $DMG_PATH"
echo "==> Publish:  gh release create v${VERSION} \"$DMG_PATH\" \"$SHASUM_PATH\"*"
