# Changelog

Releases before 0.9.4: <https://github.com/alp-gpg/alp/releases>. Release
process: [BUILDING.md → Each release](BUILDING.md#each-release).

## Unreleased

- **Security: a tampered or forged signature was shown as valid.** For a
  signed (not encrypted) message whose signature failed to verify, Mail still
  showed "Signed (<name>)", because Alp named the signer and Mail ignores the
  error once a signer is named. Anyone able to change a signed message in
  transit could alter its content and keep the "Signed" label. Alp now names
  a signer only for a valid signature; an invalid one shows no signer.
- **Fixed: PGP/MIME signatures from other clients never verified.** Mail hands
  the extension messages with LF line endings, while a detached signature
  covers the CRLF form (RFC 3156). Binary-mode signatures — common from other
  OpenPGP clients — always failed; the bug above hid that. The signed part is
  now converted back to CRLF before verification.
- **Fixed: key backup never worked.** Creating a backup failed outright on
  gpg ≥ 2.3 (an invalid `--aead` flag — all Homebrew installs are affected),
  and restoring a bundle imported its embedded revocation certificate, so a
  restored key came back revoked. Backups now encrypt with OCB AEAD
  (`--force-ocb`), and the revocation certificate carries gpg's own
  colon guard so a restore can never revoke the key it brings back.
- **Fixed: revoking a key without a description silently failed.** The gpg
  transcript answered the final confirmation with a stray blank line; gpg
  aborted and the key stayed unrevoked while the UI showed an opaque error.

## 0.9.4

- Fixes a race that left the Keys tab stuck on "Couldn't Load Keys" right
  after installing the helper, and surfaces a registered-but-unresponsive
  helper in Settings with recovery steps (Login Items, reinstall, reboot).
