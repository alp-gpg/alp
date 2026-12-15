# Threat model

What Alp protects, against whom, how, and which test proves it. Report a gap
through [SECURITY.md](../SECURITY.md). Tests named `S…`/`R…` are the Mail
end-to-end scenarios in [e2e/README.md](../e2e/README.md); the others are unit
tests under `Tests/`.

## Assets

- **Secret keys and passphrases**: in `~/.gnupg`, used through gpg-agent and
  AlpPinentry.
- **Mail plaintext**, incoming and outgoing.
- **The verdict Mail shows**: "Signed (…)", "Encrypted", the warning banner.
- **The keyring**: which key stands for which address, and the ownertrust.
- **The update channel**: that an offered update is ours.

## Trust boundaries

| Boundary                 | Enforced by                                                                                                                                                                                          |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Mail → AlpExtension      | Sandboxed MailKit extension: no `Process()`, no file system. It parses only the top-level MIME entity, and all gpg work goes through XPC                                                             |
| AlpExtension → AlpHelper | Its own Mach service (`…helper.ext`) with a reduced protocol: no file operations, no secret export, no pinentry install. Peer must satisfy the code-signing requirement (team + bundle ID)           |
| Alp.app → AlpHelper      | Mach service `…helper`. Only Alp.app may connect, under the same requirement                                                                                                                         |
| AlpHelper → gpg          | Fixed gpg path; sanitized environment (no `GNUPGHOME`, no `DYLD_*`); validated fingerprints, addresses and paths; `[GNUPG:]`-anchored status parsing; umask 077                                      |
| gpg-agent → AlpPinentry  | The shim re-verifies AlpPinentry's signature on every launch; dialog text is sanitized                                                                                                               |
| Network → keyring        | Lookups are client-side (URLSession, size caps, same-host HTTPS redirects, pinning for keys.openpgp.org). Only the fetched bytes go to `gpg --import`, bound to the requested address or fingerprint |
| Network → update         | Ed25519-signed manifest; download URL allowlisted to the project's releases; the user installs; Gatekeeper and notarization                                                                          |

Anything running as the user is **not** a boundary (see Out of scope).

## Threats

Status: **covered** (mitigated and tested), **partial** (mitigated, residual
risk or no end-to-end test), **limitation** (known and accepted).

### Remote sender: what Mail shows

| Threat                                                                 | Mitigation                                                                                                                                  | Test                                      | Status                                                                            |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------- | --------------------------------------------------------------------------------- |
| Tampered or forged signature shown as valid                            | A signer is named only for a valid, single-signature GOODSIG; otherwise no signer and a warning banner                                      | R2, R7, R11; `SecurityHandlerDecodeTests` | covered                                                                           |
| Invalid signature inside an encrypted message | Decrypted, no signer, a warning banner; a non-zero gpg exit counts as decrypted only when the inner signature alone failed (exactly one ERRSIG/BADSIG, `DECRYPTION_OKAY`, nothing else wrong) | R16; `GPGHelperHardeningTests` | covered |
| gpg status text in a user ID forges GOODSIG                            | Status records anchored on `[GNUPG:] `; more than one signature fails closed                                                                | R3; `GPGHelperHardeningTests`             | covered                                                                           |
| Signed part wrapped in attacker content (partial signing)              | Only the top-level entity is parsed; multipart/signed must have exactly two parts; clearsign must be a single block covering the whole body | R9, R12                                   | covered                                                                           |
| Key carrying someone else's name and address ("Johnny, you are fired") | Signer shown as "(unverified key)" unless the key is fully or ultimately valid                                                              | R1, R6, R14                               | partial: From is not compared with the signer, and the label is the key's user ID |
| Parser differential (Alp verifies bytes X, Mail renders Y)             | Strict byte parser: no duplicate or RFC 2231 boundary/protocol parameters, closing delimiter required, canonical CRLF for the signed part   | `PGPMessageParserTests`                   | partial: no fuzz or differential corpus against Mail                              |
| Valid signatures from other clients shown as invalid (line endings)    | Signed part canonicalized to CRLF; decrypted part spliced in with the message's own line endings                                            | R1, R4; `GPGTamperResistanceTests`        | covered                                                                           |

### Remote sender: plaintext and decryption

| Threat                                                             | Mitigation                                                                                                | Test                       | Status                                                                                             |
| ------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------- | -------------------------- | -------------------------------------------------------------------------------------------------- |
| EFAIL direct exfiltration (attacker HTML around an encrypted part) | Nested encrypted parts are never decrypted; inline armor must start the body                              | R15                        | covered                                                                                            |
| EFAIL CFB/MDC gadgets (modified ciphertext)                        | `DECRYPTION_OKAY` required; gpg ≥ 2.2.8 rejects a missing MDC                                             | `GPGTamperResistanceTests` | partial: the gpg floor is 2.2.14 for `--show-keys`; a 2.4 floor would also reject SHA-1 signatures |
| Remote content in decrypted HTML (read tracking, IP)               | Mail's "Protect Mail Activity" / "Load remote content" setting                                            | —                          | limitation: Mail's setting; recommend Protect Mail Activity                                        |
| Auto-decrypt on display prompts for a passphrase per message | Decrypts run one at a time; after a Cancel, the cancelled key does not prompt again for 30 s (Mail retries failed decodes and decodes new mail on arrival); bounded timeouts; never returns ciphertext as the body | P1, P2, P3, P4 | covered |
| Decompression bomb                                                 | 50 MB input cap over XPC; output caps (200 MB in memory, file decrypt 64× input, minimum 1 GiB); watchdog | `GPGHelperHardeningTests`  | covered                                                                                            |

### Sending

| Threat                                                                 | Mitigation                                                                                                                                  | Test                                 | Status                                        |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------ | --------------------------------------------- |
| Plaintext sent while the user believes it is encrypted                 | `isSigned`/`isEncrypted` always truthful; encode throws if sign or encrypt is impossible; encrypt unavailable without every recipient's key | S1, S4; `SecurityHandlerEncodeTests` | covered                                       |
| Bcc recipients revealed through key IDs                                | `--hidden-recipient` for Bcc                                                                                                                | S3                                   | covered                                       |
| Plaintext draft on disk or on the IMAP server | While encrypt is on, a POP account stores no draft at all and an IMAP account stores it on the server encrypted and signed, to the recipients and the sender (macOS 26.6; a plain draft is stored as is) | S7, S12 | covered; on a POP account such a draft is lost if Mail crashes |
| Signing unsent text, or freezing Mail, on draft autosave | A sign-only draft is saved unsigned and signed only on send; Mail's message store deadlocked autosaving a signed draft | S8, S13 | covered |
| Attachments or non-ASCII text corrupted, or a deadlock on large bodies | Byte-level MIME handling; concurrent pipe I/O                                                                                               | S5                                   | covered                                       |
| A reply to or forward of encrypted mail goes out in plaintext | Mail's Encrypt toggle keeps its last state and MailKit cannot turn it on, so Alp refuses the send while Encrypt is off (Mail offers Send Anyway), for PGP/MIME and inline PGP alike | S6, S9, S10, S11 | covered; Send Anyway is the user's choice |
| Subject and other headers in plaintext                                 | —                                                                                                                                           | —                                    | limitation: no protected headers              |
| Recipient key IDs visible to a passive observer                        | —                                                                                                                                           | —                                    | limitation: inherent to OpenPGP, except Bcc   |

### Keys

| Threat                                                   | Mitigation                                                                                                                                                       | Test                                                    | Status                                                                     |
| -------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- | -------------------------------------------------------------------------- |
| Keyserver or WKD serves another key for an address       | Import bound to the requested address or fingerprint; preview with fingerprint before import; refresh refuses a fingerprint change; pinning for keys.openpgp.org | K1, K2, K3, `NetworkHardeningTests`, `KeyserverRefreshServiceTests` | partial: no binding to the real person; the user must compare fingerprints |
| Weak cipher forced through a recipient key's preferences | gpg defaults                                                                                                                                                     | —                                                       | partial: no explicit cipher or digest floor                                |

### Local processes and the update channel

| Threat                                | Mitigation                                                              | Test                 | Status                               |
| ------------------------------------- | ----------------------------------------------------------------------- | -------------------- | ------------------------------------ |
| Another process drives the helper     | Code-signing requirement per service; reduced extension protocol        | `LiveXPC` suite      | partial: no hostile-client test      |
| Helper running an old or moved binary | Helper re-registers once per build; install deletes, never moves        | —                    | partial                              |
| Replayed or redirected update         | Signed manifest; strictly newer version; URL allowlist; `expires` field | `UpdateCheckerTests` | covered |

## Out of scope

- **Malware running as the user.** It can read `~/.gnupg`, rewrite the
  pinentry shim and `gpg-agent.conf`, or log keystrokes. The macOS user
  account is the boundary.
- **Bugs in GnuPG, macOS, Mail or MailKit.** Report those upstream (see
  SECURITY.md).
- **Physical access** to an unlocked Mac.
- **A full compromise of our signing keys, Developer ID and notarization.**
  The update channel's own checks cannot defend against that.
- **A correspondent's compromised key or machine.** Alp can label trust, not
  establish it.

## Open items

Ordered by value:

1. Warn when the signer's address does not match From (Mail may do this
   itself if the signer carries email addresses), and bound the label length.
   The "(unverified key)" mark follows the key's validity, while the name
   shown is the primary user ID: it should follow that user ID's own validity.
2. Fuzz `PGPMessageParser`, and run a differential corpus through real Mail.
3. Cap concurrent verify calls in the helper (decrypts already run one at a
   time).
4. Make the manifest's `expires` mandatory.
5. Consider raising the gpg floor to 2.4 and setting cipher and digest floors.
6. Warn on an invalid signature inside an encrypted message. The decrypt
   reply cannot yet tell "unsigned" from "invalid signature", so Mail shows
   only "Encrypted".
7. Confirm draft behavior on an IMAP account.
