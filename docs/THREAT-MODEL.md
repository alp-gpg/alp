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

| Threat                                                                 | Mitigation                                                                                                                                                                                                                                                                                                                                                                | Test                                                                                                               | Status                                                                                                                                                                                                                                                                                |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Tampered or forged signature shown as valid                            | A signer is named only for a valid, single-signature GOODSIG; otherwise no signer and a warning banner                                                                                                                                                                                                                                                                    | R2, R7, R11; `SecurityHandlerDecodeTests`                                                                          | covered                                                                                                                                                                                                                                                                               |
| Invalid signature inside an encrypted message                          | Decrypted, no signer, a warning banner; a non-zero gpg exit counts as decrypted only when the inner signature alone failed (exactly one ERRSIG/BADSIG, `DECRYPTION_OKAY`, nothing else wrong)                                                                                                                                                                             | R16; `GPGHelperHardeningTests`                                                                                     | covered                                                                                                                                                                                                                                                                               |
| gpg status text in a user ID forges GOODSIG                            | Status records anchored on `[GNUPG:] `; more than one signature fails closed                                                                                                                                                                                                                                                                                              | R3; `GPGHelperHardeningTests`                                                                                      | covered                                                                                                                                                                                                                                                                               |
| Signed part wrapped in attacker content (partial signing)              | Only the top-level entity is parsed; multipart/signed must have exactly two parts; clearsign must be a single block covering the whole body                                                                                                                                                                                                                               | R9, R12                                                                                                            | covered                                                                                                                                                                                                                                                                               |
| Key carrying someone else's name and address ("Johnny, you are fired") | Signer marked "(unverified key)" unless the user ID shown is itself fully or ultimately valid; a banner when the key has no live user ID with the From address, or only an uncertified one while the label claims a certified name (Mail compares neither)                                                                                                                | R1, R4, R6, R13, R14; `SecurityHandlerEncodeTests`                                                                 | covered; a message without exactly one From mailbox also gets the banner                                                                                                                                                                                                              |
| Signer label that misleads (bidi overrides, invisible or endless text) | Control and format characters stripped (also in file verify), name capped at 64 Unicode scalars before the mark; Mail wraps a long label rather than cutting it                                                                                                                                                                                                           | R17; `SecurityHandlerEncodeTests`                                                                                  | covered                                                                                                                                                                                                                                                                               |
| An app update runs ahead of the helper (until Alp is opened)           | The sender check calls the helper on its own connection; an old helper fails that call at once and other calls in flight finish                                                                                                                                                                                                                                           | `HelperSkewTests` (in-process listener)                                                                            | covered                                                                                                                                                                                                                                                                               |
| Parser differential (Alp verifies bytes X, Mail renders Y)             | For a valid signature Mail gets the envelope plus only the bytes gpg verified (the signed part; a clearsigned block as plain text), as for decrypted mail; the original's boundaries, preamble, epilogue and top-level encoding never reach Mail's parser. The byte parser stays strict too: exact delimiter lines, ASCII boundaries, no duplicate or RFC 2231 parameters | `PGPMessageParserTests`, `PGPMessageParserFuzzTests`, `SecurityHandlerEncodeTests`; E2E corpus D through real Mail | covered for the corpus, which found three spoofs before this design (padded delimiters, non-ASCII boundaries, a quoted-printable header on clearsigned mail). The unsigned top-level headers still reach Mail; the corpus covers line breaks hidden in them and lines without a colon |
| Valid signatures from other clients shown as invalid (line endings)    | Signed part canonicalized to CRLF; decrypted part spliced in with the message's own line endings                                                                                                                                                                                                                                                                          | R1, R4; `GPGTamperResistanceTests`                                                                                 | covered                                                                                                                                                                                                                                                                               |

### Remote sender: plaintext and decryption

| Threat                                                             | Mitigation                                                                                                                                                                                                         | Test                       | Status                                                      |
| ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------- | ----------------------------------------------------------- |
| EFAIL direct exfiltration (attacker HTML around an encrypted part) | Nested encrypted parts are never decrypted; inline armor must start the body                                                                                                                                       | R15                        | covered                                                     |
| EFAIL CFB/MDC gadgets (modified ciphertext)                        | `DECRYPTION_OKAY` required; gpg ≥ 2.2.8 rejects a missing MDC                                                                                                                                                      | `GPGTamperResistanceTests` | covered; SHA-1 data signatures still verify (see below)     |
| Remote content in decrypted HTML (read tracking, IP)               | Mail's "Protect Mail Activity" / "Load remote content" setting                                                                                                                                                     | —                          | limitation: Mail's setting; recommend Protect Mail Activity |
| Auto-decrypt on display prompts for a passphrase per message       | Decrypts run one at a time; after a Cancel, the cancelled key does not prompt again for 30 s (Mail retries failed decodes and decodes new mail on arrival); bounded timeouts; never returns ciphertext as the body | P1, P2, P3, P4             | covered                                                     |
| A mailbox of signed mail starts one gpg per message                | At most 4 verifies run at once; the rest queue                                                                                                                                                                     | `GPGHelperTests`           | covered                                                     |
| Decompression bomb                                                 | 50 MB input cap over XPC; output caps (200 MB in memory, file decrypt 64× input, minimum 1 GiB); watchdog                                                                                                          | `GPGHelperHardeningTests`  | covered                                                     |

### Sending

| Threat                                                                 | Mitigation                                                                                                                                                                                               | Test                                 | Status                                                         |
| ---------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------ | -------------------------------------------------------------- |
| Plaintext sent while the user believes it is encrypted                 | `isSigned`/`isEncrypted` always truthful; encode throws if sign or encrypt is impossible; encrypt unavailable without every recipient's key                                                              | S1, S4; `SecurityHandlerEncodeTests` | covered                                                        |
| Bcc recipients revealed through key IDs                                | `--hidden-recipient` for Bcc                                                                                                                                                                             | S3                                   | covered                                                        |
| Plaintext draft on disk or on the IMAP server                          | While encrypt is on, a POP account stores no draft at all and an IMAP account stores it on the server encrypted and signed, to the recipients and the sender (macOS 26.6; a plain draft is stored as is) | S7, S12                              | covered; on a POP account such a draft is lost if Mail crashes |
| Signing unsent text, or freezing Mail, on draft autosave               | A sign-only draft is saved unsigned and signed only on send; Mail's message store deadlocked autosaving a signed draft                                                                                   | S8, S13                              | covered                                                        |
| Attachments or non-ASCII text corrupted, or a deadlock on large bodies | Byte-level MIME handling; concurrent pipe I/O                                                                                                                                                            | S5                                   | covered                                                        |
| A reply to or forward of encrypted mail goes out in plaintext          | Mail's Encrypt toggle keeps its last state and MailKit cannot turn it on, so Alp refuses the send while Encrypt is off (Mail offers Send Anyway), for PGP/MIME and inline PGP alike                      | S6, S9, S10, S11                     | covered; Send Anyway is the user's choice                      |
| Subject and other headers in plaintext                                 | —                                                                                                                                                                                                        | —                                    | limitation: no protected headers                               |
| Recipient key IDs visible to a passive observer                        | —                                                                                                                                                                                                        | —                                    | limitation: inherent to OpenPGP, except Bcc                    |

### Keys

| Threat                                                   | Mitigation                                                                                                                                                       | Test                                                                | Status                                                                                          |
| -------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| Keyserver or WKD serves another key for an address       | Import bound to the requested address or fingerprint; preview with fingerprint before import; refresh refuses a fingerprint change; pinning for keys.openpgp.org | K1, K2, K3, `NetworkHardeningTests`, `KeyserverRefreshServiceTests` | covered; limitation: nothing binds a key to the real person, the user must compare fingerprints |
| Weak digest or cipher forced through a recipient key's preferences | Signing while encrypting forces SHA-512: one recipient key listing only SHA-1 made gpg sign the whole message with SHA-1. For a key listing only 3DES, GnuPG 2.5 still picks AES with MDC | `GPGHelperHardeningTests` | covered; the cipher choice was measured on GnuPG 2.5 only (2.2 may pick 3DES for such a key, still with MDC) |

### Local processes and the update channel

| Threat                                | Mitigation                                                              | Test                 | Status  |
| ------------------------------------- | ----------------------------------------------------------------------- | -------------------- | ------- |
| Another process drives the helper     | Code-signing requirement per service; reduced extension protocol        | `LiveXPC` suite; H1  | covered |
| Helper running an old or moved binary | Opening Alp re-registers the helper once per build, which restarts it from the binary on disk; install deletes, never moves | U1 | covered; until Alp is opened after an update, the old helper keeps running (see the app update row) |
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

## Decided against

- **Raising the gpg floor to 2.4.** GPG Suite's latest release ships GnuPG
  2.2, and 2.4 changes nothing here: GnuPG 2.5 still treats only MD5 as a weak
  digest, so SHA-1 data signatures verify on every version.
- **Rejecting SHA-1 (`--weak-digest SHA1`).** gpg then also rejects every
  signature from a key whose self-signature uses SHA-1, common on older RSA
  keys, even when the message itself is signed with SHA-256. Forging a SHA-1
  data signature needs a chosen-prefix collision on a message the victim
  signs with SHA-1, and Alp signs with SHA-512 (see Keys).

## Open items

None. A report about how Mail and Alp read the same message differently
starts as a variant in `e2e/guest/corpus.py`: Mail's parser is closed, and
two of the corpus's three spoofs came from variants added late.
