# Changelog

Releases before 0.9.4: <https://github.com/alp-gpg/alp/releases>. Release
process: [BUILDING.md → Each release](BUILDING.md#each-release).

## Unreleased

## 0.9.6

- **Fixed: Mail froze saving an encrypted draft with an attachment.** On
  macOS 27, Mail's message store deadlocked storing such a draft, as it did
  with signed drafts on 26, until Mail was force-quit. Alp no longer saves
  an encrypted draft that has an attachment: Mail says the draft isn't saved
  each time it tries, and the message is encrypted when you send it. Such a
  draft is lost if Mail crashes and doesn't sync to your other devices, and a
  copy Mail saved before you turned Encrypt on stays in plaintext. Encrypted
  drafts without attachments are still saved encrypted, now unsigned.
- **Fixed: one old recipient key could make Alp sign with SHA-1.** When
  signing an encrypted message, gpg picked the digest from the recipients'
  preferences, so a single key listing only SHA-1 made the whole message
  SHA-1 signed, which current OpenPGP (RFC 9580) forbids. Alp now always
  signs encrypted mail and files with SHA-512.
- **Fixed: attacker text could appear under "Signed".** Alp verified the
  signed part, then handed Mail the whole original message to display. Where
  Mail's parser read it differently, it showed text nobody signed under
  "Signed (Bob …)": anyone holding a message Bob signed could add their own
  text. Three ways worked: spaces after a boundary line, a non-ASCII
  boundary, and a quoted-printable header on clearsigned mail. Mail now gets
  only what gpg verified, as for encrypted mail. Found with a new corpus of
  tricky messages run through Mail. A message with padded or non-ASCII
  boundary lines is no longer shown as signed (Mail could not display those
  correctly anyway).
- **Fixed: Cancel on the passphrase prompt did not stop it.** Mail retries a
  failed decode several times and decodes new mail as it arrives, and every
  attempt asked for the passphrase again: about nine prompts for one message,
  one for each locked message that arrived. Alp now decrypts one message at a
  time, and after a Cancel it does not ask again for that key for 30 seconds;
  mail to other keys still prompts.
- **Fixed: Encrypt stayed off after importing a key in the compose window.**
  Find Key → Import in the Alp panel added the recipient's key, but Mail only
  rechecks whether it can encrypt when the recipients change. Alp now asks
  Mail to reload the session after an import.
- **Fixed: "No key found" named only keys.openpgp.org** although Find Key also
  tries WKD, Proton and the HKPS pool.
- **Fixed: encrypted mail signed with a key you don't have did not open.**
  gpg reports such a message as failed although it decrypted it, so the first
  encrypted message from a new correspondent showed nothing. It now opens.
- **Encrypted mail with an invalid signature gets a warning.** A signature
  that was altered or comes from an unknown, expired or revoked key now shows
  the same banner as on signed-only mail, instead of just "Encrypted".
- **A warning when the signer's key does not include the sender's
  address.** Mail showed "Signed (Eve …)" on a message from Bob without
  comment. Alp now adds a banner when the signing key has no user ID with the
  From address, or has it only uncertified while the shown name is certified.
- **"(unverified key)" now follows the user ID shown**, not the key as a
  whole: a certified key with a name its owner added later no longer shows
  that name as verified. Signer names lose invisible and direction-changing
  characters and are cut at 64 characters.
- A name with accents or other non-ASCII letters is stored correctly when you
  create a key or add a user ID, even if the system's language setting isn't
  UTF-8 ("Jürgen" was stored as "JÃ¼rgen").
- Signer names with a "%" or line break in the user ID show as written
  (they showed gpg's escaping, such as "100%25").
- The update check now rejects an update feed without an expiry date.

## 0.9.5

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
- **Fixed: decrypted PGP/MIME messages showed an empty body.** gpg returns
  the decrypted part with the CRLF line endings senders encrypt (RFC 3156),
  while Mail hands the extension LF-only messages; in the mixed result Mail
  found no body. The decrypted part now takes the message's line endings.
- **Fixed: Mail could stop responding while you wrote a signed message.**
  Alp signed drafts too, and Mail's message store deadlocks when it autosaves
  a signed draft: Mail then saved nothing more and stopped fetching mail until
  it was force-quit. A sign-only draft is now saved unsigned and signed when
  you send it. Encrypted drafts are unchanged.
- **Security: a reply to an encrypted message could be sent unencrypted.**
  Mail's Encrypt toggle keeps its last state instead of following the
  message you reply to, so a reply quoting decrypted text could go out in
  plaintext. Alp now stops such a send and says why; turn on Encrypt, or
  choose Send Anyway in Mail's dialog.
- **New: invalid signatures get a warning banner.** A signature that does not
  verify (altered message, or an expired, revoked or unknown key) shows a
  banner at the top of the message instead of looking like unsigned mail.
- **New: signatures from uncertified keys are marked "(unverified key)".**
  Anyone can create a key with someone else's name and address. Unless the
  signing key is fully or ultimately valid in your keyring, Mail now shows
  e.g. "Signed (Bob <bob@example.org> (unverified key))".
- **Fixed: key backup never worked.** Creating a backup failed outright on
  gpg ≥ 2.3 (an invalid `--aead` flag — all Homebrew installs are affected),
  and restoring a bundle imported its embedded revocation certificate, so a
  restored key came back revoked. Backups now encrypt with OCB AEAD
  (`--force-ocb`), and the revocation certificate carries gpg's own
  colon guard so a restore can never revoke the key it brings back.
- **Fixed: revoking a key without a description silently failed.** The gpg
  transcript answered the final confirmation with a stray blank line; gpg
  aborted and the key stayed unrevoked while the UI showed an opaque error.
- **Changed: new logo and app icon.**

## 0.9.4

- Fixes a race that left the Keys tab stuck on "Couldn't Load Keys" right
  after installing the helper, and surfaces a registered-but-unresponsive
  helper in Settings with recovery steps (Login Items, reinstall, reboot).
