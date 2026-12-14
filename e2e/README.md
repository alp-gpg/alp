# End-to-end tests

`scripts/e2e.sh` runs real Apple Mail with the Alp extension, helper and gpg
inside a throwaway clone of a prepared [Tart](https://tart.run) VM. It drives
Mail through AppleScript and UI scripting, captures what Mail sends in a local
[Mailpit](https://mailpit.axllent.org) server, and reads what Mail shows for
incoming mail. Nothing touches your own Mail, keychain or `~/.gnupg`.

```sh
scripts/e2e.sh              # build a Developer ID copy of HEAD, then test it
scripts/e2e.sh path/Alp.app # test an existing build
ALP_E2E_KEEP=1 scripts/e2e.sh   # keep the VM clone to inspect a failure
```

Needs an Apple Silicon Mac, Tart, the golden VM below, and the Developer ID
signing setup from `scripts/build-release.sh` (development-signed builds carry
device-bound provisioning profiles and will not launch in the VM). It cannot
run on GitHub-hosted runners: they cannot host macOS VMs.

## Scenarios

| ID  | Path | Checks                                                                                                                   |
| --- | ---- | ------------------------------------------------------------------------------------------------------------------------ |
| S1  | send | sign + encrypt → PGP/MIME, no plaintext on the wire, Bob decrypts, Alice's signature verifies, encrypted to Bob and self |
| S2  | send | sign only → `multipart/signed` that verifies                                                                             |
| S3  | send | Bcc recipient → three recipients, the Bcc key ID hidden                                                                  |
| S4  | send | encrypt is unavailable when a recipient has no key                                                                       |
| S5  | send | 2 MB attachment + non-ASCII text arrive intact, encrypted and signed                                                     |
| S6  | send | a reply to encrypted mail is refused while Encrypt is off (Mail keeps the toggle's last state), then sent encrypted |
| S7  | send | a draft composed with encrypt on is never stored in plaintext                                                            |
| S8  | send | a signed draft is stored unsigned and Mail stays responsive (its message store deadlocked on signed drafts) |
| R1  | read | Bob-signed mail shows "Signed (Bob … (unverified key))": nobody certified Bob's key                                      |
| R2  | read | a body altered after signing is not shown as signed and gets a warning banner                                                                      |
| R3  | read | unsigned mail from a key whose user ID contains gpg status text is not shown as signed (signature-forgery regression)    |
| R4  | read | encrypted + signed mail decrypts and shows Bob's signature                                                               |
| R5  | read | plain mail claims no signature                                                                                           |
| R6  | read | From: Bob but signed by Eve is not shown as signed by Bob                                                                |
| R7  | read | unknown, expired or revoked signing key: not shown as signed                                                             |
| R8  | read | encrypted but unsigned: shown as encrypted only                                                                          |
| R9  | read | a signed part inside multipart/mixed does not sign the message                                                           |
| R10 | read | inline clearsigned shows the signature                                                                                   |
| R11 | read | tampered inline clearsigned text is not signed                                                                           |
| R12 | read | text before a clearsigned block is not signed                                                                            |
| R13 | read | inline encrypted + signed decrypts and shows both                                                                        |
| R14 | read | mail signed with Alice's own key is not marked "unverified"                                                              |
| R15 | read | EFAIL direct exfiltration (attacker HTML around an encrypted part, MIME and inline): nothing decrypted, nothing leaked   |

## Golden image (one-time)

The run clones `alp-e2e-26-golden` (override with `ALP_E2E_GOLDEN`). To build it:

1. `tart clone ghcr.io/cirruslabs/macos-tahoe-vanilla:<26.x> alp-e2e-26` and
   `tart run alp-e2e-26`. User and password are `admin`/`admin`.
2. Create an SSH key for the VM (`ssh-keygen -t ed25519 -f ~/.config/alp-e2e/id_ed25519`)
   and append the public half to the VM's `~/.ssh/authorized_keys`.
3. In the VM: install Homebrew and `brew install gnupg`; put the
   `mailpit-darwin-arm64` release binary in `~/e2e/bin/` (check its SHA-256
   against the GitHub release asset digest); copy `e2e/guest/*` to `~/e2e/`.
4. Test identities, all without passphrase:
   - Alice (`alice@alp.test`) in `~/.gnupg`: ed25519 sign + cv25519 encryption
     subkey; write her fingerprint to `~/e2e/alice.fpr`.
   - Bob (`bob@alp.test`) in `~/e2e/bob-gnupg`, same shape; write
     `~/e2e/bob.fpr`. Import Bob's public key into Alice's keyring (left
     untrusted, like a real correspondent) and Alice's into Bob's.
5. POP3 needs TLS (Mail refuses cleartext logins): create a self-signed
   certificate for `127.0.0.1` as `~/e2e/pop3.crt` / `pop3.key`, trust it with
   `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ~/e2e/pop3.crt`
   (confirm in the GUI), and `printf 'test:test\n' > ~/e2e/pop3-users`.
6. Install `alice-mail.mobileconfig` (double-click, then System Settings →
   Device Management). Mail's AppleScript cannot create SMTP servers, hence the
   profile. Set the account to SSL (`set uses ssl of account "Alice Test" to true`).
7. Install a Developer ID build of Alp as version `0.9.99` (the number
   `scripts/e2e.sh` builds), open it, install the helper and Alp Pinentry, and
   set Alice as the default signing key.
8. Open Mail: click through the privacy screen, enable Alp under Settings →
   Extensions.
9. Turn off autocorrection: an autocorrect panel in Mail captures all events
   and every later AppleEvent times out.
   `defaults write -g NSAutomaticSpellingCorrectionEnabled -bool false`, and
   the same for `NSAutomaticCapitalizationEnabled` and
   `NSAutomaticPeriodSubstitutionEnabled`.
10. Privacy & Security → Accessibility: add `/usr/libexec/sshd-keygen-wrapper`
   (the process macOS holds responsible for SSH sessions). Allow Mail
   automation when the first `osascript` asks.
11. Empty Mail's mailboxes and Mailpit, shut the VM down, and
    `tart clone alp-e2e-26 alp-e2e-26-golden`.

Refresh the golden image when the helper's launchd plist changes: runs reuse
the golden image's helper registration.
