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
ALP_E2E_SETUP_ONLY=1 scripts/e2e.sh path/Alp.app  # install, print the ssh line, stop
ALP_E2E_GRAPHICS=1 scripts/e2e.sh   # show the VM window
```

A full run takes about 15 minutes and ends with `E2E PASSED` or a list of
failed checks.

Needs an Apple Silicon Mac, Tart, the golden VM below, and the Developer ID
signing setup from `scripts/build-release.sh` (development-signed builds carry
device-bound provisioning profiles and will not launch in the VM). It cannot
run on GitHub-hosted runners: they cannot host macOS VMs.

## Scenarios

| ID  | Path   | Checks                                                                                                                                                                                            |
| --- | ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| S1  | send   | sign + encrypt → PGP/MIME, no plaintext on the wire, Bob decrypts, Alice's signature verifies, encrypted to Bob and self                                                                          |
| S2  | send   | sign only → `multipart/signed` that verifies                                                                                                                                                      |
| S3  | send   | Bcc recipient → three recipients, the Bcc key ID hidden                                                                                                                                           |
| S4  | send   | encrypt is unavailable when a recipient has no key                                                                                                                                                |
| S5  | send   | 2 MB attachment + non-ASCII text arrive intact, encrypted and signed                                                                                                                              |
| S6  | send   | a reply to encrypted mail is refused while Encrypt is off (Mail keeps the toggle's last state), then sent encrypted                                                                               |
| S7  | send   | a draft with an attachment composed with Encrypt on is never stored, in plaintext or otherwise; Alp says why and Mail stays responsive (it froze storing encrypted drafts with attachments on 27) |
| S8  | send   | a signed draft with an attachment is stored unsigned and Mail stays responsive (its message store deadlocked on signed drafts)                                                                    |
| S9  | send   | a forward of encrypted mail is refused while Encrypt is off, then sent encrypted                                                                                                                  |
| S10 | send   | Send Anyway on that refusal sends the reply signed, in plaintext, as the user chose                                                                                                               |
| S11 | send   | a reply to inline-PGP encrypted mail is refused while Encrypt is off, then sent encrypted                                                                                                         |
| S12 | send   | IMAP account: a plain draft reaches the server; with Encrypt on, a draft without an attachment reaches it only encrypted, replacing the plaintext copy saved before Encrypt was on                |
| S13 | send   | IMAP account: a sign-only draft is stored on the server unsigned and Mail stays responsive                                                                                                        |
| K1  | keys   | Find Key gets a recipient's key from WKD (over TLS the system validates); Import turns Encrypt on                                                                                                 |
| K2  | keys   | WKD serves a key without the looked-up address: refused, nothing imported                                                                                                                         |
| K3  | keys   | WKD serves two keys claiming the address: refused, nothing imported                                                                                                                               |
| P1  | read   | a passphrase-protected key: Alp Pinentry asks, the message then decrypts                                                                                                                          |
| P2  | read   | Cancel stops the prompts (Mail retries a failed decode); opening the message 30 s later asks again                                                                                                |
| P3  | read   | five locked messages arriving at once: one prompt, one Cancel silences the rest; one passphrase unlocks all                                                                                       |
| P4  | read   | after a Cancel, mail to another locked key still prompts                                                                                                                                          |
| R1  | read   | Bob-signed mail shows "Signed (Bob … (unverified key))" (nobody certified it), no sender banner                                                                                                   |
| R2  | read   | a body altered after signing is not shown as signed and gets a warning banner                                                                                                                     |
| R3  | read   | unsigned mail from a key whose user ID contains gpg status text is not shown as signed (signature-forgery regression)                                                                             |
| R4  | read   | encrypted + signed mail decrypts and shows Bob's signature, no sender banner                                                                                                                      |
| R5  | read   | plain mail claims no signature                                                                                                                                                                    |
| R6  | read   | From: Bob but signed by Eve is not shown as signed by Bob, and a banner says Eve's key lacks it (signed and encrypted)                                                                            |
| R7  | read   | unknown, expired or revoked signing key: not shown as signed                                                                                                                                      |
| R8  | read   | encrypted but unsigned: shown as encrypted only                                                                                                                                                   |
| R9  | read   | a signed part inside multipart/mixed does not sign the message                                                                                                                                    |
| R10 | read   | inline clearsigned shows the signature                                                                                                                                                            |
| R11 | read   | tampered inline clearsigned text is not signed                                                                                                                                                    |
| R12 | read   | text before a clearsigned block is not signed                                                                                                                                                     |
| R13 | read   | inline encrypted + signed decrypts and shows both                                                                                                                                                 |
| R14 | read   | mail signed with Alice's own key is not marked "unverified" and gets no banner                                                                                                                    |
| R15 | read   | EFAIL direct exfiltration (attacker HTML around an encrypted part, MIME and inline): nothing decrypted, nothing leaked                                                                            |
| R16 | read   | encrypted mail signed by an unknown or revoked key decrypts, is not shown as signed, and gets a warning banner (gpg exits 2 on the unknown key, which made the whole message fail)                |
| R17 | read   | a signer name of 60 wide blanks: the label keeps "(unverified key)", and Mail shows all of it (it wraps, it does not cut)                                                                         |
| D   | read   | `corpus.py`: Bob's real signatures with attacker text where Mail's MIME parser might disagree with Alp's; never under a verdict                                                                   |
| H1  | xpc    | a process that is neither Alp nor its extension calls both helper services: refused by the code-signing requirement                                                                               |
| U1  | update | with a helper registered by another build, opening Alp re-registers it: the running helper is the binary on disk, Mail still verifies                                                             |

## When a run fails

- Re-run the failing step by hand in a kept clone (`ALP_E2E_SETUP_ONLY=1`,
  then ssh in and call the scripts in `~/e2e/`) instead of full runs.
- The run stops at the first Mail hang and prints why. `e2e/guest/stuck.sh`
  detects the deadlock of Mail's message store (see the CHANGELOG entry on
  signed drafts) from a spindump, which is why the VM needs passwordless
  `sudo` (the Tart images have it).
- Mail quirks the guest scripts work around, worth knowing before changing
  them:
  - Keyboard focus in a compose window follows only Tab, so fields are filled
    in Tab order. Setting AXFocused or clicking a field looks like it works
    but doesn't. In a forward window, and in any compose window on macOS 27,
    the Tab order passes the toolbar buttons before the body, so the
    scripts tab until the body has focus.
  - `activate` from SSH is ignored while another app is in front (Finder after
    boot); `front.applescript` hides that app first.
  - System Events finds windows by name: a renamed or stray "New Message"
    window breaks the next step, so compose discards strays first.
  - Never press ⌘D blindly; it can start Dictation. Use `discard.applescript`.
  - Mail's Encrypt and Sign toggles and the Bcc field keep their last state
    across windows; scenarios set them explicitly.
  - Files under `/tmp` with a `.bin` extension are typed as MacBinary; attach
    from `~/e2e/` with a neutral extension.

## Golden image (one-time)

The run clones `alp-e2e-27-golden` (macOS 27). Before a release, also run it
on macOS 26, the oldest supported release: `ALP_E2E_GOLDEN=alp-e2e-26-golden2`.
To build a golden image:

1. `tart clone ghcr.io/cirruslabs/macos-tahoe-vanilla:<26.x> alp-e2e-26` (macOS
   27: `macos-golden-gate-vanilla:<27.x>`) and `tart run --no-audio alp-e2e-26`.
   User and password are `admin`/`admin`. Upgrading a 26 image in place does
   not work: its recovery partition keeps the disk from growing, and SIP
   protects that partition.
2. Create an SSH key for the VM (`ssh-keygen -t ed25519 -f ~/.config/alp-e2e/id_ed25519`)
   and append the public half to the VM's `~/.ssh/authorized_keys`.
   Steps 3 to 5 can instead copy `~/e2e` and `~/.gnupg` from an existing
   golden image (without `e2e/mailpit.*` and the `S.*` sockets).
3. In the VM: install the Command Line Tools (`/usr/bin/python3` and `swiftc`
   need them; if `softwareupdate -l` lists none, touch
   `/tmp/.com.apple.dt.CommandLineTools.installondemand.in-progress` first),
   then Homebrew and `brew install gnupg`; put the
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
   (confirm in the GUI), and `printf 'test:test\n' > ~/e2e/pop3-users`. macOS 27
   refuses that from SSH; trust it for the user instead, which asks for the
   password in the VM window:
   `sudo launchctl asuser 501 sudo -u admin security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db ~/e2e/pop3.crt`.
6. Install `alice-mail.mobileconfig` (double-click, then System Settings →
   Device Management) while Mailpit runs (`start-mailpit.sh`): macOS 27 logs in
   before it installs the account. Mail's AppleScript cannot create SMTP
   servers, hence the profile.
   For the IMAP account: `brew install dovecot`, then install
   `alice-imap.mobileconfig` the same way, with Dovecot and `tlsproxy.py`
   running as `scripts/e2e.sh` starts them. It needs its own address and SMTP
   host name: Mail allows one account per address and one SMTP account per
   host. Each run starts Dovecot (`dovecot.conf`, plaintext on 1143) and
   `tlsproxy.py` (TLS on 1993, `pop3.crt`): Dovecot's own TLS drops sessions
   right after login on macOS.
7. Install a Developer ID build of Alp as version `0.9.99` (the number
   `scripts/e2e.sh` builds), open it, install the helper and Alp Pinentry, and
   set Alice as the default signing key in Alp's settings. The extension reads
   it from the app group (`group.app.alp.Alp`), not from `app.alp.Alp`; without
   it Mail greys out Sign.
8. Open Mail: click through the privacy screen, enable Alp under Settings →
   Extensions.
9. Turn off autocorrection: an autocorrect panel in Mail captures all events
   and every later AppleEvent times out.
   `defaults write -g NSAutomaticSpellingCorrectionEnabled -bool false`, and
   the same for `NSAutomaticCapitalizationEnabled` and
   `NSAutomaticPeriodSubstitutionEnabled`.
10. Privacy & Security → Accessibility (not Full Disk Access): add
    `/usr/libexec/sshd-keygen-wrapper`, the process macOS holds responsible for
    SSH sessions (macOS 27: also `/usr/libexec/sshd-session`). Check with
    `osascript -e 'tell application "System Events" to get name of first window of process "Mail"'`
    over SSH. Allow Mail automation when the first `osascript` asks.
11. Empty Mail's mailboxes and Mailpit, shut the VM down, and
    `tart clone alp-e2e-26 alp-e2e-26-golden2`.

Refresh the golden image when the helper's launchd plist changes: runs reuse
the golden image's helper registration.
