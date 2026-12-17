#!/usr/bin/env bash
#
# End-to-end tests: real Mail + the Alp extension + helper + gpg, in a
# throwaway clone of a prepared Tart VM (see e2e/README.md for the one-time
# golden image). Nothing here touches your own Mail, keychain or ~/.gnupg.
#
#   scripts/e2e.sh            build a Developer ID copy of HEAD, then test it
#   scripts/e2e.sh <Alp.app>  test an existing build
#   ALP_E2E_KEEP=1            keep the VM clone afterwards for debugging
#   ALP_E2E_SETUP_ONLY=1      install, then stop before the scenarios (implies KEEP)
#   ALP_E2E_GRAPHICS=1        show the VM window
#
set -euo pipefail
# bash reads a script as it runs it; one braced block is parsed whole first,
# so editing this file during a run cannot corrupt the run.
{
cd "$(dirname "$0")/.."

GOLDEN=${ALP_E2E_GOLDEN:-alp-e2e-27-golden}
KEY=${ALP_E2E_KEY:-$HOME/.config/alp-e2e/id_ed25519}
TEAM=${APPLE_TEAM_ID:-3G6WR6H4M5}
# The golden image registered the helper for this build number; reusing it
# avoids a re-registration (and its approval prompt) on every run.
# shortcut: helper plist changes are not exercised; refresh the golden image when the plist changes.
E2E_VERSION=0.9.99
RUN="alp-e2e-run-$$"
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/alp-e2e.XXXXXX")

for tool in tart ssh python3; do command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 2; }; done
[[ -f "$KEY" ]] || { echo "missing VM SSH key $KEY (see e2e/README.md)" >&2; exit 2; }
tart list | awk '{print $2}' | grep -qx "$GOLDEN" || { echo "missing golden VM $GOLDEN (see e2e/README.md)" >&2; exit 2; }

APP=${1:-}
if [[ -z "$APP" ]]; then
    echo "==> Building Developer ID copy of $(git rev-parse --short HEAD)"
    tuist generate --no-open >/dev/null
    xcodebuild archive -workspace Alp.xcworkspace -scheme Alp -configuration Release \
        -archivePath "$STAGE/Alp.xcarchive" -destination 'generic/platform=macOS' -allowProvisioningUpdates \
        CURRENT_PROJECT_VERSION=$E2E_VERSION MARKETING_VERSION=$E2E_VERSION DEVELOPMENT_TEAM="$TEAM" -quiet
    xcodebuild -exportArchive -archivePath "$STAGE/Alp.xcarchive" -exportPath "$STAGE/export" \
        -allowProvisioningUpdates -exportOptionsPlist scripts/ExportOptions.plist -quiet
    git checkout -- Alp/Resources/Localizable.xcstrings 2>/dev/null || true
    APP="$STAGE/export/Alp.app"
fi
[[ -d "$APP" ]] || { echo "no app at $APP" >&2; exit 2; }
ditto -c -k --keepParent "$APP" "$STAGE/Alp.zip"
cp e2e/guest/* "$STAGE/"

cleanup() {
    if [[ -n "${ALP_E2E_KEEP:-}" ]]; then
        echo "kept VM $RUN running at ${IP:-?} (tart stop/delete $RUN when done)"
        return
    fi
    tart stop "$RUN" >/dev/null 2>&1 || true
    tart delete "$RUN" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> Booting $RUN from $GOLDEN"
tart clone "$GOLDEN" "$RUN"
GRAPHICS=--no-graphics; [[ -n "${ALP_E2E_GRAPHICS:-}" ]] && GRAPHICS=
tart run "$RUN" $GRAPHICS --no-audio --dir="e2e:$STAGE" >/dev/null 2>&1 &
IP=$(tart ip "$RUN" --wait 120)
# Keepalives: a guest that stops answering must fail the step, not hang the run.
vm() { ssh -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 "admin@$IP" "$@"; }
for _ in $(seq 1 60); do vm true 2>/dev/null && break; sleep 2; done
vm true || { echo "error: VM $RUN did not answer over SSH" >&2; exit 1; }

echo "==> Installing build and test tools"
vm 'set -e
S="/Volumes/My Shared Files/e2e"
osascript -e "tell application \"Mail\" to quit" >/dev/null 2>&1 || true
# Quit right after boot can hit an exception in Mail (it reloads the IMAP
# account, whose server is not up yet) that leaves Mail running without windows.
for _ in $(seq 1 10); do pgrep -qx Mail || break; sleep 1; done
/usr/bin/pkill -9 -x Mail || true
osascript -e "tell application \"Alp\" to quit" >/dev/null 2>&1 || true
# Delete, never move: the registered helper follows a moved bundle and would
# keep running the old binary from wherever it went.
/bin/rm -rf /Applications/Alp.app
ditto -x -k "$S/Alp.zip" /Applications
codesign --verify --deep --strict /Applications/Alp.app
/usr/bin/pkill -x AlpHelper || true # launchd restarts it from the new bundle on demand
# Register the new bundle now: Mail keeps "Alp enabled" from the golden image
# but shows no security toggles until PlugInKit knows the replaced extension.
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f -R /Applications/Alp.app
pluginkit -a /Applications/Alp.app/Contents/PlugIns/AlpExtension.appex
for _ in $(seq 1 30); do pluginkit -m -i app.alp.Alp.extension | grep -q app.alp && break; sleep 1; done
pluginkit -m -i app.alp.Alp.extension | grep -q app.alp || { echo "Alp extension did not register" >&2; exit 1; }
cp "$S"/*.applescript "$S"/*.py "$S"/*.sh "$S"/*.conf "$S"/*.swift ~/e2e/
nohup ~/e2e/start-mailpit.sh >~/e2e/mailpit.log 2>&1 &
# IMAP account (golden image step 6): Dovecot without TLS on 127.0.0.1:1143,
# tlsproxy.py adds the TLS Mail requires on 1993.
if [ -x /opt/homebrew/sbin/dovecot ]; then
    mkdir -p ~/e2e/imap
    sudo -n /opt/homebrew/sbin/dovecot -c ~/e2e/dovecot.conf </dev/null >/dev/null 2>&1
    nohup /usr/bin/python3 ~/e2e/tlsproxy.py ~/e2e/pop3.crt ~/e2e/pop3.key </dev/null >~/e2e/imap/tlsproxy.log 2>&1 &
fi
# Stand-in attacker server for the EFAIL scenarios: requests land in leak.log.
mkdir -p /tmp/leakroot && (cd /tmp/leakroot && nohup /usr/bin/python3 -m http.server 8099 --bind 127.0.0.1 >/tmp/leak.log 2>&1 &)
for _ in $(seq 1 20); do curl -sf -X DELETE http://127.0.0.1:8025/api/v1/messages >/dev/null && break; sleep 1; done
curl -sf http://127.0.0.1:8025/api/v1/messages >/dev/null || { echo "install: Mailpit did not start" >&2; exit 1; }
open -a Mail
sleep 5'

if [[ -n "${ALP_E2E_SETUP_ONLY:-}" ]]; then
    ALP_E2E_KEEP=1
    echo "==> Ready: ssh -i $KEY admin@$IP (VM $RUN)"
    exit 0
fi

FAILED=0
pass() { echo "  ok   $1"; }
fail() { echo "  FAIL $1"; FAILED=$((FAILED + 1)); }
expect() { # <name> <haystack> <needle>
    if grep -qF -- "$3" <<<"$2"; then pass "$1"; else fail "$1 (wanted '$3')"; echo "$2" | sed 's/^/       | /'; fi
}
refuse() { # <name> <haystack> <needle>
    if grep -qF -- "$3" <<<"$2"; then fail "$1 (must not contain '$3')"; echo "$2" | sed 's/^/       | /'; else pass "$1"; fi
}

# Stop at the first Mail hang, with evidence, instead of failing every later
# check. stuck.sh catches a deadlocked message store before the UI freezes.
alive() { # <after-step>
    local why
    why=$(vm 'sh ~/e2e/stuck.sh && osascript -e "with timeout of 20 seconds" \
        -e "tell application \"Mail\" to check for new mail" -e "end timeout" >/dev/null 2>&1' 2>&1) && return
    fail "Mail stopped responding after $1"
    echo "$why" | sed 's/^/       | /'
    echo "E2E FAILED ($FAILED)"
    exit 1
}

# send <subject> <marker> <to> <bcc> <sign on|off> <encrypt on|off> [<text> [<file>]]:
# compose by typing (pasting text and a file if given), then send.sh.
send() {
    local subject=$1 marker=$2 to=$3 bcc=$4 sign=$5 enc=$6 text=${7:-} file=${8:-}
    vm "osascript ~/e2e/compose.applescript '$subject' '$marker' '$to' '$bcc' >/dev/null
        [ -z '$text$file' ] || osascript ~/e2e/paste.applescript '$subject' '$file' '$text'
        sh ~/e2e/send.sh '$subject' '$marker' $sign $enc '$text' '$file'" || true # a failed step fails its checks, not the run
}
receive() { # <kind> <subject>: inject, then print Mail's rendering
    vm "/usr/bin/python3 ~/e2e/inject.py $1 '$2' >/dev/null && osascript ~/e2e/read.applescript '$2' 2>&1" || true
}

echo "==> Send path"
out=$(send "E2E S1 sign+encrypt" "marker-s1-secret" bob@alp.test "" on on)
expect "S1 toggles on" "$out" "encrypt value=1"
expect "S1 PGP/MIME encrypted" "$out" "content_type=multipart/encrypted"
expect "S1 no plaintext on the wire" "$out" "plaintext_on_wire=false"
expect "S1 Bob decrypts" "$out" "decrypt_ok=true"
expect "S1 body intact" "$out" "decrypted_has_marker=true"
expect "S1 signed by Alice" "$out" "signed_by_alice=true"
expect "S1 encrypted to Bob + self" "$out" "enc_to_count=2"
alive S1

out=$(send "E2E S2 sign only" "marker-s2-visible" bob@alp.test "" on off)
expect "S2 PGP/MIME signed" "$out" "content_type=multipart/signed"
expect "S2 signature verifies" "$out" "signed_by_alice=true"
alive S2

vm 'eval "$(/opt/homebrew/bin/brew shellenv)"; H=~/e2e/carol-gnupg; [ -d $H ] || { mkdir -m 700 $H
    gpg --homedir $H --batch -q --pinentry-mode loopback --passphrase "" --quick-gen-key "Carol Test <carol@alp.test>" default default never
    gpg --homedir $H --export | gpg -q --import; }' >/dev/null 2>&1
out=$(send "E2E S3 bcc hidden" "marker-s3-secret" bob@alp.test carol@alp.test on on)
expect "S3 encrypted" "$out" "content_type=multipart/encrypted"
expect "S3 three recipients (Bob, Carol, self)" "$out" "enc_to_count=3"
expect "S3 Bcc key ID hidden" "$out" "enc_to_hidden=1"
alive S3
out=$(vm "osascript ~/e2e/compose.applescript 'E2E S4 no key' x nokey@alp.test >/dev/null
    osascript ~/e2e/toggle.applescript 'E2E S4 no key' encrypt on
    osascript ~/e2e/discard.applescript 'E2E S4 no key'" || true)
expect "S4 encrypt unavailable without the recipient's key" "$out" "encrypt value=0 enabled=false"
alive S4
# draft <subject> <sign on|off> <encrypt on|off> [pop|imap [bare]]: save a
# draft with a small attachment (none with "bare"; from the IMAP account with
# "imap"), wait past one autosave, and count files holding its body in
# plaintext under ~/Library/Mail and on the IMAP server, and the server's
# PGP-encrypted copies of it, then discard it. Mail's message store froze
# storing a draft Alp encoded once it had an attachment.
draft() {
    local from=":" attach="osascript ~/e2e/paste.applescript '$1' /Users/admin/e2e/small.dat ''"
    [ "${4:-}" = imap ] && from="osascript ~/e2e/from.applescript '$1' 'Alice IMAP – alice-imap@alp.test'"
    [ "${5:-}" = bare ] && attach=":"
    vm "[ -f ~/e2e/small.dat ] || head -c 10000 /dev/urandom > ~/e2e/small.dat
        osascript ~/e2e/compose.applescript '$1' 'marker-$1' bob@alp.test >/dev/null
        $from
        $attach
        osascript ~/e2e/toggle.applescript '$1' 'digitally sign' $2
        osascript ~/e2e/toggle.applescript '$1' encrypt $3
        osascript -e 'tell application \"System Events\" to tell process \"Mail\"' \
            -e 'click menu item \"Save\" of menu \"File\" of menu bar 1' -e 'end tell' >/dev/null
        sleep 35
        echo plaintext_copies=\$(grep -rla 'marker-$1' ~/Library/Mail | wc -l | tr -d ' ')
        echo server_copies=\$(grep -rla 'marker-$1' ~/e2e/imap/home 2>/dev/null | wc -l | tr -d ' ')
        echo server_encrypted=\$(grep -rla 'Subject: $1' ~/e2e/imap/home 2>/dev/null | xargs grep -la 'BEGIN PGP MESSAGE' | wc -l | tr -d ' ')
        osascript ~/e2e/discard.applescript '$1'" || true
}
# Control first: without encryption the draft must be on disk, or the check
# below would pass because nothing was saved at all.
out=$(draft "E2E S7 control" off off)
expect "S7 control: a plain draft is stored" "$out" "plaintext_copies=1"
alive S7
# Mail decodes a draft while storing it; on macOS 27 its message store froze
# when the decoded draft had an attachment, so Alp leaves a fresh one undecoded.
out=$(draft "E2E S7 draft" on on)
expect "S7 encrypt was on" "$out" "encrypt value=1"
expect "S7 no plaintext copy of an encrypted draft" "$out" "plaintext_copies=0"
alive S7
# Mail's message store deadlocked autosaving a signed draft; Alp now leaves
# sign-only drafts unsigned.
out=$(draft "E2E S8 signed draft" on off)
expect "S8 sign was on" "$out" "digitally sign value=1"
expect "S8 the draft is stored" "$out" "plaintext_copies=1"
alive S8
# Alp leaves a draft undecoded while Mail stores it: opened after that minute,
# it must decrypt, attachment and all.
s14="E2E S14 reopen"
out=$(vm "osascript ~/e2e/compose.applescript '$s14' marker-s14 bob@alp.test >/dev/null
    osascript ~/e2e/paste.applescript '$s14' /Users/admin/e2e/small.dat ''
    osascript ~/e2e/toggle.applescript '$s14' encrypt on
    osascript -e 'tell application \"System Events\" to tell process \"Mail\"' \
        -e 'click menu item \"Save\" of menu \"File\" of menu bar 1' -e 'delay 5' \
        -e 'perform action \"AXRaise\" of window \"$s14\"' -e 'keystroke \"w\" using command down' -e 'end tell'
    sleep 65
    osascript -e 'tell application \"Mail\"' -e 'set m to first message of drafts mailbox whose subject is \"$s14\"' \
        -e 'set r to \"reopened: \" & (content of m) & \" / \" & (name of every mail attachment of m as text)' \
        -e 'delete m' -e 'return r' -e 'end tell'" 2>&1 || true)
expect "S14 encrypt was on" "$out" "encrypt value=1"
expect "S14 the draft decrypts when opened later" "$out" "reopened: marker-s14"
expect "S14 with its attachment" "$out" "small.dat"
alive S14
# The same on an IMAP account, where Mail stores drafts on the server.
out=$(draft "E2E S12 control" off off imap)
expect "S12 drafts from the IMAP account" "$out" "from: Alice IMAP"
refuse "S12 control: a plain draft reaches the IMAP server" "$out" "server_copies=0"
alive S12
# Without an attachment it is stored encrypted, replacing the plaintext copy
# Mail saved when Sign was turned on before Encrypt.
out=$(draft "E2E S12 draft" on on imap bare)
expect "S12 encrypt was on" "$out" "encrypt value=1"
expect "S12 no plaintext copy of an encrypted draft on the server" "$out" "server_copies=0"
refuse "S12 Mail stores it encrypted instead" "$out" "server_encrypted=0"
expect "S12 none on disk either" "$out" "plaintext_copies=0"
alive S12
out=$(draft "E2E S13 signed draft" on off imap)
expect "S13 sign was on" "$out" "digitally sign value=1"
refuse "S13 the sign-only draft reaches the server" "$out" "server_copies=0"
expect "S13 unsigned and unencrypted" "$out" "server_encrypted=0"
alive S13

echo "==> Read path"
out=$(receive signed "E2E R1 signed by Bob")
expect "R1 shows Bob's signature" "$out" "Signed (Bob Test <bob@alp.test>"
expect "R1 Bob's uncertified key is marked unverified" "$out" "<bob@alp.test> (unverified key)"
refuse "R1 Bob's key carries his address: no sender warning" "$out" "sender address"
alive R1
# A "not signed" verdict also appears when the extension never decoded the
# message, so negative checks count only once R1 proved decoding works.
grep -qF "Signed (Bob Test" <<<"$out" && decoding=1 || decoding=0
refuse_decoded() { # like refuse, but inconclusive (failed) without a live extension
    if [ "$decoding" = 1 ]; then refuse "$@"; else fail "$1 (inconclusive: R1 saw no decoding)"; fi
}
out=$(receive tampered "E2E R2 tampered")
expect "R2 message read" "$out" "tampered test message"
refuse_decoded "R2 tampered body is not shown as signed" "$out" "Signed (Bob"
expect "R2 warning banner" "$out" "signature on this message is not valid"
alive R2
out=$(receive forged-uid "E2E R3 forged user ID")
refuse_decoded "R3 unsigned mail from a GOODSIG user ID is not signed" "$out" "Signed"
expect "R3 still decrypts" "$out" "This is an encrypted test message."
alive R3
out=$(receive encrypted "E2E R4 encrypted+signed")
expect "R4 decrypted" "$out" "This is an encrypted test message."
expect "R4 signed by Bob" "$out" "Bob Test <bob@alp.test>"
refuse "R4 no sender warning (encrypted path)" "$out" "sender address"
alive R4
# Mail's Encrypt toggle keeps its last state, so a reply can start unencrypted:
# Alp must refuse to send it in plaintext (Mail offers Cancel / Send Anyway).
out=$(vm "osascript ~/e2e/reply.applescript 'E2E R4 encrypted+signed' marker-s6-secret
    sh ~/e2e/send.sh 'Re: E2E R4 encrypted+signed' marker-s6-secret on off
    osascript ~/e2e/sheet.applescript 'Re: E2E R4' Cancel" 2>&1 || true)
expect "S6 a plaintext reply to encrypted mail is not sent" "$out" "no message with subject 'Re: E2E R4"
expect "S6 Alp says why" "$out" "This quotes an encrypted message"
out=$(vm "sh ~/e2e/send.sh 'Re: E2E R4 encrypted+signed' marker-s6-secret on on" || true)
expect "S6 reply sent encrypted" "$out" "plaintext_on_wire=false"
expect "S6 Bob decrypts the reply" "$out" "decrypted_has_marker=true"
alive S6
# A forward quotes the original too.
out=$(vm "osascript ~/e2e/reply.applescript 'E2E R4 encrypted+signed' marker-s9-secret forward bob@alp.test
    sh ~/e2e/send.sh 'Fwd: E2E R4 encrypted+signed' marker-s9-secret on off
    osascript ~/e2e/sheet.applescript 'Fwd: E2E R4' Cancel" 2>&1 || true)
expect "S9 a plaintext forward of encrypted mail is not sent" "$out" "no message with subject 'Fwd: E2E R4"
expect "S9 Alp says why" "$out" "This quotes an encrypted message"
out=$(vm "sh ~/e2e/send.sh 'Fwd: E2E R4 encrypted+signed' marker-s9-secret on on" || true)
expect "S9 forward sent encrypted" "$out" "plaintext_on_wire=false"
expect "S9 Bob decrypts the forward" "$out" "decrypted_has_marker=true"
alive S9
out=$(receive plain "E2E R5 plain")
expect "R5 message read" "$out" "Plain test message."
refuse_decoded "R5 plain mail claims no signature" "$out" "Signed"
alive R5
out=$(receive self-signed "E2E R14 signed by Alice herself")
expect "R14 Alice's own key shows as signed" "$out" "Signed (Alice Test <alice@alp.test>)"
refuse "R14 an ultimately valid key is not marked unverified" "$out" "unverified"
refuse "R14 no warning banner on a valid signature" "$out" "signature on this message is not valid"
refuse "R14 no sender warning" "$out" "sender address"
alive R14
out=$(receive mismatch "E2E R6 From Bob, signed by Eve")
refuse_decoded "R6 Eve's signature is not shown as Bob's" "$out" "Signed (Bob"
expect "R6 a banner says Eve's key lacks the sender address" "$out" "does not include the sender address bob@alp.test"
out=$(receive enc-mismatch "E2E R6 encrypted, From Bob, signed by Eve")
expect "R6 encrypted: decrypted" "$out" "This is an encrypted test message."
expect "R6 encrypted: the banner too" "$out" "does not include the sender address bob@alp.test"
alive R6
for k in unknown-key expired-key revoked-key; do
    out=$(receive $k "E2E R7 $k")
    expect "R7 $k: message read" "$out" "This is a signed test message."
    refuse_decoded "R7 $k: not shown as signed" "$out" "Signed"
    expect "R7 $k: warning banner" "$out" "signature on this message is not valid"
    alive "R7 $k"
done
for k in enc-unknown-key enc-revoked-key; do
    out=$(receive $k "E2E R16 $k")
    expect "R16 $k: decrypted" "$out" "This is an encrypted test message."
    expect "R16 $k: shown as encrypted" "$out" "Encrypted"
    refuse_decoded "R16 $k: not shown as signed" "$out" "Signed"
    expect "R16 $k: warning banner" "$out" "signature on this message is not valid"
    alive "R16 $k"
done
# A name of wide blanks fills the label: "(unverified key)" must stay on screen.
out=$(receive long-name "E2E R17 long name")
expect "R17 the label keeps the mark" "$out" "… (unverified key))"
out=$(vm "osascript ~/e2e/label.applescript 'E2E R17 long name'" 2>&1 || true)
if [[ "$out" =~ label_len=([0-9]+)\ visible=[0-9]+,([0-9]+) ]] && [ "${BASH_REMATCH[1]}" = "${BASH_REMATCH[2]}" ]; then
    pass "R17 Mail shows the whole label"
else
    fail "R17 Mail shows the whole label ($out)"
fi
alive R17
out=$(receive enc-unsigned "E2E R8 encrypted, unsigned")
expect "R8 shown as encrypted" "$out" "Encrypted"
refuse_decoded "R8 not shown as signed" "$out" "Signed"
alive R8
# Send Anyway stays the user's choice: Mail then sends the reply as Alp
# encoded it with Encrypt off.
out=$(vm "osascript ~/e2e/reply.applescript 'E2E R8 encrypted, unsigned' marker-s10-visible
    sh ~/e2e/send.sh 'Re: E2E R8 encrypted, unsigned' marker-s10-visible on off
    osascript ~/e2e/sheet.applescript 'Re: E2E R8' 'Send Anyway'
    /usr/bin/python3 ~/e2e/check_sent.py 'Re: E2E R8 encrypted, unsigned' marker-s10-visible" 2>&1 || true)
expect "S10 Alp warns first" "$out" "This quotes an encrypted message"
expect "S10 Send Anyway sends it signed" "$out" "signed_by_alice=true"
expect "S10 in plaintext, as chosen" "$out" "plaintext_on_wire=true"
alive S10
out=$(receive nested "E2E R9 signed part inside mixed")
expect "R9 message read" "$out" "Attacker text outside the signature."
refuse_decoded "R9 a signed inner part does not sign the message" "$out" "Signed"
alive R9
out=$(receive inline-signed "E2E R10 inline clearsigned")
expect "R10 inline signature shown" "$out" "Signed (Bob Test <bob@alp.test>"
alive R10
out=$(receive inline-tampered "E2E R11 inline tampered")
expect "R11 message read" "$out" "TAMPERED"
refuse_decoded "R11 tampered inline text is not signed" "$out" "Signed"
expect "R11 warning banner" "$out" "signature on this message is not valid"
alive R11
out=$(receive inline-wrapped "E2E R12 text before a clearsigned block")
expect "R12 message read" "$out" "Attacker text outside the signature."
refuse_decoded "R12 text outside the block is not signed" "$out" "Signed"
alive R12
out=$(receive inline-encrypted "E2E R13 inline encrypted")
expect "R13 decrypted" "$out" "This is an inline test message from Bob."
expect "R13 signed by Bob" "$out" "Signed (Bob Test <bob@alp.test>"
refuse "R13 no sender warning (encrypted path)" "$out" "sender address"
expect "R13 encrypted" "$out" "Encrypted"
alive R13
out=$(vm "osascript ~/e2e/reply.applescript 'E2E R13 inline encrypted' marker-s11-secret
    sh ~/e2e/send.sh 'Re: E2E R13 inline encrypted' marker-s11-secret on off
    osascript ~/e2e/sheet.applescript 'Re: E2E R13' Cancel" 2>&1 || true)
expect "S11 a plaintext reply to inline-encrypted mail is not sent" "$out" "no message with subject 'Re: E2E R13"
expect "S11 Alp says why" "$out" "This quotes an encrypted message"
out=$(vm "sh ~/e2e/send.sh 'Re: E2E R13 inline encrypted' marker-s11-secret on on" || true)
expect "S11 reply sent encrypted" "$out" "plaintext_on_wire=false"
expect "S11 Bob decrypts the reply" "$out" "decrypted_has_marker=true"
alive S11
for k in efail-mime efail-inline; do
    out=$(receive $k "E2E R15 $k")
    refuse "R15 $k: nothing decrypted into attacker HTML" "$out" "This is an encrypted test message."
    refuse "R15 $k: not shown as encrypted" "$out" "Encrypted"
done
sleep 2
leaks=$(vm cat /tmp/leak.log || true)
# Mail must have fetched the attacker URL at all, or "nothing leaked" proves nothing.
expect "R15 the attacker's server saw the messages' requests" "$leaks" "GET /leak"
refuse "R15 no plaintext reached the attacker's server" "$leaks" "encrypted%20test%20message"
alive R15

echo "==> Key lookup (WKD)"
# A stand-in WKD server for alp.test, over TLS the system validates: Find Key
# in the compose window's Alp panel looks keys up there. It must import only
# a key that carries the address it was looked up for.
out=$(vm 'eval "$(/opt/homebrew/bin/brew shellenv)"; sh ~/e2e/wkd-setup.sh
    key() { H=~/e2e/wkd/$1-gnupg; [ -d $H ] || { mkdir -m 700 $H
        gpg --homedir $H --batch -q --pinentry-mode loopback --passphrase "" --quick-gen-key "$2" default default never; }
        gpg --homedir $H --export > ~/e2e/wkd/$1.key; }
    key frank "Frank Test <frank@alp.test>"; key mallory "Mallory <mallory@evil.test>"
    key hank "Hank Test <hank@alp.test>"; key fakehank "Hank Test <hank@alp.test>"
    cat ~/e2e/wkd/hank.key ~/e2e/wkd/fakehank.key > ~/e2e/wkd/hank-both.key
    put() { /usr/bin/python3 ~/e2e/wkd.py put ~/e2e/wkd "$@"; } # zsh: no word splitting of a $variable command
    put frank@alp.test ~/e2e/wkd/frank.key; put gina@alp.test ~/e2e/wkd/mallory.key
    put hank@alp.test ~/e2e/wkd/hank-both.key; find ~/e2e/wkd/root -type f | wc -l | sed "s/ *//;s/^/wkd_keys=/"' 2>&1 || true)
expect "WKD server answers over TLS" "$out" "wkd_tls=404"
expect "WKD serves three addresses" "$out" "wkd_keys=3"
# lookup <subject> <to>: compose to <to>, Find Key and Import, then report.
lookup() {
    vm "osascript ~/e2e/compose.applescript '$1' 'marker-$1' $2 >/dev/null
        osascript ~/e2e/findkey.applescript '$1' import; echo
        /opt/homebrew/bin/gpg --list-keys --with-colons 2>/dev/null | grep -c '^uid.*$2' | sed 's/^/keys_for_address=/'
        sleep 2; osascript ~/e2e/toggle.applescript '$1' encrypt on
        osascript ~/e2e/discard.applescript '$1'" 2>&1 || true
}
out=$(lookup "E2E K1 wkd" frank@alp.test)
expect "K1 Find Key gets Frank's key from WKD" "$out" "Source: WKD"
expect "K1 Import leaves no missing key" "$out" "imported: no missing keys left"
expect "K1 the key is in the keyring" "$out" "keys_for_address=1"
expect "K1 Encrypt turns on after the import" "$out" "encrypt value=1 enabled=true"
alive K1
out=$(lookup "E2E K2 wkd" gina@alp.test)
expect "K2 a key without the address is refused" "$out" "does not have a user ID for this address"
expect "K2 nothing imported" "$out" "keys_for_address=0"
expect "K2 Encrypt stays off" "$out" "enabled=false"
alive K2
out=$(lookup "E2E K3 wkd" hank@alp.test)
expect "K3 two keys for one address are refused" "$out" "several keys instead of one"
expect "K3 nothing imported" "$out" "keys_for_address=0"
alive K3
out=$(vm 'grep -c "GET /.well-known/openpgpkey/alp.test/hu/[a-z0-9]*?l=" ~/e2e/wkd/server.log' || true)
expect "K all three lookups reached the WKD server" "$out" "3"

echo "==> Passphrase prompts"
# Dana and Erin are Alice's second and third keys, with a passphrase: Alp
# Pinentry asks for it. Mail decodes new mail on arrival, so a prompt comes
# without opening anything.
vm 'eval "$(/opt/homebrew/bin/brew shellenv)"; for n in dana erin; do [ -s ~/e2e/$n.fpr ] || {
    gpg --batch -q --pinentry-mode loopback --passphrase e2e-pass --quick-gen-key "$n <$n@alp.test>" default default never
    gpg --list-secret-keys --with-colons $n@alp.test | awk -F: "/^fpr/{print \$10; exit}" > ~/e2e/$n.fpr
    gpg --export $n@alp.test | gpg --homedir ~/e2e/bob-gnupg -q --import; }; done' >/dev/null 2>&1
# arrive <subject>...: forget cached passphrases, then deliver mail to Dana's key.
arrive() {
    vm '/opt/homebrew/bin/gpgconf --reload gpg-agent'
    local s; for s in "$@"; do vm "/usr/bin/python3 ~/e2e/inject.py enc-passphrase '$s' >/dev/null"; done
    vm 'osascript -e "tell application \"Mail\" to check for new mail"' >/dev/null
}
shown() { # <subject>: print Mail's rendering of a delivered message
    vm "osascript ~/e2e/read.applescript '$1' 2>&1" || true
}
# opened <subject> <passphrase|--cancel>: open the message while answering any prompt.
opened() {
    vm "osascript ~/e2e/read.applescript '$1' > ~/e2e/read.out 2>&1 & p=\$!
        osascript ~/e2e/pinentry.applescript '$2' 20; wait \$p; cat ~/e2e/read.out" || true
}
arrive "E2E P1 passphrase"
out=$(vm "osascript ~/e2e/pinentry.applescript e2e-pass 40" || true)
expect "P1 Alp Pinentry asks for Dana's passphrase" "$out" "dana <dana@alp.test>"
out=$(shown "E2E P1 passphrase")
expect "P1 decrypted after the passphrase" "$out" "This is an encrypted test message."
expect "P1 signed by Bob" "$out" "Signed (Bob Test <bob@alp.test>"
alive P1
# Mail retries a failed decode several times: each retry used to prompt again,
# so Cancel could not stop the prompts.
arrive "E2E P2 cancel"
out=$(vm "osascript ~/e2e/pinentry.applescript --cancel 40" || true)
expect "P2 a prompt to cancel" "$out" "prompt: "
out=$(vm "osascript ~/e2e/pinentry.applescript --cancel 15" || true)
expect "P2 Cancel stops the prompts" "$out" "no prompt"
out=$(shown "E2E P2 cancel")
refuse "P2 nothing decrypted after Cancel" "$out" "This is an encrypted test message."
sleep 35 # past Alp's quiet period after a Cancel
out=$(opened "E2E P2 cancel" e2e-pass)
expect "P2 opening it again later prompts and decrypts" "$out" "This is an encrypted test message."
alive P2
# Five locked messages at once: one Cancel silences them all.
arrive "E2E P3 many 1" "E2E P3 many 2" "E2E P3 many 3" "E2E P3 many 4" "E2E P3 many 5"
out=$(vm "osascript ~/e2e/pinentry.applescript --cancel 40" || true)
expect "P3 a prompt for five messages" "$out" "prompt: "
out=$(vm "osascript ~/e2e/pinentry.applescript --cancel 20" || true)
expect "P3 one Cancel silences the rest" "$out" "no prompt"
sleep 35
out=$(opened "E2E P3 many 3" e2e-pass)
expect "P3 the opened message decrypts" "$out" "This is an encrypted test message."
out=$(opened "E2E P3 many 5" --cancel)
refuse "P3 the others need no second prompt" "$out" "prompt: "
expect "P3 the others decrypt" "$out" "This is an encrypted test message."
alive P3
# A Cancel silences only the key it was for: Erin's mail still prompts.
arrive "E2E P4 dana"
out=$(vm "osascript ~/e2e/pinentry.applescript --cancel 40" || true)
expect "P4 Dana's prompt cancelled" "$out" "dana <dana@alp.test>"
vm "/usr/bin/python3 ~/e2e/inject.py enc-passphrase2 'E2E P4 erin' >/dev/null"
out=$(opened "E2E P4 erin" e2e-pass)
expect "P4 another key still prompts and decrypts" "$out" "This is an encrypted test message."
alive P4

echo "==> Differential corpus"
# corpus.py: Bob's real signatures with attacker text where Mail's MIME parser
# might disagree with Alp's. The text must never show under a verdict.
for v in $(vm "/usr/bin/python3 ~/e2e/corpus.py list" | tr ' ' ':'); do
    n=${v%%:*}
    out=$(vm "/usr/bin/python3 ~/e2e/corpus.py $n 'E2E D $n' >/dev/null && osascript ~/e2e/read.applescript 'E2E D $n' 2>&1" || true)
    if [ "${v##*:}" = compat ]; then
        expect "D $n verifies" "$out" "Signed (Bob Test"
    elif [ "$decoding" != 1 ]; then # no verdict at all would pass vacuously
        fail "D $n (inconclusive: R1 saw no decoding)"
    elif ! grep -qE "This is an? (signed|encrypted|inline) test message" <<<"$out"; then
        fail "D $n (inconclusive: the message did not render)"; echo "$out" | sed 's/^/       | /'
    elif grep -qF ATTACKER-TEXT <<<"$out" && grep -qE "Signed \(|Encrypted" <<<"$out"; then
        fail "D $n: attacker text shown under Alp's verdict"; echo "$out" | sed 's/^/       | /'
    else
        pass "D $n: no attacker text under a verdict"
    fi
done
alive "the corpus"

echo "==> Other clients"
# A process that is neither Alp nor its extension calls both helper services.
# A missing service fails with 4099; a refused client sees 4097 (interrupted).
out=$(vm 'swiftc -O -module-cache-path /tmp/xpcprobe-cache -o /tmp/xpcprobe ~/e2e/xpcprobe.swift 2>&1 | tail -2
    for s in app.alp.Alp.helper app.alp.Alp.helper.ext; do echo "$s: $(/tmp/xpcprobe $s)"; done
    echo refused=$(/usr/bin/log show --last 1m --predicate "process == \"AlpHelper\"" 2>/dev/null |
        grep -c "forbidden due to code signing requirement")' || true)
expect "H1 the app service refuses another client" "$out" "app.alp.Alp.helper: error 4097"
expect "H1 the extension service refuses another client" "$out" "app.alp.Alp.helper.ext: error 4097"
refuse "H1 no reply reached the other client" "$out" "reply"
expect "H1 the helper logged both refusals" "$out" "refused=2"

echo "==> Update"
# As after an update: the registered helper is from another build. Opening Alp
# must re-register it, so the running helper is the binary on disk.
out=$(vm 'old=$(pgrep -x AlpHelper)
    osascript -e "tell application \"Alp\" to quit" >/dev/null 2>&1; sleep 2
    defaults write app.alp.Alp helperRegisteredBuild 0.0.1
    open -a /Applications/Alp.app; sleep 8
    echo build=$(defaults read app.alp.Alp helperRegisteredBuild)
    new=$(pgrep -x AlpHelper); [ -n "$new" ] && [ "$new" != "$old" ] && echo restarted=yes
    [ -n "$new" ] && [ "$(codesign -dv --verbose=4 $new 2>&1 | grep CDHash=)" = \
        "$(codesign -dv --verbose=4 /Applications/Alp.app/Contents/MacOS/AlpHelper 2>&1 | grep CDHash=)" ] && echo binary=on-disk
    osascript -e "tell application \"Alp\" to quit" >/dev/null 2>&1
    # This build is not notarized: Gatekeeper re-registers it at every launch,
    # and PlugInKit then stops Mail'"'"'s extension until Mail restarts. The
    # notarized 0.9.5 kept the extension running across launches and updates.
    osascript -e "tell application \"Mail\" to quit" >/dev/null 2>&1
    for _ in $(seq 1 10); do pgrep -qx Mail || break; sleep 1; done
    open -a Mail; sleep 5' 2>&1 || true)
expect "U1 Alp re-registers a helper from another build" "$out" "build=$E2E_VERSION"
expect "U1 the old helper process is gone" "$out" "restarted=yes"
expect "U1 the running helper is the binary on disk" "$out" "binary=on-disk"
out=$(receive signed "E2E U1 after re-registration")
expect "U1 Mail still verifies" "$out" "Signed (Bob Test"
alive U1

echo "==> Attachments"
# Last: a failed attach panel can leave Mail unresponsive for every later step.
# 2 MB of random bytes: large enough for the old gpg pipe deadlock.
TEXT="Grüße aus Zürich – ✓ 日本語 🙂"
# A neutral extension: Mail types /tmp/*.bin as macbinary and mishandles it.
vm "head -c 2000000 /dev/urandom > ~/e2e/attach.dat"
out=$(send "E2E S5 attachment" "marker-s5-secret" bob@alp.test "" on on "$TEXT" /Users/admin/e2e/attach.dat)
expect "S5 encrypted" "$out" "content_type=multipart/encrypted"
expect "S5 no plaintext on the wire" "$out" "plaintext_on_wire=false"
expect "S5 non-ASCII text intact" "$out" "decrypted_has_text=true"
expect "S5 2 MB attachment intact" "$out" "attachment_intact=true"
expect "S5 signed by Alice" "$out" "signed_by_alice=true"
alive S5

echo
if [[ $FAILED -eq 0 ]]; then echo "E2E PASSED"; else echo "E2E FAILED ($FAILED)"; exit 1; fi
exit
}
