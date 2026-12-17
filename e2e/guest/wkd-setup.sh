#!/bin/sh
# wkd-setup.sh: serve WKD for alp.test (wkd.py, HTTPS on 127.0.0.1:443) with a
# throwaway CA this VM's user trusts, and point openpgpkey.alp.test at it.
# Alp is unchanged: it does real WKD over TLS the system validates.
# Prints wkd_tls=404 once a TLS request to the server succeeds.
D=~/e2e/wkd
if [ ! -f $D/leaf.crt ]; then
    mkdir -p $D/root && cd $D || exit 1
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj "/CN=Alp E2E WKD CA" \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=openpgpkey.alp.test" 2>/dev/null
    printf 'subjectAltName=DNS:openpgpkey.alp.test,DNS:alp.test\nextendedKeyUsage=serverAuth\n' > ext
    openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out leaf.crt -days 2 -extfile ext 2>/dev/null
    # Changing trust settings asks for the password in a dialog, even with
    # sudo: run it in the GUI session and answer the dialog (twice on macOS 27).
    sudo -n launchctl asuser "$(id -u)" sudo -u "$(id -un)" /usr/bin/security add-trusted-cert -r trustRoot \
        -k ~/Library/Keychains/login.keychain-db $D/ca.crt </dev/null >$D/trust.log 2>&1 &
    # Answer dialogs until security exits; after 30 s give up, so an unanswered
    # dialog fails the K checks instead of hanging the run. pgrep, not
    # kill -0: the job is root's sudo.
    for _ in $(seq 1 30); do
        sleep 1
        pgrep -f "security add-trusted-cert" >/dev/null || break
        # By role, not position: macOS 27 nests the fields in a group and
        # leaves the buttons unnamed. Return presses the default button.
        osascript -e 'tell application "System Events" to tell process "SecurityAgent"' \
            -e 'try' -e 'set f to first text field of group 1 of window 1 whose subrole is "AXSecureTextField"' \
            -e 'on error' -e 'set f to first text field of window 1 whose subrole is "AXSecureTextField"' -e 'end try' \
            -e 'set value of f to "admin"' -e 'set frontmost to true' -e 'set focused of f to true' \
            -e 'keystroke return' -e 'end tell' >/dev/null 2>&1 && sleep 1
    done
    sudo -n pkill -f "security add-trusted-cert -r trustRoot -k $HOME" 2>/dev/null
    grep -q openpgpkey.alp.test /etc/hosts || sudo -n sh -c 'echo "127.0.0.1 openpgpkey.alp.test alp.test" >> /etc/hosts'
    sudo -n dscacheutil -flushcache; sudo -n killall -HUP mDNSResponder
fi
# Not `pgrep || … &`: that backgrounds the whole list in a subshell that keeps
# the SSH session's output open, so the session never ends.
if ! pgrep -f "wkd.py serve" >/dev/null; then
    sudo -n nohup /usr/bin/python3 ~/e2e/wkd.py serve $D >$D/server.log 2>&1 </dev/null &
fi
sleep 1
curl -s --cacert $D/ca.crt -o /dev/null -w "wkd_tls=%{http_code}\n" https://openpgpkey.alp.test/.well-known/openpgpkey/alp.test/hu/none
