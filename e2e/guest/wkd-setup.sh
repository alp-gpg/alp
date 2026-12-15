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
    # sudo: run it in the GUI session and answer the dialog.
    sudo -n launchctl asuser "$(id -u)" sudo -u "$(id -un)" /usr/bin/security add-trusted-cert -r trustRoot \
        -k ~/Library/Keychains/login.keychain-db $D/ca.crt </dev/null >$D/trust.log 2>&1 &
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        sleep 1
        osascript -e 'tell application "System Events" to tell process "SecurityAgent"' \
            -e 'set value of text field 2 of window 1 to "admin"' \
            -e 'click button "Update Settings" of window 1' -e 'end tell' >/dev/null 2>&1 && break
    done
    wait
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
