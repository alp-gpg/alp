#!/bin/sh
# send.sh <draft-subject> <marker> <sign on|off> <encrypt on|off> [<text> [<file>]]
# Sets the toggles of the open draft, sends it, and prints what reached the
# wire. Never presses Send unless both toggles were found and set: a harness
# that cannot see them would otherwise send plaintext and report it as Alp's.
subject=$1 marker=$2 sign=$3 enc=$4 text=${5:-} file=${6:-}
# Callers compose first; no window titled $subject means compose failed.
osascript -e "tell application \"System Events\" to tell process \"Mail\" to exists window \"$subject\"" | grep -q true ||
    { echo "ABORTED: no draft window '$subject', not sending"; exit 0; }
t1=$(osascript ~/e2e/toggle.applescript "$subject" 'digitally sign' "$sign"); echo "$t1"
t2=$(osascript ~/e2e/toggle.applescript "$subject" 'encrypt' "$enc"); echo "$t2"
case "$t1 $t2" in *missing*|*MISMATCH*) echo 'ABORTED: toggles not as wanted, not sending'; exit 0 ;; esac
osascript ~/e2e/send.applescript "$subject" >/dev/null
if [ -n "$file" ]; then
    exec /usr/bin/python3 ~/e2e/check_sent.py "$subject" "$marker" "$text" "$(shasum -a 256 "$file" | cut -d' ' -f1)"
elif [ -n "$text" ]; then
    exec /usr/bin/python3 ~/e2e/check_sent.py "$subject" "$marker" "$text"
fi
exec /usr/bin/python3 ~/e2e/check_sent.py "$subject" "$marker"
