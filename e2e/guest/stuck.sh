#!/bin/sh
# stuck.sh: exit 1 if Mail's message store is deadlocked (its writer thread
# waits on an attachment fetch that waits on the writer). Prints the evidence.
P=$(pgrep -x Mail) || exit 0
sudo -n spindump "$P" 2 10 -o /tmp/mail.spin >/dev/null 2>&1 || exit 0
grep -q immediatelyWriteAttachmentsForMessage /tmp/mail.spin && grep -q commitFlagsForMessage /tmp/mail.spin || exit 0
echo "Mail message store deadlocked; newest stored messages:"
find ~/Library/Mail -name '*.emlx' -print0 | xargs -0 ls -t | head -3 | while IFS= read -r f; do
    echo "  $(grep -m1 '^Subject:' "$f") / $(grep -m1 '^Content-Type:' "$f" | cut -c1-50)"
done
exit 1
