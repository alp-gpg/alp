-- osascript reply.applescript <subject> <body>
-- Replies to the inbox message with <subject> by typing, like a user; the
-- draft window is then titled "Re: <subject>".
on run argv
	set {subj, bodyText} to {item 1 of argv, item 2 of argv}
	do shell script "osascript " & quoted form of (POSIX path of (path to home folder) & "e2e/front.applescript")
	tell application "Mail"
		open (first message of inbox whose subject is subj)
	end tell
	delay 3
	tell application "System Events" to tell process "Mail"
		perform action "AXRaise" of (first window whose name starts with subj)
		keystroke "r" using command down
		delay 3
		keystroke bodyText
		key code 53 -- Escape: no autocorrect panel
		delay 4
	end tell
end run
