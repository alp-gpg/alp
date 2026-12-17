-- osascript reply.applescript <subject> <body> [forward <to>]
-- Replies to (or forwards to <to>) the inbox message with <subject> by typing,
-- like a user; the draft window is then titled "Re: <subject>" ("Fwd: …").
on run argv
	set {subj, bodyText} to {item 1 of argv, item 2 of argv}
	set fwd to (count of argv) > 3 and item 3 of argv is "forward"
	do shell script "osascript " & quoted form of (POSIX path of (path to home folder) & "e2e/front.applescript")
	tell application "Mail"
		open (first message of inbox whose subject is subj)
	end tell
	delay 3
	tell application "System Events" to tell process "Mail"
		perform action "AXRaise" of (first window whose name starts with subj)
		if fwd then
			keystroke "f" using {shift down, command down}
			delay 3
			-- Focus starts in To and moves only with Tab. Here the tab order runs
			-- through the toolbar buttons before the body (five on 27): stop at the body.
			keystroke (item 4 of argv)
			delay 0.5
			set inBody to false
			repeat 15 times
				keystroke tab
				delay 0.3
				if role of (value of attribute "AXFocusedUIElement") is "AXWebArea" then
					set inBody to true
					exit repeat
				end if
			end repeat
			if not inBody then error "forward: the message body never got focus"
		else
			keystroke "r" using command down
			delay 3
		end if
		keystroke bodyText
		key code 53 -- Escape: no autocorrect panel
		delay 4
	end tell
end run
