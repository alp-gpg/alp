-- osascript send.applescript <window>
on run argv
	do shell script "osascript " & quoted form of (POSIX path of (path to home folder) & "e2e/front.applescript")
	tell application "System Events" to tell process "Mail"
		perform action "AXRaise" of window (item 1 of argv)
		delay 0.5
		keystroke "d" using {command down, shift down}
	end tell
	return "sent"
end run
