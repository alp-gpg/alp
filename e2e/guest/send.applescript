-- osascript send.applescript <window>
on run argv
	do shell script "osascript " & quoted form of (POSIX path of (path to home folder) & "e2e/front.applescript")
	tell application "System Events" to tell process "Mail"
		perform action "AXRaise" of window (item 1 of argv)
		delay 0.5
		-- Alp's refusal to save an encrypted draft with an attachment blocks the
		-- window: dismiss it, as a user would, and print it. One can arrive
		-- just before the keystroke and swallow it: then send again.
		set refusals to {}
		set w to window (item 1 of argv)
		repeat 3 times
			repeat while (exists sheet 1 of w) and (exists button "OK" of sheet 1 of w)
				set end of refusals to value of static text -1 of sheet 1 of w
				click button "OK" of sheet 1 of w
				delay 0.5
			end repeat
			-- Dismissing a sheet can leave another window key.
			perform action "AXRaise" of w
			delay 0.3
			keystroke "d" using {command down, shift down}
			delay 3
			if not ((exists w) and (exists sheet 1 of w) and (exists button "OK" of sheet 1 of w)) then exit repeat
		end repeat
	end tell
	return refusals
end run
