-- osascript discard.applescript <subject>
-- Closes the draft window and discards it. Clicks the save sheet's button by
-- name, if a sheet appears at all (none after an explicit save); a blind
-- ⌘D would start Dictation, whose modal prompt blocks every AppleEvent.
on run argv
	set subj to item 1 of argv
	tell application "System Events" to tell process "Mail"
		set w to first window whose name starts with subj
		perform action "AXRaise" of w
		keystroke "w" using command down
		delay 1.5
		try
			set s to sheet 1 of w
			repeat with label in {"Delete Draft", "Don’t Save", "Delete"}
				if exists (button label of s) then
					click button label of s
					exit repeat
				end if
			end repeat
		end try
	end tell
end run
