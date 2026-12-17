-- osascript discard.applescript <subject>
-- Closes the draft window and discards it. Clicks the save sheet's button by
-- name, if a sheet appears at all (none after an explicit save); a blind
-- ⌘D would start Dictation, whose modal prompt blocks every AppleEvent.
-- First dismisses Alp's refusals to save an encrypted draft (one per save)
-- and prints them.
on run argv
	set subj to item 1 of argv
	set refusals to {}
	tell application "System Events" to tell process "Mail"
		set w to first window whose name starts with subj
		perform action "AXRaise" of w
		-- Closing can trigger one more save, so one more refusal: retry.
		repeat 3 times
			repeat while (exists sheet 1 of w) and (exists button "OK" of sheet 1 of w)
				set end of refusals to value of static text -1 of sheet 1 of w
				click button "OK" of sheet 1 of w
				delay 0.5
			end repeat
			if not (exists w) then exit repeat
			-- Dismissing a sheet can leave another window key: ⌘W must close this one.
			perform action "AXRaise" of w
			delay 0.3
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
			delay 1
			if not (exists w) then exit repeat
		end repeat
	end tell
	return refusals
end run
