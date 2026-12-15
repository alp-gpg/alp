-- osascript findkey.applescript <draft-subject> [import]
-- In the draft's Alp panel, opens Missing Public Keys, presses Find Key for
-- the (one) recipient, waits for the result and prints its text; with
-- "import", presses Import when a key was found.
-- The panel's buttons have no accessible names (Mail hosts the extension's
-- view remotely), so they are found by position: Copy, Find Key; then
-- Cancel, Import.
on texts(p)
	tell application "System Events"
		set AppleScript's text item delimiters to " | "
		return (value of every static text of group 1 of p) as text
	end tell
end texts

on run argv
	set subj to item 1 of argv
	set wantImport to (count of argv) > 1 and item 2 of argv is "import"
	tell application "System Events" to tell process "Mail"
		set w to window subj
		perform action "AXRaise" of w
		set alp to (first button of toolbar 1 of w whose description is "AlpExtension")
		if not (exists pop over 1 of alp) then click alp
		delay 2
		click button 1 of group 1 of pop over 1 of alp -- Missing keys warning
		delay 2
		set keys to pop over 1 of group 1 of pop over 1 of alp
		click button 2 of group 1 of keys -- Find Key
		set t to ""
		repeat 40 times
			delay 0.5
			set t to my texts(keys)
			if (count of buttons of group 1 of keys) > 0 and (t contains "Source:" or (count of buttons of group 1 of keys) is 1) then exit repeat
		end repeat
		if wantImport and t contains "Source:" then
			click button 2 of group 1 of keys -- Import
			delay 3
			-- With every recipient's key present, the warning and its panel go away.
			if not (exists keys) then set t to t & linefeed & "imported: no missing keys left"
		end if
		key code 53 -- Escape closes the panels
		delay 0.5
		key code 53
	end tell
	return t
end run
