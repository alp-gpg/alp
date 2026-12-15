-- osascript from.applescript <draft-subject> <From menu item>
-- Picks the sending account in the draft's From pop-up.
on run argv
	tell application "System Events" to tell process "Mail"
		set p to pop up button 1 of window (item 1 of argv)
		click p
		delay 1
		click menu item (item 2 of argv) of menu 1 of p
		delay 3 -- Mail asks the extension for the encoding status again
		return "from: " & (value of p)
	end tell
end run
