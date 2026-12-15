-- osascript sheet.applescript <window-name-prefix> <button>
-- Prints the text of the window's sheet (Alp's refusal to send), then presses <button>.
on run argv
	tell application "System Events" to tell process "Mail"
		set s to sheet 1 of (first window whose name starts with (item 1 of argv))
		set t to value of every static text of s
		click button (item 2 of argv) of s
		return t
	end tell
end run
