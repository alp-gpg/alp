-- osascript label.applescript <subject>
-- Opens the inbox message with <subject> and prints how much of Alp's
-- "Signed (…)" label Mail shows: "label_len=<n> visible=<from>,<count>".
on walk(el, depth)
	tell application "System Events"
		try
			set v to value of el
			if v is not missing value and (v as text) contains "Signed (" then
				set r to value of attribute "AXVisibleCharacterRange" of el
				return "label_len=" & (length of (v as text)) & " visible=" & (item 1 of r) & "," & (item 2 of r)
			end if
		end try
		if depth < 30 then
			try
				repeat with k in (UI elements of el)
					set found to my walk(k, depth + 1)
					if found is not "" then return found
				end repeat
			end try
		end if
	end tell
	return ""
end walk

on run argv
	set subj to item 1 of argv
	do shell script "osascript " & quoted form of (POSIX path of (path to home folder) & "e2e/front.applescript")
	tell application "Mail" to open (first message of inbox whose subject is subj)
	delay 4
	tell application "System Events" to tell process "Mail"
		set w to first window whose name starts with subj
		set found to my walk(w, 0)
		perform action "AXRaise" of w
		keystroke "w" using command down
	end tell
	if found is "" then return "no label"
	return found
end run
