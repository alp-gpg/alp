-- osascript toggle.applescript <window> <encrypt|digitally sign> [on|off]
-- Mail's security toggles are a group (described "encrypt"/"digitally sign")
-- followed by its checkbox in the window's flattened element list. Mail sets
-- them itself once the extension answers, asynchronously, so wait until the
-- checkbox is enabled and unchanged for a second before setting it, then
-- verify. Prints "<group> value=<0|1> enabled=<bool>", plus " MISMATCH" when
-- the wanted state was not reached.
on readBox(winName, groupDesc)
	tell application "System Events" to tell process "Mail"
		perform action "AXRaise" of window winName
		set els to entire contents of front window
		repeat with i from 1 to (count of els)
			try
				if (description of (item i of els) as text) is groupDesc then return item (i + 1) of els
			end try
		end repeat
	end tell
	return missing value
end readBox

on run argv
	set {winName, groupDesc} to {item 1 of argv, item 2 of argv}
	set wanted to ""
	if (count of argv) > 2 then set wanted to item 3 of argv
	tell application "Mail" to activate
	set prevState to ""
	repeat 20 times
		set cb to readBox(winName, groupDesc)
		if cb is not missing value then
			tell application "System Events" to set now to ((enabled of cb) as text) & "/" & ((value of cb) as text)
			if now starts with "true" and now is prevState then exit repeat
			set prevState to now
		end if
		delay 1
	end repeat
	if cb is missing value then return groupDesc & " missing"
	repeat 3 times
		tell application "System Events" to set isOn to ((value of cb) as integer) is 1
		if wanted is "" or (wanted is "on") is isOn then exit repeat
		tell application "System Events" to click cb
		delay 1.5
		set cb to readBox(winName, groupDesc)
	end repeat
	tell application "System Events"
		set outText to groupDesc & " value=" & (value of cb as text) & " enabled=" & (enabled of cb as text)
		set isOn to ((value of cb) as integer) is 1
	end tell
	if wanted is not "" and (wanted is "on") is not isOn then set outText to outText & " MISMATCH"
	return outText
end run
