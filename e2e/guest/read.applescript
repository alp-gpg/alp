-- osascript read.applescript <subject>
-- Fetches mail, opens the message, prints its "Security:" header line (Alp's
-- verdict as Mail renders it, or "Security: none") and its visible text.

-- `entire contents` returns an empty list when any one element fails to
-- answer (seen on decoded messages), so walk the tree and skip failures.
on collect(el, depth, acc)
	tell application "System Events"
		try
			set v to value of el
			if v is not missing value then
				set t to v as text
				if t is not "" then set end of acc to t
			end if
		end try
		if depth < 30 then
			try
				repeat with k in (UI elements of el)
					my collect(k, depth + 1, acc)
				end repeat
			end try
		end if
	end tell
	return acc
end collect

on run argv
	set subj to item 1 of argv
	do shell script "osascript " & quoted form of (POSIX path of (path to home folder) & "e2e/front.applescript")
	tell application "Mail"
		check for new mail
		set found to false
		repeat 20 times
			if (count of (messages of inbox whose subject is subj)) > 0 then
				set found to true
				exit repeat
			end if
			delay 1
			check for new mail
		end repeat
		if not found then return "ERROR: message not received"
		open (first message of inbox whose subject is subj)
	end tell
	set security to "Security: none"
	tell application "System Events" to tell process "Mail"
		set winName to ""
		repeat 20 times
			set winNames to name of every window
			repeat with i from 1 to (count of winNames)
				set n to item i of winNames
				if n is not missing value and (n as text) starts with subj then set winName to (n as text)
			end repeat
			if winName is not "" then exit repeat
			delay 0.5
		end repeat
		if winName is "" then return "ERROR: message window did not open"
		-- Mail asks the extension to decode; a verdict can take seconds to
		-- appear, so poll. Unsigned mail waits the full 12s.
		-- The verdict can appear before the body renders: stop only once the
		-- window's text is unchanged for a second.
		set prevJoined to ""
		repeat 12 times
			delay 1
			set texts to my collect(window winName, 0, {})
			set AppleScript's text item delimiters to linefeed
			set joined to texts as text
			if (joined contains "Signed (" or joined contains "Encrypted") and joined is prevJoined then exit repeat
			set prevJoined to joined
		end repeat
		perform action "AXRaise" of window winName
		keystroke "w" using command down
	end tell
	repeat with t in texts
		if (t as text) contains "Security:" then set security to (t as text)
	end repeat
	set AppleScript's text item delimiters to linefeed
	return {security, "BODY:", texts as text} as text
end run
