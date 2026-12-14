-- osascript paste.applescript <subject> <file|""> <text|"">
-- Attaches a file and/or pastes text into the open draft, through the UI:
-- Mail's scripting cannot see UI-typed drafts.
on sheetCount(winName)
	tell application "System Events" to tell process "Mail" to return count of sheets of window winName
end sheetCount

on waitSheets(winName, wanted)
	repeat 20 times
		if sheetCount(winName) is wanted then return
		delay 0.5
	end repeat
	error "paste: the attach panel did not reach " & wanted & " sheet(s)"
end waitSheets

on messageSize(winName)
	tell application "System Events" to tell process "Mail"
		set texts to value of every static text of window winName
	end tell
	return item -1 of texts -- "Message Size:" is followed by its value
end messageSize

on run argv
	set {subj, filePath, extraText} to {item 1 of argv, item 2 of argv, item 3 of argv}
	do shell script "osascript " & quoted form of (POSIX path of (path to home folder) & "e2e/front.applescript")
	tell application "System Events" to tell process "Mail" to perform action "AXRaise" of window subj
	try
		if filePath is not "" then
			-- File > Attach Files…, then "Go to folder" with the path. (A file put
			-- on the clipboard from AppleScript does not paste as an attachment.)
			set sizeBefore to messageSize(subj)
			tell application "System Events" to tell process "Mail" to keystroke "a" using {command down, shift down}
			waitSheets(subj, 1)
			delay 1
			tell application "System Events" to tell process "Mail"
				keystroke "g" using {command down, shift down}
				delay 1.5
				keystroke filePath
				delay 1.5
				keystroke return -- go to the file
				delay 2
				keystroke return -- Choose File
			end tell
			waitSheets(subj, 0)
			delay 2
			if messageSize(subj) is sizeBefore then error "paste: " & filePath & " was not attached"
		end if
	on error msg
		-- Never leave the attach panel open: it would block every later step.
		tell application "System Events" to tell process "Mail"
			key code 53
			delay 0.5
			key code 53
		end tell
		error msg
	end try
	if extraText is not "" then
		set the clipboard to extraText
		tell application "System Events" to tell process "Mail"
			keystroke return
			keystroke "v" using command down
		end tell
		delay 1
	end if
	delay 3 -- Mail asks the extension for its encoding status again
end run
