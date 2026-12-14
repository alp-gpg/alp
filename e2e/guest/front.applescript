-- osascript front.applescript: bring Mail to the front, where keystrokes go.
-- macOS hands activation only from an app that yields it, so `activate` from
-- an SSH session is ignored while another app (Finder after boot) is in front:
-- hide that app, then activate Mail.
tell application "System Events"
	repeat 10 times
		if frontmost of process "Mail" then return
		set others to (every process whose frontmost is true and name is not "Mail")
		repeat with p in others
			set visible of p to false
		end repeat
		tell application "Mail" to activate
		delay 0.5
	end repeat
	if not (frontmost of process "Mail") then error "front: Mail did not come to the front"
end tell
