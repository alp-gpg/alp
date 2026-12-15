-- osascript pinentry.applescript <passphrase | --cancel> [<seconds>]
-- Waits up to <seconds> (default 30) for Alp Pinentry's prompt, prints its
-- text, then types the passphrase and presses OK, or presses Cancel.
-- Prints "no prompt" if none appeared.
on run argv
	set answer to item 1 of argv
	set limit to 30
	if (count of argv) > 1 then set limit to (item 2 of argv) as integer
	tell application "System Events"
		repeat (limit * 2) times
			-- pgrep first: asking System Events about a missing process is slow.
			if (do shell script "pgrep -qx AlpPinentry && echo y || echo n") is "y" and (exists process "AlpPinentry") then
				tell process "AlpPinentry"
					if (count of windows) > 0 then
						set w to window 1
						set t to value of every static text of w
						if answer is "--cancel" then
							click button "Cancel" of w
						else
							set value of text field 1 of w to answer
							click button "OK" of w
						end if
						set AppleScript's text item delimiters to " | "
						return "prompt: " & (t as text)
					end if
				end tell
			end if
			delay 0.5
		end repeat
	end tell
	return "no prompt"
end run
