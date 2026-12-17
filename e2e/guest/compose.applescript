-- osascript compose.applescript <subject> <body> <to> [<bcc>]
-- Composes by typing, like a user. Mail only asks the security extension for
-- its sign/encrypt status on drafts edited in the UI; a draft made with
-- `make new outgoing message` keeps both toggles disabled.
-- Keyboard focus in a compose window moves only with Tab: setting AXFocused
-- or clicking a field leaves it where it was. So fields are filled in Tab
-- order, To → Cc → (Bcc, when shown) → Subject → (on 27: toolbar buttons) → body.
on bccShown()
	tell application "System Events" to tell process "Mail"
		return exists (first text field of window "New Message" whose name is "Bcc:")
	end tell
end bccShown

on run argv
	set {subj, bodyText, toAddr} to {item 1 of argv, item 2 of argv, item 3 of argv}
	set bccAddr to ""
	if (count of argv) > 3 then set bccAddr to item 4 of argv
	do shell script "osascript " & quoted form of (POSIX path of (path to home folder) & "e2e/front.applescript")
	-- Windows are found by name: discard stray untitled drafts (restored by
	-- Mail or left by a failed step) so "New Message" is the new one.
	repeat 10 times
		tell application "System Events" to tell process "Mail" to set strays to exists window "New Message"
		if not strays then exit repeat
		do shell script "osascript " & quoted form of (POSIX path of (path to home folder) & "e2e/discard.applescript") & " 'New Message'"
		delay 1
	end repeat
	tell application "System Events" to tell process "Mail"
		-- Right after Mail comes to the front a ⌘N can be lost: try twice.
		repeat 2 times
			keystroke "n" using command down
			repeat 20 times -- the first compose window after launch can take seconds
				delay 0.5
				if exists window "New Message" then exit repeat
			end repeat
			if exists window "New Message" then exit repeat
		end repeat
		if not (exists window "New Message") then error "compose: no new message window opened"
		delay 1
	end tell
	-- The Bcc field's visibility sticks across windows (View > Bcc Address Field).
	if bccAddr is not "" and not bccShown() then
		tell application "System Events" to tell process "Mail"
			perform action "AXRaise" of window "New Message"
			click menu item "Bcc Address Field" of menu "View" of menu bar 1
		end tell
		repeat 10 times
			delay 0.5
			if bccShown() then exit repeat
		end repeat
	end if
	set hasBcc to bccShown()
	if bccAddr is not "" and not hasBcc then error "compose: the Bcc field did not appear"
	tell application "System Events" to tell process "Mail"
		keystroke toAddr
		delay 0.5
		keystroke tab -- commits the address; now in Cc
		delay 0.3
		keystroke tab
		if hasBcc then
			keystroke bccAddr
			delay 0.5
			keystroke tab
		end if
		keystroke subj
		-- Into the body. On macOS 27 the Tab order passes the toolbar buttons
		-- first: stop at the body.
		set inBody to false
		repeat 15 times
			keystroke tab
			delay 0.3
			if role of (value of attribute "AXFocusedUIElement") is "AXWebArea" then
				set inBody to true
				exit repeat
			end if
		end repeat
		if not inBody then error "compose: the message body never got focus"
		keystroke bodyText
		-- An autocorrect panel would capture all events (and every later
		-- AppleEvent); the golden image disables autocorrect, this is a backstop.
		key code 53 -- Escape
		delay 4 -- Mail asks the extension for its encoding status
		set ok to exists window subj
	end tell
	if not ok then error "compose: no window titled " & subj & " (keystrokes went elsewhere)"
	return subj
end run
