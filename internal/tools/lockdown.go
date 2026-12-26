package tools

// LockdownStep is one item in the local Lockdown Guide checklist.
type LockdownStep struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Where string `json:"where"`
}

type LockdownGuide struct {
	IOS     []LockdownStep `json:"ios"`
	Android []LockdownStep `json:"android"`
}

// GetLockdownGuide returns the static checklist. Progress is kept locally in the browser.
func GetLockdownGuide() LockdownGuide {
	return LockdownGuide{
		IOS: []LockdownStep{
			{ID: "ios-lockdown", Title: "Turn on Lockdown Mode", Where: "Settings › Privacy & Security"},
			{ID: "ios-usb", Title: "Block USB accessories while locked", Where: "Settings › Face ID & Passcode"},
			{ID: "ios-trust", Title: "Reset trusted computers", Where: "Transfer or Reset iPhone › Reset"},
			{ID: "ios-passcode", Title: "Use a longer passcode", Where: "Settings › Face ID & Passcode"},
			{ID: "ios-backup", Title: "Encrypt local backups", Where: "Finder or iTunes › Encrypt backup"},
			{ID: "ios-profiles", Title: "Remove unknown profiles", Where: "Settings › General › VPN & Device Management"},
			{ID: "ios-update", Title: "Install the latest iOS", Where: "Settings › General › Software Update"},
		},
		Android: []LockdownStep{
			{ID: "and-usb", Title: "Turn off USB debugging", Where: "Settings › Developer options"},
			{ID: "and-wifi", Title: "Turn off wireless debugging", Where: "Settings › Developer options"},
			{ID: "and-dev", Title: "Turn off Developer options", Where: "Settings › Developer options"},
			{ID: "and-oem", Title: "Turn off OEM unlocking", Where: "Settings › Developer options"},
			{ID: "and-lock", Title: "Set a strong screen lock", Where: "Settings › Security"},
			{ID: "and-revoke", Title: "Revoke USB debugging permissions", Where: "Developer options › Revoke"},
			{ID: "and-ca", Title: "Remove unknown certificates", Where: "Settings › Security › Encryption & credentials"},
			{ID: "and-update", Title: "Install the latest Android update", Where: "Settings › System › Software update"},
		},
	}
}
