package tools

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/android"
)

type mockRunner struct {
	adbFound bool
	outputs  map[string]string
	calls    []string
}

func (m *mockRunner) LookPath(file string) (string, error) {
	if !m.adbFound {
		return "", errors.New("not found")
	}
	return "/usr/bin/adb", nil
}

func (m *mockRunner) Run(_ context.Context, _ string, args ...string) (string, error) {
	key := strings.Join(args, " ")
	m.calls = append(m.calls, key)
	if out, ok := m.outputs[key]; ok {
		return out, nil
	}
	return "", nil
}

var _ android.Runner = (*mockRunner)(nil)

const profileID = "ab1234567890abcdef1234567890abcdef123456"

func makeBackup(t *testing.T, encrypted bool, binary bool) string {
	t.Helper()
	dir := t.TempDir()
	if binary {
		data, err := os.ReadFile(filepath.Join("testdata", map[bool]string{true: "manifest-encrypted.bplist", false: "manifest-plain.bplist"}[encrypted]))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "Manifest.plist"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	} else {
		flag := "<false/>"
		if encrypted {
			flag = "<true/>"
		}
		plist := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>IsEncrypted</key>" + flag + "</dict></plist>"
		if err := os.WriteFile(filepath.Join(dir, "Manifest.plist"), []byte(plist), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	info, err := os.ReadFile(filepath.Join("testdata", "info.bplist"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Info.plist"), info, 0o600); err != nil {
		t.Fatal(err)
	}

	if encrypted {
		if err := os.WriteFile(filepath.Join(dir, "Manifest.db"), []byte("encrypted-bytes-not-sqlite"), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	db, err := sql.Open("sqlite", filepath.Join(dir, "Manifest.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);" +
		"INSERT INTO Files (fileID, domain, relativePath, flags) VALUES ('" + profileID + "', 'SystemPreferencesDomain', 'Library/ConfigurationProfiles/remote.mobileconfig', 1);")
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := os.MkdirAll(filepath.Join(dir, "ab"), 0o700); err != nil {
		t.Fatal(err)
	}
	profile := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>" +
		"<key>PayloadDisplayName</key><string>Remote Device Profile</string>" +
		"<key>PayloadOrganization</key><string>Unknown Org</string>" +
		"<key>PayloadIdentifier</key><string>com.unknown.mdm</string>" +
		"<key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.mdm</string></dict>" +
		"<dict><key>PayloadType</key><string>com.apple.security.root</string></dict></array></dict></plist>"
	if err := os.WriteFile(filepath.Join(dir, "ab", profileID), []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func findCheck(checks []CheckItem, id string) *CheckItem {
	for i := range checks {
		if checks[i].ID == id {
			return &checks[i]
		}
	}
	return nil
}

func TestHardeningUnencryptedBackupXML(t *testing.T) {
	dir := makeBackup(t, false, false)
	rep, err := CheckIPhoneBackup(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Encrypted == nil || *rep.Encrypted {
		t.Fatalf("expected unencrypted, got %+v", rep.Encrypted)
	}
	enc := findCheck(rep.Checks, "encryption")
	if enc == nil || enc.Level != "risk" || enc.Value != "Off" {
		t.Fatalf("expected encryption risk, got %+v", enc)
	}
	if rep.Status != "risk" {
		t.Fatalf("expected status risk, got %s", rep.Status)
	}
	if rep.OSVersion != "17.5.1" || rep.Model != "iPhone15,2" || rep.Device != "Test iPhone" {
		t.Fatalf("metadata mismatch: %+v", rep)
	}
	if len(rep.Profiles) != 1 || rep.Profiles[0].Name != "Remote Device Profile" || rep.Profiles[0].Level != "risk" {
		t.Fatalf("expected MDM profile, got %+v", rep.Profiles)
	}
	if !strings.Contains(rep.Profiles[0].Detail, "Custom root certificate") {
		t.Fatalf("expected certificate label, got %q", rep.Profiles[0].Detail)
	}
}

func TestHardeningEncryptedBackupBinaryPlist(t *testing.T) {
	dir := makeBackup(t, true, true)
	rep, err := CheckIPhoneBackup(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Encrypted == nil || !*rep.Encrypted {
		t.Fatalf("expected encrypted binary Manifest.plist, got %+v", rep)
	}
	enc := findCheck(rep.Checks, "encryption")
	if enc == nil || enc.Level != "ok" {
		t.Fatalf("expected encryption ok, got %+v", enc)
	}
	prof := findCheck(rep.Checks, "profiles")
	if prof == nil || prof.Value != "Locked" {
		t.Fatalf("expected locked profiles, got %+v", prof)
	}
	if rep.OSVersion != "17.5.1" {
		t.Fatalf("expected iOS version from binary Info.plist, got %q", rep.OSVersion)
	}
}

func TestHardeningBinaryPlainManifest(t *testing.T) {
	dir := makeBackup(t, false, true)
	rep, err := CheckIPhoneBackup(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Encrypted == nil || *rep.Encrypted {
		t.Fatalf("expected unencrypted binary manifest, got %+v", rep.Encrypted)
	}
}

func TestHardeningRejectsNonBackupFolder(t *testing.T) {
	if _, err := CheckIPhoneBackup(t.TempDir()); err == nil {
		t.Fatal("expected error for folder without backup files")
	}
	if _, err := CheckIPhoneBackup(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error for missing folder")
	}
}

func TestPersistenceIPhoneListsProfilesAndApps(t *testing.T) {
	dir := makeBackup(t, false, false)
	rep, err := InspectIPhonePersistence(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Profiles) != 1 {
		t.Fatalf("expected 1 profile, got %+v", rep.Profiles)
	}
	names := map[string]string{}
	for _, a := range rep.Apps {
		names[a.Name] = a.Level
	}
	if _, ok := names["com.apple.mobilesafari"]; ok {
		t.Fatal("Apple apps should be skipped")
	}
	if names["com.example.enterprise.portal"] != "risk" {
		t.Fatalf("expected enterprise app flagged, got %+v", rep.Apps)
	}
	if names["com.spotify.client"] != "info" {
		t.Fatalf("expected known publisher info, got %+v", rep.Apps)
	}
	if names["com.unknownvendor.tracker"] != "warn" {
		t.Fatalf("expected unknown publisher warn, got %+v", rep.Apps)
	}
	if rep.Apps[0].Level != "risk" {
		t.Fatalf("expected enterprise app first, got %+v", rep.Apps)
	}
}

func androidMock() *mockRunner {
	return &mockRunner{adbFound: true, outputs: map[string]string{
		"devices -l": "List of devices attached\nR58M12ABCDE            device usb:1-1 product:dm1q model:SM_S911B device:dm1q\n",
		"-s R58M12ABCDE shell getprop ro.product.manufacturer":                    "samsung\n",
		"-s R58M12ABCDE shell getprop ro.product.model":                           "SM-S911B\n",
		"-s R58M12ABCDE shell getprop ro.build.version.release":                   "14\n",
		"-s R58M12ABCDE shell settings get global adb_enabled":                    "1\n",
		"-s R58M12ABCDE shell settings get global adb_wifi_enabled":               "0\n",
		"-s R58M12ABCDE shell settings get global development_settings_enabled":   "1\n",
		"-s R58M12ABCDE shell getprop ro.boot.flash.locked":                       "0\n",
		"-s R58M12ABCDE shell getprop ro.boot.vbmeta.device_state":                "unlocked\n",
		"-s R58M12ABCDE shell getprop ro.boot." + "veri" + "fiedbootstate":        "orange\n",
		"-s R58M12ABCDE shell getprop sys.oem_unlock_allowed":                     "1\n",
		"-s R58M12ABCDE shell getprop ro.crypto.state":                            "encrypted\n",
		"-s R58M12ABCDE shell dumpsys lock_settings":                              "User 0\n    CredentialType: NONE\n",
		"-s R58M12ABCDE shell settings get secure lockscreen.disabled":            "null\n",
		"-s R58M12ABCDE shell ls /data/misc/user/0/cacerts-added":                 "ls: /data/misc/user/0/cacerts-added: Permission denied\n",
		"-s R58M12ABCDE shell dumpsys device_policy":                              "Device Owner: \n  admin=ComponentInfo{com.tracker.agent/com.tracker.agent.Admin}\n",
		"-s R58M12ABCDE shell settings get secure enabled_accessibility_services": "com.tracker.agent/com.tracker.agent.Svc:com.google.android.marvin.talkback/.TalkBackService\n",
		"-s R58M12ABCDE shell pm list packages -3 -i":                             "package:com.spotify.music installer=com.android.vending\npackage:com.tracker.agent installer=null\npackage:com.side.tool installer=com.google.android.packageinstaller\n",
		"-s R58M12ABCDE shell settings get secure always_on_vpn_app":              "com.tracker.agent\n",
		"-s R58M12ABCDE shell settings get global http_proxy":                     ":0\n",
	}}
}

func TestAndroidPostureParsing(t *testing.T) {
	m := androidMock()
	rep := CheckAndroidPosture(context.Background(), m)
	if rep.Status != "risk" {
		t.Fatalf("expected risk, got %s (%+v)", rep.Status, rep.Checks)
	}
	if rep.Device != "samsung SM-S911B" || rep.OSVersion != "Android 14" {
		t.Fatalf("identity mismatch: %q %q", rep.Device, rep.OSVersion)
	}
	want := map[string]string{
		"usb_debug":   "warn",
		"wifi_debug":  "ok",
		"dev_opts":    "warn",
		"bootloader":  "risk",
		"oem_unlock":  "warn",
		"encryption":  "ok",
		"screen_lock": "risk",
		"user_ca":     "info",
	}
	for id, level := range want {
		c := findCheck(rep.Checks, id)
		if c == nil || c.Level != level {
			t.Fatalf("check %s: want %s, got %+v", id, level, c)
		}
	}
	for _, call := range m.calls {
		for _, bad := range []string{" install", " uninstall", " push", " pull", " rm ", " settings put", " reboot"} {
			if strings.Contains(call, bad) {
				t.Fatalf("non read-only adb call: %s", call)
			}
		}
	}
}

func TestAndroidPostureLockedAndSecured(t *testing.T) {
	m := androidMock()
	m.outputs["-s R58M12ABCDE shell getprop ro.boot.flash.locked"] = "1\n"
	m.outputs["-s R58M12ABCDE shell getprop ro.boot.vbmeta.device_state"] = "locked\n"
	m.outputs["-s R58M12ABCDE shell getprop ro.boot."+"veri"+"fiedbootstate"] = "green\n"
	m.outputs["-s R58M12ABCDE shell dumpsys lock_settings"] = "User 0\n    CredentialType: PIN\n"
	m.outputs["-s R58M12ABCDE shell ls /data/misc/user/0/cacerts-added"] = "9a5ba575.0\nf0c12a34.0\n"
	rep := CheckAndroidPosture(context.Background(), m)
	if c := findCheck(rep.Checks, "bootloader"); c == nil || c.Level != "ok" {
		t.Fatalf("bootloader: %+v", c)
	}
	if c := findCheck(rep.Checks, "screen_lock"); c == nil || c.Level != "ok" {
		t.Fatalf("screen lock: %+v", c)
	}
	if c := findCheck(rep.Checks, "user_ca"); c == nil || c.Level != "warn" || c.Value != "2 added" {
		t.Fatalf("user ca: %+v", c)
	}
}

func TestAndroidPostureMissingADBAndNoDevice(t *testing.T) {
	rep := CheckAndroidPosture(context.Background(), &mockRunner{adbFound: false})
	if rep.Status != "unavailable" || !strings.Contains(rep.Message, "adb") {
		t.Fatalf("expected unavailable, got %+v", rep)
	}
	rep = CheckAndroidPosture(context.Background(), &mockRunner{adbFound: true, outputs: map[string]string{"devices -l": "List of devices attached\n\n"}})
	if rep.Status != "no_device" {
		t.Fatalf("expected no_device, got %+v", rep)
	}
	rep = CheckAndroidPosture(context.Background(), &mockRunner{adbFound: true, outputs: map[string]string{"devices -l": "List of devices attached\nABC123 unauthorized\n"}})
	if rep.Status != "unauthorised" {
		t.Fatalf("expected unauthorised, got %+v", rep)
	}
	p := InspectAndroidPersistence(context.Background(), &mockRunner{adbFound: false})
	if p.Status != "unavailable" {
		t.Fatalf("expected persistence unavailable, got %+v", p)
	}
}

func TestPersistenceAndroidParsing(t *testing.T) {
	rep := InspectAndroidPersistence(context.Background(), androidMock())
	if len(rep.DeviceAdmins) != 1 || rep.DeviceAdmins[0].Name != "com.tracker.agent/com.tracker.agent.Admin" {
		t.Fatalf("admins: %+v", rep.DeviceAdmins)
	}
	if len(rep.Accessibility) != 2 {
		t.Fatalf("accessibility: %+v", rep.Accessibility)
	}
	if rep.UserApps != 3 || len(rep.Sideloaded) != 2 {
		t.Fatalf("sideloaded: user=%d %+v", rep.UserApps, rep.Sideloaded)
	}
	for _, s := range rep.Sideloaded {
		if s.Name == "com.tracker.agent" && s.Level != "risk" {
			t.Fatalf("sideloaded admin app should be risk: %+v", s)
		}
	}
	if len(rep.Network) != 1 || rep.Network[0].Detail != "Always-on VPN" {
		t.Fatalf("network: %+v", rep.Network)
	}
	if rep.Status != "risk" {
		t.Fatalf("expected risk status, got %s", rep.Status)
	}
}

func TestScreenLockAndCAParsers(t *testing.T) {
	if got := screenLockState("CredentialType: PASSWORD", ""); got != "set" {
		t.Fatalf("got %s", got)
	}
	if got := screenLockState("", "1"); got != "none" {
		t.Fatalf("got %s", got)
	}
	if got := screenLockState("", ""); got != "unknown" {
		t.Fatalf("got %s", got)
	}
	if n, st := parseUserCAs(""); n != 0 || st != "ok" {
		t.Fatalf("empty ls: %d %s", n, st)
	}
	if _, st := parseUserCAs("ls: /data/misc/user/0/cacerts-added: No such file or directory"); st != "missing" {
		t.Fatalf("missing: %s", st)
	}
}

func TestLockdownGuideSteps(t *testing.T) {
	g := GetLockdownGuide()
	if len(g.IOS) < 5 || len(g.Android) < 5 {
		t.Fatalf("guide too short: %+v", g)
	}
	joined := ""
	for _, s := range append(g.IOS, g.Android...) {
		joined += s.Title + " "
	}
	for _, want := range []string{"Lockdown Mode", "USB debugging", "Encrypt local backups", "trusted computers"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("guide missing %q", want)
		}
	}
}
