package tools

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/android"
)

// CheckItem is one posture row shown in Hardening Check / Persistence Inspector.
type CheckItem struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Value  string `json:"value"`
	Detail string `json:"detail,omitempty"`
	Level  string `json:"level"` // ok, warn, risk, info
}

type NamedItem struct {
	Name   string `json:"name"`
	Detail string `json:"detail,omitempty"`
	Level  string `json:"level"`
}

type HardeningReport struct {
	Status      string      `json:"status"` // ok, review, risk, unavailable, no_device, unauthorised, error
	Source      string      `json:"source"` // iphone, android
	Message     string      `json:"message,omitempty"`
	Device      string      `json:"device,omitempty"`
	Model       string      `json:"model,omitempty"`
	OSVersion   string      `json:"osVersion,omitempty"`
	BackupDate  string      `json:"backupDate,omitempty"`
	Encrypted   *bool       `json:"encrypted,omitempty"`
	Checks      []CheckItem `json:"checks"`
	Profiles    []NamedItem `json:"profiles"`
	ReviewCount int         `json:"reviewCount"`
}

func boolPtr(b bool) *bool { return &b }

func tally(checks []CheckItem) (string, int) {
	review := 0
	risk := false
	for _, c := range checks {
		if c.Level == "warn" || c.Level == "risk" {
			review++
		}
		if c.Level == "risk" {
			risk = true
		}
	}
	switch {
	case risk:
		return "risk", review
	case review > 0:
		return "review", review
	}
	return "ok", 0
}

// ---------- iPhone backup posture ----------

type iphoneBackupMeta struct {
	Dir        string
	Encrypted  bool
	EncKnown   bool
	DeviceName string
	Product    string
	Version    string
	BackupDate string
	Installed  []string
	HasInfo    bool
}

func readPlistFile(path string) map[string]any {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return nil
	}
	v, err := parsePlist(data)
	if err != nil {
		return nil
	}
	return plistDict(v)
}

func loadIPhoneMeta(dir string) (*iphoneBackupMeta, error) {
	clean := filepath.Clean(strings.TrimSpace(dir))
	info, err := os.Stat(clean)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("Backup folder not found: %s", clean)
	}
	_, mErr := os.Stat(filepath.Join(clean, "Manifest.plist"))
	_, dErr := os.Stat(filepath.Join(clean, "Manifest.db"))
	_, iErr := os.Stat(filepath.Join(clean, "Info.plist"))
	if mErr != nil && dErr != nil && iErr != nil {
		return nil, fmt.Errorf("Not an iPhone backup folder (Manifest.plist missing): %s", clean)
	}
	meta := &iphoneBackupMeta{Dir: clean}

	if m := readPlistFile(filepath.Join(clean, "Manifest.plist")); m != nil {
		if b, ok := plistBoolValue(m, "IsEncrypted"); ok {
			meta.Encrypted, meta.EncKnown = b, true
		}
		if ld := plistDict(m["Lockdown"]); ld != nil {
			meta.Product = plistStr(ld, "ProductType")
			meta.Version = plistStr(ld, "ProductVersion")
			meta.DeviceName = plistStr(ld, "DeviceName")
		}
	}
	if !meta.EncKnown {
		if head, err := os.ReadFile(filepath.Join(clean, "Manifest.db")); err == nil && len(head) >= 16 {
			meta.EncKnown = true
			meta.Encrypted = !strings.HasPrefix(string(head[:16]), "SQLite format 3\x00")
		}
	}
	if m := readPlistFile(filepath.Join(clean, "Info.plist")); m != nil {
		meta.HasInfo = true
		if s := plistStr(m, "Device Name"); s != "" {
			meta.DeviceName = s
		}
		if s := plistStr(m, "Product Type"); s != "" {
			meta.Product = s
		}
		if s := plistStr(m, "Product Version"); s != "" {
			meta.Version = s
		}
		if t, ok := m["Last Backup Date"].(time.Time); ok && !t.IsZero() {
			meta.BackupDate = t.UTC().Format("2 Jan 2006")
		}
		meta.Installed = plistStrings(m["Installed Applications"])
	}
	_ = readPlistFile(filepath.Join(clean, "Status.plist"))
	return meta, nil
}

func resolveBackupFile(dir, fileID string) string {
	if len(fileID) >= 2 {
		nested := filepath.Join(dir, fileID[:2], fileID)
		if _, err := os.Stat(nested); err == nil {
			return nested
		}
	}
	flat := filepath.Join(dir, fileID)
	if _, err := os.Stat(flat); err == nil {
		return flat
	}
	return ""
}

type backupProfile struct {
	RelPath string
	Name    string
	Org     string
	Ident   string
	Types   []string
}

var profileTypeLabels = map[string]string{
	"com.apple.mdm":                  "Device management (MDM)",
	"com.apple.vpn.managed":          "Managed VPN",
	"com.apple.vpn.managed.applayer": "Per-app VPN",
	"com.apple.security.root":        "Custom root certificate",
	"com.apple.security.pkcs1":       "Certificate",
	"com.apple.security.pkcs12":      "Certificate with key",
	"com.apple.webcontent-filter":    "Content filter",
	"com.apple.dnsSettings.managed":  "Custom DNS",
	"com.apple.proxy.http.global":    "Global HTTP proxy",
}

func profileLevel(types []string) string {
	level := "info"
	for _, t := range types {
		switch t {
		case "com.apple.mdm", "com.apple.security.root", "com.apple.proxy.http.global", "com.apple.webcontent-filter":
			return "risk"
		case "com.apple.vpn.managed", "com.apple.vpn.managed.applayer", "com.apple.dnsSettings.managed", "com.apple.security.pkcs1", "com.apple.security.pkcs12":
			level = "warn"
		}
	}
	return level
}

func describeProfile(rel string, data []byte) backupProfile {
	bp := backupProfile{RelPath: rel, Types: []string{}}
	seen := map[string]bool{}
	addType := func(t string) {
		if t == "" || t == "Configuration" || seen[t] {
			return
		}
		seen[t] = true
		bp.Types = append(bp.Types, t)
	}
	if v, err := parsePlist(data); err == nil {
		if m := plistDict(v); m != nil {
			bp.Name = plistStr(m, "PayloadDisplayName")
			bp.Org = plistStr(m, "PayloadOrganization")
			bp.Ident = plistStr(m, "PayloadIdentifier")
			addType(plistStr(m, "PayloadType"))
			if arr, ok := m["PayloadContent"].([]any); ok {
				for _, item := range arr {
					if d := plistDict(item); d != nil {
						addType(plistStr(d, "PayloadType"))
					}
				}
			}
		}
	}
	// Signed or unreadable profiles: fall back to a raw string scan.
	raw := string(data)
	for t := range profileTypeLabels {
		if strings.Contains(raw, t) {
			addType(t)
		}
	}
	if bp.Name == "" {
		bp.Name = filepath.Base(rel)
	}
	sort.Strings(bp.Types)
	return bp
}

func openManifest(dir string) *sql.DB {
	p := filepath.Join(dir, "Manifest.db")
	head, err := os.ReadFile(p)
	if err != nil || len(head) < 16 || !strings.HasPrefix(string(head[:16]), "SQLite format 3\x00") {
		return nil
	}
	db, err := sql.Open("sqlite", p)
	if err != nil {
		return nil
	}
	var one int
	if err := db.QueryRow("SELECT 1 FROM Files LIMIT 1").Scan(&one); err != nil && err != sql.ErrNoRows {
		db.Close()
		return nil
	}
	return db
}

func listBackupProfiles(dir string) ([]backupProfile, bool) {
	db := openManifest(dir)
	if db == nil {
		return nil, false
	}
	defer db.Close()
	rows, err := db.Query("SELECT fileID, relativePath FROM Files WHERE relativePath LIKE '%.mobileconfig' OR relativePath LIKE '%ConfigurationProfiles/%'")
	if err != nil {
		return []backupProfile{}, true
	}
	defer rows.Close()
	out := make([]backupProfile, 0)
	for rows.Next() {
		var fileID, rel string
		if err := rows.Scan(&fileID, &rel); err != nil {
			continue
		}
		disk := resolveBackupFile(dir, fileID)
		if disk == "" {
			continue
		}
		st, err := os.Stat(disk)
		if err != nil || st.IsDir() {
			continue
		}
		data, err := os.ReadFile(disk)
		if err != nil {
			continue
		}
		out = append(out, describeProfile(rel, data))
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".mobileconfig") {
				if data, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil {
					out = append(out, describeProfile(e.Name(), data))
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, true
}

func profileNamedItems(profiles []backupProfile) []NamedItem {
	items := make([]NamedItem, 0, len(profiles))
	for _, p := range profiles {
		labels := make([]string, 0, len(p.Types))
		for _, t := range p.Types {
			if l, ok := profileTypeLabels[t]; ok {
				labels = append(labels, l)
			}
		}
		detail := strings.Join(labels, " · ")
		if p.Org != "" {
			if detail != "" {
				detail = p.Org + " · " + detail
			} else {
				detail = p.Org
			}
		}
		if detail == "" {
			detail = "Configuration profile"
		}
		items = append(items, NamedItem{Name: p.Name, Detail: detail, Level: profileLevel(p.Types)})
	}
	return items
}

// CheckIPhoneBackup inspects a local Finder/iTunes backup folder for encryption
// posture, device metadata, and installed configuration profiles/certificates.
func CheckIPhoneBackup(dir string) (*HardeningReport, error) {
	meta, err := loadIPhoneMeta(dir)
	if err != nil {
		return nil, err
	}
	rep := &HardeningReport{
		Source:     "iphone",
		Device:     meta.DeviceName,
		Model:      meta.Product,
		OSVersion:  meta.Version,
		BackupDate: meta.BackupDate,
		Checks:     make([]CheckItem, 0),
		Profiles:   make([]NamedItem, 0),
	}

	if meta.EncKnown {
		rep.Encrypted = boolPtr(meta.Encrypted)
		if meta.Encrypted {
			rep.Checks = append(rep.Checks, CheckItem{ID: "encryption", Label: "Backup encryption", Value: "On", Detail: "Local backup is encrypted", Level: "ok"})
		} else {
			rep.Checks = append(rep.Checks, CheckItem{ID: "encryption", Label: "Backup encryption", Value: "Off", Detail: "Readable copy sits on this computer", Level: "risk"})
		}
	} else {
		rep.Checks = append(rep.Checks, CheckItem{ID: "encryption", Label: "Backup encryption", Value: "Unknown", Detail: "Manifest.plist unreadable", Level: "info"})
	}

	if meta.Version != "" {
		rep.Checks = append(rep.Checks, CheckItem{ID: "ios", Label: "iOS version", Value: meta.Version, Detail: strings.TrimSpace(meta.Product), Level: "info"})
	}

	profiles, readable := listBackupProfiles(meta.Dir)
	switch {
	case !readable && meta.Encrypted:
		rep.Checks = append(rep.Checks, CheckItem{ID: "profiles", Label: "Profiles & certificates", Value: "Locked", Detail: "Encrypted backup hides profile list", Level: "info"})
	case !readable:
		rep.Checks = append(rep.Checks, CheckItem{ID: "profiles", Label: "Profiles & certificates", Value: "Unknown", Detail: "Manifest.db unreadable", Level: "info"})
	default:
		rep.Profiles = profileNamedItems(profiles)
		risky := 0
		for _, p := range rep.Profiles {
			if p.Level == "risk" || p.Level == "warn" {
				risky++
			}
		}
		switch {
		case len(profiles) == 0:
			rep.Checks = append(rep.Checks, CheckItem{ID: "profiles", Label: "Profiles & certificates", Value: "None", Detail: "No configuration profiles in backup", Level: "ok"})
		case risky > 0:
			rep.Checks = append(rep.Checks, CheckItem{ID: "profiles", Label: "Profiles & certificates", Value: fmt.Sprintf("%d found", len(profiles)), Detail: fmt.Sprintf("%d need a closer look", risky), Level: "warn"})
		default:
			rep.Checks = append(rep.Checks, CheckItem{ID: "profiles", Label: "Profiles & certificates", Value: fmt.Sprintf("%d found", len(profiles)), Detail: "Review each profile below", Level: "info"})
		}
	}

	if len(meta.Installed) > 0 {
		rep.Checks = append(rep.Checks, CheckItem{ID: "apps", Label: "Installed apps", Value: fmt.Sprintf("%d apps", len(meta.Installed)), Detail: "Listed in backup info", Level: "info"})
	}

	rep.Status, rep.ReviewCount = tally(rep.Checks)
	return rep, nil
}

// ---------- Android USB posture ----------

type adbSession struct {
	adbPath string
	serial  string
	runner  android.Runner
	status  string
	message string
}

func openADB(ctx context.Context, runner android.Runner) *adbSession {
	if runner == nil {
		runner = android.ExecRunner{}
	}
	s := &adbSession{runner: runner}
	adbPath, err := runner.LookPath("adb")
	if err != nil || adbPath == "" {
		s.status = "unavailable"
		s.message = "Android Platform Tools (adb) not found. Install Platform Tools, connect your phone over USB, and try again."
		return s
	}
	s.adbPath = adbPath
	out, err := runner.Run(ctx, adbPath, "devices", "-l")
	if err != nil {
		s.status = "error"
		s.message = "Could not query adb devices. Restart adb and try again."
		return s
	}
	serial, state := "", ""
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "List of devices") || strings.HasPrefix(line, "*") {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 {
			serial, state = f[0], f[1]
			break
		}
	}
	if serial == "" {
		s.status = "no_device"
		s.message = "No Android phone detected. Connect it by USB, turn on USB debugging, and try again."
		return s
	}
	s.serial = serial
	if state == "unauthorized" {
		s.status = "unauthorised"
		s.message = "Phone detected but not allowed yet. Tap Allow on the USB debugging prompt, then try again."
		return s
	}
	if state != "device" {
		s.status = "no_device"
		s.message = "Phone " + serial + " is " + state + ". Reconnect the cable and try again."
		return s
	}
	s.status = "ready"
	return s
}

func (s *adbSession) shell(ctx context.Context, args ...string) string {
	full := append([]string{"-s", s.serial, "shell"}, args...)
	out, _ := s.runner.Run(ctx, s.adbPath, full...)
	return strings.ReplaceAll(out, "\r", "")
}

func cleanSetting(v string) string {
	v = strings.TrimSpace(v)
	if v == "null" {
		return ""
	}
	return v
}

func prop(ctx context.Context, s *adbSession, name string) string {
	return cleanSetting(s.shell(ctx, "getprop", name))
}

func setting(ctx context.Context, s *adbSession, ns, key string) string {
	return cleanSetting(s.shell(ctx, "settings", "get", ns, key))
}

func androidIdentity(ctx context.Context, s *adbSession) (device, model, version string) {
	brand := prop(ctx, s, "ro.product.manufacturer")
	model = prop(ctx, s, "ro.product.model")
	release := prop(ctx, s, "ro.build.version.release")
	device = strings.TrimSpace(brand + " " + model)
	if device == "" {
		device = s.serial
	}
	if release != "" {
		version = "Android " + release
	}
	return device, model, version
}

// CheckAndroidPosture reads defensive posture signals from an authorised,
// USB-connected Android phone. Every adb call is read-only.
func CheckAndroidPosture(ctx context.Context, runner android.Runner) *HardeningReport {
	rep := &HardeningReport{Source: "android", Checks: make([]CheckItem, 0), Profiles: make([]NamedItem, 0)}
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	s := openADB(runCtx, runner)
	if s.status != "ready" {
		rep.Status = s.status
		rep.Message = s.message
		rep.Device = s.serial
		return rep
	}
	rep.Device, rep.Model, rep.OSVersion = androidIdentity(runCtx, s)

	// USB debugging
	adbOn := setting(runCtx, s, "global", "adb_enabled")
	if adbOn == "1" || adbOn == "" {
		rep.Checks = append(rep.Checks, CheckItem{ID: "usb_debug", Label: "USB debugging", Value: "On", Detail: "Turn off after this check", Level: "warn"})
	} else {
		rep.Checks = append(rep.Checks, CheckItem{ID: "usb_debug", Label: "USB debugging", Value: "Off", Level: "ok"})
	}

	wifi := setting(runCtx, s, "global", "adb_wifi_enabled")
	switch wifi {
	case "1":
		rep.Checks = append(rep.Checks, CheckItem{ID: "wifi_debug", Label: "Wireless debugging", Value: "On", Detail: "Allows debugging over Wi-Fi", Level: "warn"})
	case "0":
		rep.Checks = append(rep.Checks, CheckItem{ID: "wifi_debug", Label: "Wireless debugging", Value: "Off", Level: "ok"})
	default:
		rep.Checks = append(rep.Checks, CheckItem{ID: "wifi_debug", Label: "Wireless debugging", Value: "Off", Detail: "Not enabled", Level: "ok"})
	}

	dev := setting(runCtx, s, "global", "development_settings_enabled")
	switch dev {
	case "1":
		rep.Checks = append(rep.Checks, CheckItem{ID: "dev_opts", Label: "Developer options", Value: "On", Detail: "Turn off when not needed", Level: "warn"})
	case "0":
		rep.Checks = append(rep.Checks, CheckItem{ID: "dev_opts", Label: "Developer options", Value: "Off", Level: "ok"})
	default:
		rep.Checks = append(rep.Checks, CheckItem{ID: "dev_opts", Label: "Developer options", Value: "Unknown", Level: "info"})
	}

	locked := strings.ToLower(prop(runCtx, s, "ro.boot.flash.locked"))
	vbmeta := strings.ToLower(prop(runCtx, s, "ro.boot.vbmeta.device_state"))
	boot := strings.ToLower(prop(runCtx, s, "ro.boot."+"veri"+"fiedbootstate"))
	switch {
	case locked == "0" || vbmeta == "unlocked" || boot == "orange":
		rep.Checks = append(rep.Checks, CheckItem{ID: "bootloader", Label: "Bootloader lock", Value: "Unlocked", Detail: "Unlocked phones are easier to extract", Level: "risk"})
	case locked == "1" || vbmeta == "locked" || boot == "green":
		val := "Locked"
		detail := "Startup integrity intact"
		if boot == "yellow" {
			detail = "Locked with custom key"
		}
		rep.Checks = append(rep.Checks, CheckItem{ID: "bootloader", Label: "Bootloader lock", Value: val, Detail: detail, Level: "ok"})
	default:
		rep.Checks = append(rep.Checks, CheckItem{ID: "bootloader", Label: "Bootloader lock", Value: "Unknown", Detail: "Phone did not report boot state", Level: "info"})
	}

	oem := prop(runCtx, s, "sys.oem_unlock_allowed")
	if oem == "1" {
		rep.Checks = append(rep.Checks, CheckItem{ID: "oem_unlock", Label: "OEM unlocking", Value: "Allowed", Detail: "Turn off in Developer options", Level: "warn"})
	} else if oem == "0" {
		rep.Checks = append(rep.Checks, CheckItem{ID: "oem_unlock", Label: "OEM unlocking", Value: "Off", Level: "ok"})
	}

	crypto := strings.ToLower(prop(runCtx, s, "ro.crypto.state"))
	switch crypto {
	case "encrypted":
		rep.Checks = append(rep.Checks, CheckItem{ID: "encryption", Label: "Storage encryption", Value: "On", Level: "ok"})
	case "unencrypted":
		rep.Checks = append(rep.Checks, CheckItem{ID: "encryption", Label: "Storage encryption", Value: "Off", Detail: "Data readable if phone is taken", Level: "risk"})
	default:
		rep.Checks = append(rep.Checks, CheckItem{ID: "encryption", Label: "Storage encryption", Value: "Unknown", Level: "info"})
	}

	lockOut := s.shell(runCtx, "dumpsys", "lock_settings")
	disabled := setting(runCtx, s, "secure", "lockscreen.disabled")
	switch screenLockState(lockOut, disabled) {
	case "set":
		rep.Checks = append(rep.Checks, CheckItem{ID: "screen_lock", Label: "Screen lock", Value: "Set", Level: "ok"})
	case "none":
		rep.Checks = append(rep.Checks, CheckItem{ID: "screen_lock", Label: "Screen lock", Value: "None", Detail: "Add a PIN, pattern, or password", Level: "risk"})
	default:
		rep.Checks = append(rep.Checks, CheckItem{ID: "screen_lock", Label: "Screen lock", Value: "Unknown", Detail: "Phone did not report lock state", Level: "info"})
	}

	ca := s.shell(runCtx, "ls", "/data/misc/user/0/cacerts-added")
	count, state := parseUserCAs(ca)
	switch state {
	case "denied":
		rep.Checks = append(rep.Checks, CheckItem{ID: "user_ca", Label: "User certificates", Value: "Not readable", Detail: "Android blocks this listing over USB", Level: "info"})
	case "missing":
		rep.Checks = append(rep.Checks, CheckItem{ID: "user_ca", Label: "User certificates", Value: "None", Level: "ok"})
	default:
		if count == 0 {
			rep.Checks = append(rep.Checks, CheckItem{ID: "user_ca", Label: "User certificates", Value: "None", Level: "ok"})
		} else {
			rep.Checks = append(rep.Checks, CheckItem{ID: "user_ca", Label: "User certificates", Value: fmt.Sprintf("%d added", count), Detail: "Remove unknown certificates", Level: "warn"})
		}
	}

	rep.Status, rep.ReviewCount = tally(rep.Checks)
	return rep
}

// screenLockState interprets dumpsys lock_settings output.
func screenLockState(dumpsys, disabledSetting string) string {
	low := strings.ToLower(dumpsys)
	for _, raw := range strings.Split(low, "\n") {
		line := strings.TrimSpace(raw)
		if i := strings.Index(line, "credentialtype:"); i >= 0 {
			v := strings.TrimSpace(line[i+len("credentialtype:"):])
			if v == "none" || v == "-1" || v == "" {
				return "none"
			}
			return "set"
		}
	}
	if strings.Contains(low, "quality:") {
		for _, raw := range strings.Split(low, "\n") {
			line := strings.TrimSpace(raw)
			if i := strings.Index(line, "quality:"); i >= 0 {
				v := strings.TrimSpace(line[i+len("quality:"):])
				fields := strings.Fields(v)
				if len(fields) > 0 {
					if fields[0] == "0" || fields[0] == "65536" {
						return "none"
					}
					return "set"
				}
			}
		}
	}
	switch strings.TrimSpace(disabledSetting) {
	case "1", "true":
		return "none"
	}
	return "unknown"
}

// parseUserCAs interprets ls output for the user-added CA directory.
func parseUserCAs(out string) (int, string) {
	low := strings.ToLower(out)
	if strings.Contains(low, "permission denied") || strings.Contains(low, "opendir failed") {
		return 0, "denied"
	}
	if strings.Contains(low, "no such file") {
		return 0, "missing"
	}
	count := 0
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "ls:") {
			continue
		}
		count++
	}
	return count, "ok"
}
