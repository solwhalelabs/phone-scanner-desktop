package tools

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/android"
)

type PersistenceReport struct {
	Status        string      `json:"status"`
	Source        string      `json:"source"`
	Message       string      `json:"message,omitempty"`
	Device        string      `json:"device,omitempty"`
	OSVersion     string      `json:"osVersion,omitempty"`
	Checks        []CheckItem `json:"checks"`
	DeviceAdmins  []NamedItem `json:"deviceAdmins"`
	Accessibility []NamedItem `json:"accessibility"`
	Sideloaded    []NamedItem `json:"sideloaded"`
	Network       []NamedItem `json:"network"`
	Profiles      []NamedItem `json:"profiles"`
	Apps          []NamedItem `json:"apps"`
	ReviewCount   int         `json:"reviewCount"`
	UserApps      int         `json:"userApps"`
}

var trustedInstallers = map[string]bool{
	"com.android.vending":             true,
	"com.sec.android.app.samsungapps": true,
	"com.amazon.venezia":              true,
	"com.huawei.appmarket":            true,
	"com.xiaomi.market":               true,
	"com.oppo.market":                 true,
	"com.heytap.market":               true,
}

type userPkg struct {
	Package   string
	Installer string
}

// parseUserPackages parses `pm list packages -3 -i` lines.
func parseUserPackages(out string) []userPkg {
	res := make([]userPkg, 0)
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "package:") {
			continue
		}
		rest := strings.TrimPrefix(line, "package:")
		installer := ""
		if idx := strings.LastIndex(rest, "installer="); idx >= 0 {
			installer = strings.TrimSpace(rest[idx+len("installer="):])
			rest = strings.TrimSpace(rest[:idx])
		}
		pkg := rest
		if eq := strings.LastIndex(rest, "="); eq >= 0 {
			pkg = strings.TrimSpace(rest[eq+1:])
		}
		if pkg == "" {
			continue
		}
		if installer == "null" {
			installer = ""
		}
		res = append(res, userPkg{Package: pkg, Installer: installer})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Package < res[j].Package })
	return res
}

func isSideloaded(installer string) bool {
	if installer == "" {
		return true
	}
	if trustedInstallers[installer] {
		return false
	}
	switch installer {
	case "com.google.android.packageinstaller", "com.android.packageinstaller", "com.android.shell", "pc", "adb":
		return true
	}
	return false
}

// parseAdminComponents returns device admin component names from dumpsys device_policy.
func parseAdminComponents(out string) []string {
	seen := map[string]bool{}
	res := make([]string, 0)
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		idx := strings.Index(line, "ComponentInfo{")
		if idx < 0 {
			continue
		}
		sub := line[idx+len("ComponentInfo{"):]
		end := strings.Index(sub, "}")
		if end <= 0 {
			continue
		}
		comp := strings.TrimSpace(sub[:end])
		if comp == "" || seen[comp] {
			continue
		}
		seen[comp] = true
		res = append(res, comp)
	}
	sort.Strings(res)
	return res
}

func parseAccessibilityComponents(out string) []string {
	res := make([]string, 0)
	s := strings.TrimSpace(out)
	if s == "" || s == "null" {
		return res
	}
	seen := map[string]bool{}
	for _, part := range strings.Split(s, ":") {
		part = strings.TrimSpace(part)
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		res = append(res, part)
	}
	sort.Strings(res)
	return res
}

func componentPackage(comp string) string {
	if slash := strings.Index(comp, "/"); slash > 0 {
		return comp[:slash]
	}
	return comp
}

// InspectAndroidPersistence lists device admins, accessibility services,
// sideloaded apps, and VPN/proxy settings from an authorised Android phone.
func InspectAndroidPersistence(ctx context.Context, runner android.Runner) *PersistenceReport {
	rep := &PersistenceReport{
		Source:        "android",
		Checks:        make([]CheckItem, 0),
		DeviceAdmins:  make([]NamedItem, 0),
		Accessibility: make([]NamedItem, 0),
		Sideloaded:    make([]NamedItem, 0),
		Network:       make([]NamedItem, 0),
		Profiles:      make([]NamedItem, 0),
		Apps:          make([]NamedItem, 0),
	}
	runCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()

	s := openADB(runCtx, runner)
	if s.status != "ready" {
		rep.Status = s.status
		rep.Message = s.message
		rep.Device = s.serial
		return rep
	}
	rep.Device, _, rep.OSVersion = androidIdentity(runCtx, s)

	admins := parseAdminComponents(s.shell(runCtx, "dumpsys", "device_policy"))
	for _, a := range admins {
		rep.DeviceAdmins = append(rep.DeviceAdmins, NamedItem{Name: a, Detail: "Device admin", Level: "warn"})
	}
	rep.Checks = append(rep.Checks, countCheck("admins", "Device admins", len(admins), "None active", "Review unknown admins"))

	acc := parseAccessibilityComponents(s.shell(runCtx, "settings", "get", "secure", "enabled_accessibility_services"))
	for _, a := range acc {
		rep.Accessibility = append(rep.Accessibility, NamedItem{Name: a, Detail: "Accessibility service", Level: "warn"})
	}
	rep.Checks = append(rep.Checks, countCheck("accessibility", "Accessibility services", len(acc), "None enabled", "Can read and control the screen"))

	pkgs := parseUserPackages(s.shell(runCtx, "pm", "list", "packages", "-3", "-i"))
	rep.UserApps = len(pkgs)
	adminPkgs := map[string]bool{}
	for _, a := range admins {
		adminPkgs[componentPackage(a)] = true
	}
	accPkgs := map[string]bool{}
	for _, a := range acc {
		accPkgs[componentPackage(a)] = true
	}
	for _, p := range pkgs {
		if !isSideloaded(p.Installer) {
			continue
		}
		detail := "Installed outside app stores"
		if p.Installer != "" {
			detail = "Installer: " + p.Installer
		}
		level := "warn"
		if adminPkgs[p.Package] || accPkgs[p.Package] {
			detail += " · admin or accessibility access"
			level = "risk"
		}
		rep.Sideloaded = append(rep.Sideloaded, NamedItem{Name: p.Package, Detail: detail, Level: level})
	}
	side := CheckItem{ID: "sideloaded", Label: "Sideloaded apps", Value: fmt.Sprintf("%d of %d", len(rep.Sideloaded), rep.UserApps), Detail: "User apps from outside stores", Level: "ok"}
	if len(rep.Sideloaded) > 0 {
		side.Level = "warn"
		for _, it := range rep.Sideloaded {
			if it.Level == "risk" {
				side.Level = "risk"
			}
		}
	} else {
		side.Detail = "All user apps came from stores"
	}
	rep.Checks = append(rep.Checks, side)

	vpn := setting(runCtx, s, "secure", "always_on_vpn_app")
	proxy := setting(runCtx, s, "global", "http_proxy")
	proxyHost := setting(runCtx, s, "global", "global_http_proxy_host")
	if vpn != "" {
		rep.Network = append(rep.Network, NamedItem{Name: vpn, Detail: "Always-on VPN", Level: "warn"})
	}
	if proxy != "" && proxy != ":0" {
		rep.Network = append(rep.Network, NamedItem{Name: proxy, Detail: "HTTP proxy", Level: "warn"})
	} else if proxyHost != "" {
		rep.Network = append(rep.Network, NamedItem{Name: proxyHost, Detail: "HTTP proxy", Level: "warn"})
	}
	netCheck := CheckItem{ID: "network", Label: "VPN & proxy", Value: "None set", Level: "ok"}
	if len(rep.Network) > 0 {
		netCheck.Value = fmt.Sprintf("%d set", len(rep.Network))
		netCheck.Detail = "Traffic may be routed elsewhere"
		netCheck.Level = "warn"
	}
	rep.Checks = append(rep.Checks, netCheck)

	rep.Status, rep.ReviewCount = tally(rep.Checks)
	return rep
}

func countCheck(id, label string, n int, noneDetail, someDetail string) CheckItem {
	if n == 0 {
		return CheckItem{ID: id, Label: label, Value: "None", Detail: noneDetail, Level: "ok"}
	}
	return CheckItem{ID: id, Label: label, Value: fmt.Sprintf("%d active", n), Detail: someDetail, Level: "warn"}
}

var knownVendors = []string{
	"com.google.", "com.facebook.", "com.instagram.", "com.whatsapp", "com.microsoft.",
	"com.spotify.", "com.amazon.", "com.samsung.", "com.sec.", "com.netflix.",
	"com.twitter.", "com.zhiliaoapp.", "com.snapchat.", "com.linkedin.", "com.ubercab",
	"com.paypal.", "com.adobe.", "org.mozilla.", "com.discord", "com.telegram.",
	"org.telegram.", "com.apple.", "com.dropbox.", "com.skype.", "com.ebay.",
	"com.booking.", "com.airbnb.", "com.revolut.", "com.monzo.", "uk.co.",
}

func appLevel(bundle string) (string, string) {
	low := strings.ToLower(bundle)
	if strings.Contains(low, "enterprise") || strings.Contains(low, "inhouse") || strings.Contains(low, ".mdm") {
		return "risk", "Enterprise or managed app"
	}
	for _, v := range knownVendors {
		if strings.HasPrefix(low, v) {
			return "info", "Known publisher"
		}
	}
	return "warn", "Unknown publisher"
}

// InspectIPhonePersistence lists configuration profiles and enterprise or
// unknown app identifiers recorded in a local iPhone backup.
func InspectIPhonePersistence(dir string) (*PersistenceReport, error) {
	meta, err := loadIPhoneMeta(dir)
	if err != nil {
		return nil, err
	}
	rep := &PersistenceReport{
		Source:        "iphone",
		Device:        meta.DeviceName,
		OSVersion:     meta.Version,
		Checks:        make([]CheckItem, 0),
		DeviceAdmins:  make([]NamedItem, 0),
		Accessibility: make([]NamedItem, 0),
		Sideloaded:    make([]NamedItem, 0),
		Network:       make([]NamedItem, 0),
		Profiles:      make([]NamedItem, 0),
		Apps:          make([]NamedItem, 0),
	}

	profiles, readable := listBackupProfiles(meta.Dir)
	switch {
	case !readable && meta.Encrypted:
		rep.Checks = append(rep.Checks, CheckItem{ID: "profiles", Label: "Configuration profiles", Value: "Locked", Detail: "Encrypted backup hides profile list", Level: "info"})
	case !readable:
		rep.Checks = append(rep.Checks, CheckItem{ID: "profiles", Label: "Configuration profiles", Value: "Unknown", Detail: "Manifest.db unreadable", Level: "info"})
	default:
		rep.Profiles = profileNamedItems(profiles)
		c := CheckItem{ID: "profiles", Label: "Configuration profiles", Value: "None", Detail: "No profiles in backup", Level: "ok"}
		if len(profiles) > 0 {
			c.Value = fmt.Sprintf("%d found", len(profiles))
			c.Detail = "Remove profiles you do not recognise"
			c.Level = "warn"
			for _, p := range rep.Profiles {
				if p.Level == "risk" {
					c.Level = "risk"
				}
			}
		}
		rep.Checks = append(rep.Checks, c)
	}

	flagged := 0
	enterprise := 0
	for _, b := range meta.Installed {
		if strings.HasPrefix(b, "com.apple.") {
			continue
		}
		level, detail := appLevel(b)
		if level == "warn" {
			flagged++
		}
		if level == "risk" {
			enterprise++
		}
		rep.Apps = append(rep.Apps, NamedItem{Name: b, Detail: detail, Level: level})
	}
	sort.SliceStable(rep.Apps, func(i, j int) bool {
		rank := func(l string) int {
			switch l {
			case "risk":
				return 0
			case "warn":
				return 1
			}
			return 2
		}
		if rank(rep.Apps[i].Level) != rank(rep.Apps[j].Level) {
			return rank(rep.Apps[i].Level) < rank(rep.Apps[j].Level)
		}
		return rep.Apps[i].Name < rep.Apps[j].Name
	})
	if len(meta.Installed) == 0 {
		rep.Checks = append(rep.Checks, CheckItem{ID: "apps", Label: "App identifiers", Value: "Not listed", Detail: "Backup info has no app list", Level: "info"})
	} else {
		c := CheckItem{ID: "apps", Label: "App identifiers", Value: fmt.Sprintf("%d apps", len(rep.Apps)), Detail: "No enterprise or unknown apps", Level: "ok"}
		if enterprise > 0 {
			c.Value = fmt.Sprintf("%d enterprise", enterprise)
			c.Detail = "Enterprise apps can be installed outside the App Store"
			c.Level = "risk"
		} else if flagged > 0 {
			c.Value = fmt.Sprintf("%d unknown", flagged)
			c.Detail = "Review apps from unknown publishers"
			c.Level = "warn"
		}
		rep.Checks = append(rep.Checks, c)
	}

	rep.Status, rep.ReviewCount = tally(rep.Checks)
	return rep, nil
}
