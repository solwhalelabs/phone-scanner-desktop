package android

import (
	"context"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/indicators"
)

type Runner interface {
	LookPath(file string) (string, error)
	Run(ctx context.Context, name string, args ...string) (string, error)
}

type ExecRunner struct{}

func (ExecRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

type AppAlert struct {
	Package          string   `json:"package"`
	Installer        string   `json:"installer"`
	Sideloaded       bool     `json:"sideloaded"`
	StalkerwareMatch string   `json:"stalkerwareMatch,omitempty"`
	Accessibility    bool     `json:"accessibility"`
	DeviceAdmin      bool     `json:"deviceAdmin"`
	SensitivePerms   []string `json:"sensitivePermissions,omitempty"`
	Reasons          []string `json:"reasons"`
	Severity         string   `json:"severity"`
}

type ADBReport struct {
	Status                string     `json:"status"`
	Message               string     `json:"message,omitempty"`
	DeviceSerial          string     `json:"deviceSerial,omitempty"`
	TotalPackages         int        `json:"totalPackages"`
	UserPackages          int        `json:"userPackages"`
	SideloadedCount       int        `json:"sideloadedCount"`
	AccessibilityServices []string   `json:"accessibilityServices"`
	DeviceAdmins          []string   `json:"deviceAdmins"`
	Alerts                []AppAlert `json:"alerts"`
}

type pkgEntry struct {
	Package   string
	APKPath   string
	Installer string
	IsSystem  bool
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

var sensitivePermNames = []string{
	"READ_SMS",
	"RECEIVE_SMS",
	"SEND_SMS",
	"READ_CALL_LOG",
	"PROCESS_OUTGOING_CALLS",
	"RECORD_AUDIO",
	"ACCESS_FINE_LOCATION",
	"ACCESS_BACKGROUND_LOCATION",
	"SYSTEM_ALERT_WINDOW",
	"REQUEST_INSTALL_PACKAGES",
	"BIND_ACCESSIBILITY_SERVICE",
	"BIND_DEVICE_ADMIN",
}

func ScanADB(ctx context.Context, runner Runner, stalkerIdx *indicators.StalkerwareIndex) *ADBReport {
	report := &ADBReport{
		Status:                "clean",
		AccessibilityServices: make([]string, 0),
		DeviceAdmins:          make([]string, 0),
		Alerts:                make([]AppAlert, 0),
	}

	if runner == nil {
		runner = ExecRunner{}
	}

	adbPath, err := runner.LookPath("adb")
	if err != nil || adbPath == "" {
		report.Status = "unavailable"
		report.Message = "Android Platform Tools (adb) not found in PATH. Install Android Platform Tools, connect your phone over USB with USB debugging enabled, and run again."
		return report
	}

	runCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	devOut, err := runner.Run(runCtx, adbPath, "devices", "-l")
	if err != nil {
		report.Status = "error"
		report.Message = "Could not query adb devices: " + strings.TrimSpace(devOut)
		return report
	}

	serial, state := parseFirstDevice(devOut)
	if serial == "" {
		report.Status = "no_device"
		report.Message = "No Android device detected. Connect your phone via USB, enable USB debugging in Developer Options, and try again."
		return report
	}
	if state == "unauthorized" {
		report.Status = "unauthorised"
		report.Message = "Device detected (" + serial + ") but unauthorised. Tap Allow on the USB debugging prompt on your phone and run again."
		report.DeviceSerial = serial
		return report
	}
	if state != "device" {
		report.Status = "no_device"
		report.Message = "Device " + serial + " is currently " + state + ". Reconnect the cable and try again."
		report.DeviceSerial = serial
		return report
	}

	report.DeviceSerial = serial

	pkgOut, err := runner.Run(runCtx, adbPath, "-s", serial, "shell", "pm", "list", "packages", "-f", "-i")
	if err != nil {
		report.Status = "error"
		report.Message = "Failed to list Android packages via adb."
		return report
	}
	pkgs := parsePackages(pkgOut)
	report.TotalPackages = len(pkgs)

	accOut, _ := runner.Run(runCtx, adbPath, "-s", serial, "shell", "settings", "get", "secure", "enabled_accessibility_services")
	accSet := parseAccessibilityPackages(accOut)
	for p := range accSet {
		report.AccessibilityServices = append(report.AccessibilityServices, p)
	}
	sort.Strings(report.AccessibilityServices)

	dpOut, _ := runner.Run(runCtx, adbPath, "-s", serial, "shell", "dumpsys", "device_policy")
	adminSet := parseDeviceAdmins(dpOut)
	for p := range adminSet {
		report.DeviceAdmins = append(report.DeviceAdmins, p)
	}
	sort.Strings(report.DeviceAdmins)

	for _, p := range pkgs {
		if !p.IsSystem {
			report.UserPackages++
		}
		stalkerLabel, isStalker := stalkerIdx.MatchPackage(p.Package)
		hasAcc := accSet[p.Package]
		hasAdmin := adminSet[p.Package]
		sideloaded := !p.IsSystem && !trustedInstallers[p.Installer]

		if sideloaded {
			report.SideloadedCount++
		}

		var perms []string
		if !p.IsSystem || isStalker || hasAcc || hasAdmin {
			dumpOut, err := runner.Run(runCtx, adbPath, "-s", serial, "shell", "dumpsys", "package", p.Package)
			if err == nil {
				perms = parseGrantedSensitivePerms(dumpOut)
			}
		}

		reasons := make([]string, 0)
		severity := ""

		if isStalker {
			reasons = append(reasons, "Matches known stalkerware indicator ("+stalkerLabel+")")
			severity = "high"
		}
		if hasAcc && hasAdmin {
			reasons = append(reasons, "Holds both Accessibility Service and Device Administrator privileges")
			severity = "high"
		}
		if sideloaded {
			reasons = append(reasons, "Sideloaded outside Play Store (installer: "+p.Installer+")")
			if severity == "" {
				severity = "medium"
			}
		}

		hasSMSOrCall := hasAnyPerm(perms, "READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "RECORD_AUDIO")
		hasOverlay := hasAnyPerm(perms, "SYSTEM_ALERT_WINDOW")

		if (hasAcc || hasOverlay) && hasSMSOrCall {
			reasons = append(reasons, "High-risk permission combination (Accessibility/Overlay with SMS, Call Log, or Audio)")
			severity = "high"
		} else if sideloaded && (hasAcc || hasAdmin || hasSMSOrCall) {
			reasons = append(reasons, "Sideloaded app with elevated privileges or communication access")
			severity = "high"
		} else if hasAcc && !p.IsSystem {
			reasons = append(reasons, "Active Accessibility Service on a user-installed app")
			if severity == "" {
				severity = "medium"
			}
		} else if hasAdmin && !p.IsSystem {
			reasons = append(reasons, "Active Device Administrator on a user-installed app")
			if severity == "" {
				severity = "medium"
			}
		}

		if len(reasons) > 0 {
			report.Alerts = append(report.Alerts, AppAlert{
				Package:          p.Package,
				Installer:        p.Installer,
				Sideloaded:       sideloaded,
				StalkerwareMatch: stalkerLabel,
				Accessibility:    hasAcc,
				DeviceAdmin:      hasAdmin,
				SensitivePerms:   perms,
				Reasons:          reasons,
				Severity:         severity,
			})
		}
	}

	sort.Slice(report.Alerts, func(i, j int) bool {
		if report.Alerts[i].Severity != report.Alerts[j].Severity {
			return report.Alerts[i].Severity == "high"
		}
		return report.Alerts[i].Package < report.Alerts[j].Package
	})

	if len(report.Alerts) > 0 {
		report.Status = "matches"
	}

	return report
}

func parseFirstDevice(out string) (string, string) {
	lines := strings.Split(out, "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "List of devices") || strings.HasPrefix(line, "*") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			return fields[0], fields[1]
		}
	}
	return "", ""
}

func parsePackages(out string) []pkgEntry {
	lines := strings.Split(out, "\n")
	entries := make([]pkgEntry, 0, len(lines))
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "package:") {
			continue
		}
		rest := strings.TrimPrefix(line, "package:")
		installer := "null"
		if idx := strings.LastIndex(rest, "installer="); idx >= 0 {
			installer = strings.TrimSpace(rest[idx+len("installer="):])
			rest = strings.TrimSpace(rest[:idx])
		}
		eq := strings.LastIndex(rest, "=")
		if eq < 0 {
			continue
		}
		apkPath := strings.TrimSpace(rest[:eq])
		pkg := strings.TrimSpace(rest[eq+1:])
		if pkg == "" {
			continue
		}
		isSys := strings.HasPrefix(apkPath, "/system/") ||
			strings.HasPrefix(apkPath, "/vendor/") ||
			strings.HasPrefix(apkPath, "/product/") ||
			strings.HasPrefix(apkPath, "/system_ext/") ||
			strings.HasPrefix(apkPath, "/apex/") ||
			strings.HasPrefix(apkPath, "/odm/")
		entries = append(entries, pkgEntry{
			Package:   pkg,
			APKPath:   apkPath,
			Installer: installer,
			IsSystem:  isSys,
		})
	}
	return entries
}

func parseAccessibilityPackages(out string) map[string]bool {
	res := make(map[string]bool)
	s := strings.TrimSpace(out)
	if s == "" || s == "null" {
		return res
	}
	for _, part := range strings.Split(s, ":") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		pkg := part
		if slash := strings.Index(part, "/"); slash > 0 {
			pkg = part[:slash]
		}
		if pkg != "" {
			res[pkg] = true
		}
	}
	return res
}

func parseDeviceAdmins(out string) map[string]bool {
	res := make(map[string]bool)
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if idx := strings.Index(line, "ComponentInfo{"); idx >= 0 {
			sub := line[idx+len("ComponentInfo{"):]
			if slash := strings.Index(sub, "/"); slash > 0 {
				pkg := strings.TrimSpace(sub[:slash])
				if pkg != "" {
					res[pkg] = true
				}
			}
		} else if idx := strings.Index(line, "admin=ComponentInfo{"); idx >= 0 {
			sub := line[idx+len("admin=ComponentInfo{"):]
			if slash := strings.Index(sub, "/"); slash > 0 {
				pkg := strings.TrimSpace(sub[:slash])
				if pkg != "" {
					res[pkg] = true
				}
			}
		}
	}
	return res
}

func parseGrantedSensitivePerms(out string) []string {
	found := make(map[string]bool)
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.Contains(line, "android.permission.") {
			continue
		}
		if strings.Contains(line, "granted=false") {
			continue
		}
		if !strings.Contains(line, "granted=true") && strings.Contains(line, "granted=") {
			continue
		}
		for _, perm := range sensitivePermNames {
			if strings.Contains(line, "android.permission."+perm) {
				found[perm] = true
			}
		}
	}
	outList := make([]string, 0, len(found))
	for p := range found {
		outList = append(outList, p)
	}
	sort.Strings(outList)
	return outList
}

func hasAnyPerm(perms []string, targets ...string) bool {
	for _, p := range perms {
		for _, t := range targets {
			if p == t {
				return true
			}
		}
	}
	return false
}
