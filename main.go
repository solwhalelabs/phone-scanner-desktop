package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/android"
	"github.com/solwhalelabs/phone-scanner-desktop/internal/indicators"
	"github.com/solwhalelabs/phone-scanner-desktop/internal/iphone"
	"github.com/solwhalelabs/phone-scanner-desktop/internal/web"
)

const AppVersion = "2.1.0"

func main() {
	iphoneBackup := flag.String("iphone-backup", "", "Path to an unencrypted local iPhone backup directory")
	ndjsonFile := flag.String("ndjson", "", "Path to an iPhone App Privacy Report (.ndjson) file")
	runADB := flag.Bool("adb", false, "Scan a connected Android phone via local adb")
	jsonOut := flag.Bool("json", false, "Print CLI results as JSON")
	noBrowser := flag.Bool("no-browser", false, "Start local web UI without opening the browser")
	addr := flag.String("addr", "127.0.0.1:0", "Local bind address (127.0.0.1 only)")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "SolWhale Desktop v%s — local-only security toolkit by SolWhale Labs\n\nUsage:\n", AppVersion)
		flag.PrintDefaults()
	}
	flag.Parse()

	domIdx, err := indicators.LoadDomainIndex()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load domain indicators: %v\n", err)
		os.Exit(1)
	}
	stalkerIdx, err := indicators.LoadStalkerwareIndex()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load Android package indicators: %v\n", err)
		os.Exit(1)
	}

	if *iphoneBackup != "" || *ndjsonFile != "" || *runADB {
		exitCode := runCLI(*iphoneBackup, *ndjsonFile, *runADB, *jsonOut, domIdx, stalkerIdx)
		os.Exit(exitCode)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := web.NewServer(domIdx, stalkerIdx, android.ExecRunner{})
	if err := web.ListenAndServe(ctx, *addr, !*noBrowser, srv); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}

func runCLI(backupDir, ndjsonPath string, runADB, asJSON bool, domIdx *indicators.DomainIndex, stalkerIdx *indicators.StalkerwareIndex) int {
	hasAlerts := false

	if backupDir != "" {
		report, err := iphone.ScanBackup(backupDir, domIdx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "iPhone backup scan error: %v\n", err)
			return 2
		}
		if asJSON {
			printJSON(report)
		} else {
			fmt.Printf("=== SolWhale Desktop · iPhone Backup: %s ===\n", report.BackupPath)
			if report.Encrypted {
				fmt.Printf("Status: ENCRYPTED — %s\n", report.Message)
			} else {
				fmt.Printf("SMS checked: %d | Safari URLs: %d | Profiles: %d | Matches: %d | Profile alerts: %d\n",
					report.SMSChecked, report.HistoryChecked, report.ProfilesChecked, len(report.Matches), len(report.ProfileAlerts))
				for _, m := range report.Matches {
					fmt.Printf("  [MATCH] %s (%s) -> %s\n", m.Indicator, m.Source, m.Domain)
				}
				for _, p := range report.ProfileAlerts {
					fmt.Printf("  [PROFILE:%s] %s — %v\n", p.Severity, p.DisplayName, p.Reasons)
				}
			}
		}
		if report.Status == "clean" && !asJSON {
			fmt.Println("No match does not prove a device is uncompromised.")
		}
		if report.Status == "matches" {
			hasAlerts = true
		}
	}

	if ndjsonPath != "" {
		report, err := iphone.ScanNDJSONFile(ndjsonPath, domIdx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "NDJSON scan error: %v\n", err)
			return 2
		}
		if asJSON {
			printJSON(report)
		} else {
			fmt.Printf("=== SolWhale Desktop · App Privacy Report: %s ===\n", ndjsonPath)
			fmt.Printf("Lines parsed: %d | Unique domains: %d | Matches: %d\n",
				report.LinesParsed, report.UniqueDomains, len(report.Matches))
			for _, m := range report.Matches {
				fmt.Printf("  [MATCH] %s -> %s (app: %s)\n", m.Indicator, m.Domain, m.BundleID)
			}
			if report.Status == "clean" {
				fmt.Println("No match does not prove a device is uncompromised.")
			}
		}
		if report.Status == "matches" {
			hasAlerts = true
		}
	}

	if runADB {
		report := android.ScanADB(context.Background(), android.ExecRunner{}, stalkerIdx)
		if asJSON {
			printJSON(report)
		} else {
			fmt.Printf("=== SolWhale Desktop · Android ADB ===\n")
			if report.Message != "" {
				fmt.Printf("Status: %s — %s\n", report.Status, report.Message)
			} else {
				fmt.Printf("Device: %s | Total apps: %d | User apps: %d | Sideloaded: %d | Alerts: %d\n",
					report.DeviceSerial, report.TotalPackages, report.UserPackages, report.SideloadedCount, len(report.Alerts))
				for _, a := range report.Alerts {
					fmt.Printf("  [%s] %s — %v\n", a.Severity, a.Package, a.Reasons)
				}
				if report.Status == "clean" {
					fmt.Println("No match does not prove a device is uncompromised.")
				}
			}
		}
		if report.Status == "matches" {
			hasAlerts = true
		}
	}

	if hasAlerts {
		return 1
	}
	return 0
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
