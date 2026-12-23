package iphone

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	_ "modernc.org/sqlite"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/indicators"
)

const (
	smsFileID     = "3d0d7e5fb2ce288813306e4d4636395e047a3d28"
	historyFileID = "1a0e7afc19d307da602ccdcece51af33afe92c53"
)

type DetectedBackup struct {
	Path      string `json:"path"`
	Name      string `json:"name"`
	Encrypted bool   `json:"encrypted"`
}

type BackupDomainMatch struct {
	Source    string `json:"source"`
	Domain    string `json:"domain"`
	Indicator string `json:"indicator"`
	Excerpt   string `json:"excerpt,omitempty"`
}

type BackupReport struct {
	Status          string              `json:"status"`
	BackupPath      string              `json:"backupPath"`
	Encrypted       bool                `json:"encrypted"`
	Message         string              `json:"message,omitempty"`
	SMSChecked      int                 `json:"smsChecked"`
	HistoryChecked  int                 `json:"historyChecked"`
	ProfilesChecked int                 `json:"profilesChecked"`
	IndicatorsCount int                 `json:"indicatorsCount"`
	Matches         []BackupDomainMatch `json:"matches"`
	ProfileAlerts   []ProfileAlert      `json:"profileAlerts"`
	Notes           []string            `json:"notes,omitempty"`
}

func DetectBackups() []DetectedBackup {
	roots := defaultBackupRoots()
	found := make([]DetectedBackup, 0)
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			full := filepath.Join(root, e.Name())
			if _, err := os.Stat(filepath.Join(full, "Manifest.db")); err != nil {
				continue
			}
			found = append(found, DetectedBackup{
				Path:      full,
				Name:      e.Name(),
				Encrypted: isBackupEncrypted(full),
			})
		}
	}
	return found
}

func defaultBackupRoots() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	switch runtime.GOOS {
	case "darwin":
		return []string{
			filepath.Join(home, "Library", "Application Support", "MobileSync", "Backup"),
		}
	case "windows":
		roots := make([]string, 0, 2)
		if appData := os.Getenv("APPDATA"); appData != "" {
			roots = append(roots, filepath.Join(appData, "Apple Computer", "MobileSync", "Backup"))
		}
		roots = append(roots, filepath.Join(home, "Apple", "MobileSync", "Backup"))
		return roots
	default:
		return []string{
			filepath.Join(home, "Library", "Application Support", "MobileSync", "Backup"),
		}
	}
}

func isBackupEncrypted(dir string) bool {
	plistBytes, err := os.ReadFile(filepath.Join(dir, "Manifest.plist"))
	if err != nil {
		return false
	}
	if idx := bytes.Index(plistBytes, []byte("<key>IsEncrypted</key>")); idx >= 0 {
		tail := plistBytes[idx:]
		if len(tail) > 120 {
			tail = tail[:120]
		}
		if bytes.Contains(tail, []byte("<true/>")) {
			return true
		}
		if bytes.Contains(tail, []byte("<false/>")) {
			return false
		}
	}
	if dbHead, err := readFirstBytes(filepath.Join(dir, "Manifest.db"), 16); err == nil {
		if !bytes.HasPrefix(dbHead, []byte("SQLite format 3\x00")) {
			return true
		}
	}
	return false
}

func readFirstBytes(path string, n int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	readN, err := f.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:readN], nil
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

func ScanBackup(dir string, idx *indicators.DomainIndex) (*BackupReport, error) {
	cleanDir := filepath.Clean(strings.TrimSpace(dir))
	info, err := os.Stat(cleanDir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("backup directory not found: %s", cleanDir)
	}

	report := &BackupReport{
		Status:          "clean",
		BackupPath:      cleanDir,
		IndicatorsCount: idx.Count(),
		Matches:         make([]BackupDomainMatch, 0),
		ProfileAlerts:   make([]ProfileAlert, 0),
		Notes:           make([]string, 0),
	}

	if isBackupEncrypted(cleanDir) {
		report.Encrypted = true
		report.Status = "encrypted"
		report.Message = "This backup is encrypted. Create an unencrypted local backup in Finder or iTunes to inspect SMS, Safari history, and configuration profiles."
		return report, nil
	}

	manifestPath := filepath.Join(cleanDir, "Manifest.db")
	if _, err := os.Stat(manifestPath); err != nil {
		return nil, fmt.Errorf("Manifest.db not found in %s", cleanDir)
	}

	manifestDB, err := sql.Open("sqlite", manifestPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open Manifest.db: %w", err)
	}
	defer manifestDB.Close()

	var check int
	if err := manifestDB.QueryRow("SELECT 1 FROM Files LIMIT 1").Scan(&check); err != nil && err != sql.ErrNoRows {
		report.Encrypted = true
		report.Status = "encrypted"
		report.Message = "Manifest.db could not be read as an unencrypted SQLite database. The backup may be encrypted or incomplete."
		return report, nil
	}

	seenMatch := make(map[string]struct{})
	addMatch := func(source, domain, indicator, excerpt string) {
		key := source + "|" + domain + "|" + indicator
		if _, dup := seenMatch[key]; dup {
			return
		}
		seenMatch[key] = struct{}{}
		report.Matches = append(report.Matches, BackupDomainMatch{
			Source:    source,
			Domain:    domain,
			Indicator: indicator,
			Excerpt:   truncate(excerpt, 140),
		})
	}

	smsPath := lookupBackupPath(manifestDB, cleanDir, smsFileID, "HomeDomain", "Library/SMS/sms.db")
	if smsPath != "" {
		checked, err := scanSMSDB(smsPath, idx, addMatch)
		if err != nil {
			report.Notes = append(report.Notes, "SMS database present but unreadable: "+err.Error())
		} else {
			report.SMSChecked = checked
		}
	} else {
		report.Notes = append(report.Notes, "SMS database not found in this backup.")
	}

	historyPath := lookupBackupPath(manifestDB, cleanDir, historyFileID, "HomeDomain", "Library/Safari/History.db")
	if historyPath != "" {
		checked, err := scanSafariHistoryDB(historyPath, idx, addMatch)
		if err != nil {
			report.Notes = append(report.Notes, "Safari History database present but unreadable: "+err.Error())
		} else {
			report.HistoryChecked = checked
		}
	} else {
		report.Notes = append(report.Notes, "Safari History database not found in this backup.")
	}

	profileEntries := lookupProfileEntries(manifestDB, cleanDir)
	for _, pe := range profileEntries {
		data, err := os.ReadFile(pe.DiskPath)
		if err != nil {
			continue
		}
		report.ProfilesChecked++
		if alert := ParseProfileBytes(pe.DisplayPath, data, idx); alert != nil {
			report.ProfileAlerts = append(report.ProfileAlerts, *alert)
		}
	}

	if entries, err := os.ReadDir(cleanDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".mobileconfig") {
				continue
			}
			full := filepath.Join(cleanDir, e.Name())
			data, err := os.ReadFile(full)
			if err != nil {
				continue
			}
			report.ProfilesChecked++
			if alert := ParseProfileBytes(e.Name(), data, idx); alert != nil {
				report.ProfileAlerts = append(report.ProfileAlerts, *alert)
			}
		}
	}

	sort.Slice(report.Matches, func(i, j int) bool {
		if report.Matches[i].Source != report.Matches[j].Source {
			return report.Matches[i].Source < report.Matches[j].Source
		}
		return report.Matches[i].Indicator < report.Matches[j].Indicator
	})

	if len(report.Matches) > 0 || len(report.ProfileAlerts) > 0 {
		report.Status = "matches"
	}

	return report, nil
}

func lookupBackupPath(manifestDB *sql.DB, dir, knownID, domain, relPath string) string {
	var fileID string
	err := manifestDB.QueryRow(
		"SELECT fileID FROM Files WHERE fileID = ? OR (domain = ? AND relativePath = ?) LIMIT 1",
		knownID, domain, relPath,
	).Scan(&fileID)
	if err == nil && fileID != "" {
		if p := resolveBackupFile(dir, fileID); p != "" {
			return p
		}
	}
	return resolveBackupFile(dir, knownID)
}

type profileEntry struct {
	DiskPath    string
	DisplayPath string
}

func lookupProfileEntries(manifestDB *sql.DB, dir string) []profileEntry {
	rows, err := manifestDB.Query(
		"SELECT fileID, relativePath FROM Files WHERE relativePath LIKE '%.mobileconfig' OR relativePath LIKE '%ConfigurationProfiles/%'",
	)
	if err != nil {
		return nil
	}
	defer rows.Close()

	entries := make([]profileEntry, 0)
	for rows.Next() {
		var fileID, relPath string
		if err := rows.Scan(&fileID, &relPath); err != nil {
			continue
		}
		disk := resolveBackupFile(dir, fileID)
		if disk == "" {
			continue
		}
		entries = append(entries, profileEntry{
			DiskPath:    disk,
			DisplayPath: relPath,
		})
	}
	return entries
}

func scanSMSDB(path string, idx *indicators.DomainIndex, addMatch func(source, domain, indicator, excerpt string)) (int, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return 0, err
	}
	defer db.Close()

	rows, err := db.Query("SELECT text FROM message WHERE text IS NOT NULL AND text != ''")
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	count := 0
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			continue
		}
		count++
		for _, host := range indicators.ExtractHostsFromText(text) {
			if ind, ok := idx.MatchDomain(host); ok {
				addMatch("SMS", host, ind, text)
			}
		}
	}
	return count, rows.Err()
}

func scanSafariHistoryDB(path string, idx *indicators.DomainIndex, addMatch func(source, domain, indicator, excerpt string)) (int, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return 0, err
	}
	defer db.Close()

	rows, err := db.Query("SELECT url FROM history_items WHERE url IS NOT NULL AND url != ''")
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	count := 0
	for rows.Next() {
		var rawURL string
		if err := rows.Scan(&rawURL); err != nil {
			continue
		}
		count++
		host := indicators.NormalizeHost(rawURL)
		if host != "" {
			if ind, ok := idx.MatchDomain(host); ok {
				addMatch("Safari History", host, ind, rawURL)
			}
		}
	}
	return count, rows.Err()
}

func truncate(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\n", " "), "\r", " "))
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}
