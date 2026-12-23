package iphone

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/indicators"
)

func mustLoadIndicators(t *testing.T) *indicators.DomainIndex {
	t.Helper()
	idx, err := indicators.LoadDomainIndex()
	if err != nil {
		t.Fatalf("LoadDomainIndex failed: %v", err)
	}
	if idx.Count() != 1438 {
		t.Fatalf("expected 1438 indicators, got %d", idx.Count())
	}
	return idx
}

func TestScanNDJSON(t *testing.T) {
	idx := mustLoadIndicators(t)

	cleanInput := strings.Join([]string{
		`{"domain":"apple.com","bundleID":"com.apple.mobilesafari","timeStamp":"2026-12-23T10:00:00Z"}`,
		`{"domain":"example.org","bundleID":"com.apple.MobileSMS","timeStamp":"2026-12-23T10:01:00Z"}`,
	}, "\n")
	cleanRep, err := ScanNDJSON(strings.NewReader(cleanInput), idx)
	if err != nil {
		t.Fatalf("ScanNDJSON clean error: %v", err)
	}
	if cleanRep.Status != "clean" || len(cleanRep.Matches) != 0 {
		t.Fatalf("expected clean report with 0 matches, got status=%s matches=%d", cleanRep.Status, len(cleanRep.Matches))
	}
	if cleanRep.UniqueDomains != 2 {
		t.Fatalf("expected 2 unique domains, got %d", cleanRep.UniqueDomains)
	}

	hitInput := strings.Join([]string{
		`{"domain":"apple.com","bundleID":"com.apple.mobilesafari","timeStamp":"2026-12-23T10:00:00Z"}`,
		`{"domain":"urlpush.net","bundleID":"com.apple.MobileSMS","timeStamp":"2026-12-23T10:05:00Z"}`,
		`{"domain":"cdn.urlpush.net","bundleID":"com.apple.mobilesafari","timeStamp":"2026-12-23T10:06:00Z"}`,
	}, "\n")
	hitRep, err := ScanNDJSON(strings.NewReader(hitInput), idx)
	if err != nil {
		t.Fatalf("ScanNDJSON hit error: %v", err)
	}
	if hitRep.Status != "matches" || len(hitRep.Matches) != 2 {
		t.Fatalf("expected 2 matches, got status=%s matches=%+v", hitRep.Status, hitRep.Matches)
	}
	for _, m := range hitRep.Matches {
		if m.Indicator != "urlpush.net" {
			t.Fatalf("expected indicator urlpush.net, got %s", m.Indicator)
		}
	}
}

func TestScanBackupSQLiteAndProfile(t *testing.T) {
	idx := mustLoadIndicators(t)
	tmpDir := t.TempDir()

	plist := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>IsEncrypted</key><false/></dict></plist>`
	if err := os.WriteFile(filepath.Join(tmpDir, "Manifest.plist"), []byte(plist), 0o600); err != nil {
		t.Fatal(err)
	}

	manifestPath := filepath.Join(tmpDir, "Manifest.db")
	mdb, err := sql.Open("sqlite", manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = mdb.Exec(`
		CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);
		INSERT INTO Files (fileID, domain, relativePath, flags) VALUES
			('3d0d7e5fb2ce288813306e4d4636395e047a3d28', 'HomeDomain', 'Library/SMS/sms.db', 1),
			('1a0e7afc19d307da602ccdcece51af33afe92c53', 'HomeDomain', 'Library/Safari/History.db', 1),
			('ab1234567890abcdef1234567890abcdef123456', 'SystemPreferencesDomain', 'Library/ConfigurationProfiles/remote.mobileconfig', 1);
	`)
	if err != nil {
		t.Fatal(err)
	}
	mdb.Close()

	if err := os.MkdirAll(filepath.Join(tmpDir, "3d"), 0o700); err != nil {
		t.Fatal(err)
	}
	smsPath := filepath.Join(tmpDir, "3d", smsFileID)
	sdb, err := sql.Open("sqlite", smsPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = sdb.Exec(`
		CREATE TABLE message (ROWID INTEGER PRIMARY KEY, text TEXT);
		INSERT INTO message (text) VALUES ('Hello, see https://example.com for details');
		INSERT INTO message (text) VALUES ('Check this link https://urlpush.net/track?id=1');
	`)
	if err != nil {
		t.Fatal(err)
	}
	sdb.Close()

	if err := os.MkdirAll(filepath.Join(tmpDir, "1a"), 0o700); err != nil {
		t.Fatal(err)
	}
	histPath := filepath.Join(tmpDir, "1a", historyFileID)
	hdb, err := sql.Open("sqlite", histPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = hdb.Exec(`
		CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT);
		INSERT INTO history_items (url) VALUES ('https://www.wikipedia.org/');
		INSERT INTO history_items (url) VALUES ('https://14-tracking.com/login');
	`)
	if err != nil {
		t.Fatal(err)
	}
	hdb.Close()

	if err := os.MkdirAll(filepath.Join(tmpDir, "ab"), 0o700); err != nil {
		t.Fatal(err)
	}
	profileXML := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>PayloadDisplayName</key><string>Remote Device Profile</string>
  <key>PayloadOrganization</key><string>Unknown Org</string>
  <key>PayloadIdentifier</key><string>com.unknown.mdm</string>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key><string>com.apple.mdm</string>
      <key>ServerURL</key><string>https://urlpush.net/mdm</string>
    </dict>
    <dict>
      <key>PayloadType</key><string>com.apple.security.root</string>
    </dict>
  </array>
</dict>
</plist>`
	if err := os.WriteFile(filepath.Join(tmpDir, "ab", "ab1234567890abcdef1234567890abcdef123456"), []byte(profileXML), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanBackup(tmpDir, idx)
	if err != nil {
		t.Fatalf("ScanBackup failed: %v", err)
	}
	if rep.Encrypted {
		t.Fatalf("expected unencrypted backup")
	}
	if rep.Status != "matches" {
		t.Fatalf("expected status=matches, got %s", rep.Status)
	}
	if rep.SMSChecked != 2 || rep.HistoryChecked != 2 || rep.ProfilesChecked != 1 {
		t.Fatalf("unexpected counts: sms=%d hist=%d profiles=%d", rep.SMSChecked, rep.HistoryChecked, rep.ProfilesChecked)
	}
	if len(rep.Matches) != 2 {
		t.Fatalf("expected 2 domain matches (SMS + Safari), got %+v", rep.Matches)
	}
	if len(rep.ProfileAlerts) != 1 {
		t.Fatalf("expected 1 profile alert, got %+v", rep.ProfileAlerts)
	}
	if rep.ProfileAlerts[0].Severity != "high" || len(rep.ProfileAlerts[0].DomainMatches) != 1 {
		t.Fatalf("unexpected profile alert details: %+v", rep.ProfileAlerts[0])
	}
}

func TestScanEncryptedBackupGraceful(t *testing.T) {
	idx := mustLoadIndicators(t)
	tmpDir := t.TempDir()

	plist := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>IsEncrypted</key><true/></dict></plist>`
	if err := os.WriteFile(filepath.Join(tmpDir, "Manifest.plist"), []byte(plist), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanBackup(tmpDir, idx)
	if err != nil {
		t.Fatalf("expected graceful handling for encrypted backup, got err: %v", err)
	}
	if !rep.Encrypted || rep.Status != "encrypted" {
		t.Fatalf("expected encrypted status, got %+v", rep)
	}
}
