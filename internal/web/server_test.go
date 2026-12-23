package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/indicators"
)

func TestWebAPIMetaAndNDJSON(t *testing.T) {
	domIdx, err := indicators.LoadDomainIndex()
	if err != nil {
		t.Fatal(err)
	}
	stalkerIdx, err := indicators.LoadStalkerwareIndex()
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(domIdx, stalkerIdx, nil)
	h := srv.Handler()

	// 1. /api/meta
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/meta", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing Content-Security-Policy header")
	}
	var meta map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if int(meta["indicatorsCount"].(float64)) != 1438 {
		t.Fatalf("expected 1438 indicators in /api/meta, got %v", meta["indicatorsCount"])
	}

	// 2. /api/scan/ndjson
	body := `{"domain":"urlpush.net","bundleID":"com.apple.MobileSMS"}`
	req2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/scan/ndjson", strings.NewReader(body))
	req2.Header.Set("Content-Type", "text/plain")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec2.Code, rec2.Body.String())
	}
	if !strings.Contains(rec2.Body.String(), "urlpush.net") {
		t.Fatalf("expected urlpush.net match in response: %s", rec2.Body.String())
	}

	// 3. Reject non-localhost Host header (DNS rebinding defence)
	req3 := httptest.NewRequest(http.MethodGet, "http://evil.example/api/meta", nil)
	req3.Host = "evil.example"
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host, got %d", rec3.Code)
	}
}
