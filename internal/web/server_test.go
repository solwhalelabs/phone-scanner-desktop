package web

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/indicators"
)

func newTestServer(t *testing.T) http.Handler {
	t.Helper()
	domIdx, err := indicators.LoadDomainIndex()
	if err != nil {
		t.Fatalf("load domain idx: %v", err)
	}
	stalkerIdx, err := indicators.LoadStalkerwareIndex()
	if err != nil {
		t.Fatalf("load stalker idx: %v", err)
	}
	return NewServer(domIdx, stalkerIdx, nil).Handler()
}

func TestWebAPIMetaAndNDJSON(t *testing.T) {
	h := newTestServer(t)

	// GET /api/meta
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/meta", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var meta map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
		t.Fatalf("decode meta: %v", err)
	}
	if meta["appName"] != "SolWhale Desktop" || meta["version"] != AppVersion {
		t.Fatalf("unexpected app metadata: %+v", meta)
	}
	if cnt, ok := meta["indicatorsCount"].(float64); !ok || cnt < 1000 {
		t.Fatalf("unexpected indicatorsCount: %+v", meta)
	}

	// Host header protection
	badHost := httptest.NewRequest(http.MethodGet, "http://evil.example/api/meta", nil)
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badHost)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-localhost Host, got %d", badRec.Code)
	}

	// POST /api/scan/ndjson
	body := strings.NewReader(`{"domain":"example.com","bundleID":"com.apple.mobilesafari"}` + "\n")
	scanReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/scan/ndjson", body)
	scanRec := httptest.NewRecorder()
	h.ServeHTTP(scanRec, scanReq)
	if scanRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on ndjson scan, got %d: %s", scanRec.Code, scanRec.Body.String())
	}
}

func TestWebAPIToolsPassGenScamShieldAndPhotoClean(t *testing.T) {
	h := newTestServer(t)

	// PassGen
	pgReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/tools/passgen",
		strings.NewReader(`{"mode":"password","length":20,"upper":true,"lower":true,"digits":true,"symbols":true,"count":3}`))
	pgRec := httptest.NewRecorder()
	h.ServeHTTP(pgRec, pgReq)
	if pgRec.Code != http.StatusOK {
		t.Fatalf("passgen expected 200, got %d: %s", pgRec.Code, pgRec.Body.String())
	}

	// Scam Shield (offline check)
	ssReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/tools/scam-shield",
		strings.NewReader(`{"input":"http://paypal-login.tk","live":false}`))
	ssRec := httptest.NewRecorder()
	h.ServeHTTP(ssRec, ssReq)
	if ssRec.Code != http.StatusOK {
		t.Fatalf("scam-shield expected 200, got %d: %s", ssRec.Code, ssRec.Body.String())
	}
	var ssResp map[string]any
	_ = json.Unmarshal(ssRec.Body.Bytes(), &ssResp)
	if ssResp["verdict"] != "high" {
		t.Fatalf("expected high verdict, got %+v", ssResp)
	}

	// Photo Clean
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "sample.jpg")
	// Minimal JPEG with COM segment
	_, _ = fw.Write([]byte{0xFF, 0xD8, 0xFF, 0xFE, 0x00, 0x06, 't', 'e', 's', 't', 0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xD9})
	_ = mw.Close()

	pcReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/tools/photo-clean", &buf)
	pcReq.Header.Set("Content-Type", mw.FormDataContentType())
	pcRec := httptest.NewRecorder()
	h.ServeHTTP(pcRec, pcReq)
	if pcRec.Code != http.StatusOK {
		t.Fatalf("photo-clean expected 200, got %d: %s", pcRec.Code, pcRec.Body.String())
	}

	// Room Sweep rejects external CIDR
	rsReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/tools/room-sweep",
		strings.NewReader(`{"subnet":"1.1.1.0/24"}`))
	rsRec := httptest.NewRecorder()
	h.ServeHTTP(rsRec, rsReq)
	if rsRec.Code != http.StatusBadRequest {
		t.Fatalf("room-sweep external CIDR expected 400, got %d", rsRec.Code)
	}
	// Room Sweep stream also rejects external CIDR with 400
	rssReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/tools/room-sweep/stream",
		strings.NewReader(`{"subnet":"1.1.1.0/24"}`))
	rssRec := httptest.NewRecorder()
	h.ServeHTTP(rssRec, rssReq)
	if rssRec.Code != http.StatusBadRequest {
		t.Fatalf("room-sweep stream external CIDR expected 400, got %d", rssRec.Code)
	}
}
