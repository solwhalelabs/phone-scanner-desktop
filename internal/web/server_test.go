package web

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/indicators"
)

func newTestServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	domIdx, err := indicators.LoadDomainIndex()
	if err != nil {
		t.Fatalf("load domain idx: %v", err)
	}
	stalkerIdx, err := indicators.LoadStalkerwareIndex()
	if err != nil {
		t.Fatalf("load stalker idx: %v", err)
	}
	srv := NewServer(domIdx, stalkerIdx, nil)
	return srv, srv.Handler()
}

func TestWebAPIMetaAndNDJSON(t *testing.T) {
	srv, h := newTestServer(t)

	// GET / injects CSRF meta tag and hardened security headers
	idxReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	idxRec := httptest.NewRecorder()
	h.ServeHTTP(idxRec, idxReq)
	if idxRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", idxRec.Code)
	}
	if !strings.Contains(idxRec.Body.String(), srv.CSRFToken) {
		t.Fatalf("expected CSRF token meta tag in index.html")
	}
	if idxRec.Header().Get("Permissions-Policy") == "" || idxRec.Header().Get("Cross-Origin-Opener-Policy") != "same-origin" || idxRec.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" {
		t.Fatalf("missing hardened headers: %+v", idxRec.Header())
	}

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

	// Host header protection (including spoofed prefix attempts)
	for _, host := range []string{"evil.example", "127.0.0.1:80@evil.com", "127.0.0.1:80.evil.com"} {
		badHost := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/meta", nil)
		badHost.Host = host
		badRec := httptest.NewRecorder()
		h.ServeHTTP(badRec, badHost)
		if badRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for Host %q, got %d", host, badRec.Code)
		}
	}

	// POST /api/scan/ndjson without CSRF token -> 403
	noTokReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/scan/ndjson", strings.NewReader("{}"))
	noTokRec := httptest.NewRecorder()
	h.ServeHTTP(noTokRec, noTokReq)
	if noTokRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", noTokRec.Code)
	}

	// POST /api/scan/ndjson with spoofed Origin -> 403
	for _, origin := range []string{"http://127.0.0.1:80@evil.com", "http://127.0.0.1:80.evil.com", "http://127.0.0.1:9999", "https://evil.example"} {
		badOrig := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/scan/ndjson", strings.NewReader("{}"))
		badOrig.Header.Set("Origin", origin)
		badOrig.Header.Set("X-SolWhale-Token", srv.CSRFToken)
		badOrigRec := httptest.NewRecorder()
		h.ServeHTTP(badOrigRec, badOrig)
		if badOrigRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for Origin %q, got %d", origin, badOrigRec.Code)
		}
	}

	// POST /api/scan/ndjson with valid CSRF token + matching Origin -> 200
	body := strings.NewReader(`{"domain":"example.com","bundleID":"com.apple.mobilesafari"}` + "\n")
	scanReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/scan/ndjson", body)
	scanReq.Header.Set("Origin", "http://127.0.0.1:8080")
	scanReq.Header.Set("X-SolWhale-Token", srv.CSRFToken)
	scanRec := httptest.NewRecorder()
	h.ServeHTTP(scanRec, scanReq)
	if scanRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on ndjson scan, got %d: %s", scanRec.Code, scanRec.Body.String())
	}
}

func TestLoopbackEnforcement(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, bad := range []string{"0.0.0.0:0", "192.168.1.1:8080", "example.com:8080", ":8080"} {
		if err := ListenAndServe(context.Background(), bad, false, srv); err == nil {
			t.Fatalf("expected ListenAndServe to reject non-loopback addr %q", bad)
		}
	}
	for _, good := range []string{"127.0.0.1:0", "localhost:8080", "[::1]:0"} {
		if err := validateLoopbackAddr(good); err != nil {
			t.Fatalf("expected validateLoopbackAddr to accept %q, got %v", good, err)
		}
	}
}

func TestWebAPIToolsPassGenScamShieldAndPhotoClean(t *testing.T) {
	srv, h := newTestServer(t)

	// PassGen
	pgReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/tools/passgen",
		strings.NewReader(`{"mode":"password","length":20,"upper":true,"lower":true,"digits":true,"symbols":true,"count":3}`))
	pgReq.Header.Set("X-SolWhale-Token", srv.CSRFToken)
	pgRec := httptest.NewRecorder()
	h.ServeHTTP(pgRec, pgReq)
	if pgRec.Code != http.StatusOK {
		t.Fatalf("passgen expected 200, got %d: %s", pgRec.Code, pgRec.Body.String())
	}

	// Scam Shield (offline check)
	ssReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/tools/scam-shield",
		strings.NewReader(`{"input":"http://paypal-login.tk","live":false}`))
	ssReq.Header.Set("X-SolWhale-Token", srv.CSRFToken)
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
	_, _ = fw.Write([]byte{0xFF, 0xD8, 0xFF, 0xFE, 0x00, 0x06, 't', 'e', 's', 't', 0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xD9})
	_ = mw.Close()

	pcReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/tools/photo-clean", &buf)
	pcReq.Header.Set("Content-Type", mw.FormDataContentType())
	pcReq.Header.Set("X-SolWhale-Token", srv.CSRFToken)
	pcRec := httptest.NewRecorder()
	h.ServeHTTP(pcRec, pcReq)
	if pcRec.Code != http.StatusOK {
		t.Fatalf("photo-clean expected 200, got %d: %s", pcRec.Code, pcRec.Body.String())
	}

	// Room Sweep rejects external CIDR
	rsReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/tools/room-sweep",
		strings.NewReader(`{"subnet":"1.1.1.0/24"}`))
	rsReq.Header.Set("X-SolWhale-Token", srv.CSRFToken)
	rsRec := httptest.NewRecorder()
	h.ServeHTTP(rsRec, rsReq)
	if rsRec.Code != http.StatusBadRequest {
		t.Fatalf("room-sweep external CIDR expected 400, got %d", rsRec.Code)
	}
	// Room Sweep stream also rejects external CIDR with 400
	rssReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/tools/room-sweep/stream",
		strings.NewReader(`{"subnet":"1.1.1.0/24"}`))
	rssReq.Header.Set("X-SolWhale-Token", srv.CSRFToken)
	rssRec := httptest.NewRecorder()
	h.ServeHTTP(rssRec, rssReq)
	if rssRec.Code != http.StatusBadRequest {
		t.Fatalf("room-sweep stream external CIDR expected 400, got %d", rssRec.Code)
	}
}
