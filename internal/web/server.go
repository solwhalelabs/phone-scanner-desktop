package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/android"
	"github.com/solwhalelabs/phone-scanner-desktop/internal/indicators"
	"github.com/solwhalelabs/phone-scanner-desktop/internal/iphone"
	"github.com/solwhalelabs/phone-scanner-desktop/internal/tools"
)

const AppVersion = "2.2.0"

//go:embed static/*
var staticFS embed.FS

type Server struct {
	DomainIdx  *indicators.DomainIndex
	StalkerIdx *indicators.StalkerwareIndex
	ADBRunner  android.Runner
	BoundAddr  string
	CSRFToken  string
}

func generateCSRFToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("failed to generate CSRF token: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func NewServer(domIdx *indicators.DomainIndex, stalkerIdx *indicators.StalkerwareIndex, runner android.Runner) *Server {
	if runner == nil {
		runner = android.ExecRunner{}
	}
	return &Server{
		DomainIdx:  domIdx,
		StalkerIdx: stalkerIdx,
		ADBRunner:  runner,
		CSRFToken:  generateCSRFToken(),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(sub))

	mux.HandleFunc("/api/meta", s.handleMeta)
	mux.HandleFunc("/api/scan/ndjson", s.handleScanNDJSON)
	mux.HandleFunc("/api/scan/iphone-backup", s.handleScanBackup)
	mux.HandleFunc("/api/scan/adb", s.handleScanADB)
	mux.HandleFunc("/api/tools/room-sweep", s.handleRoomSweep)
	mux.HandleFunc("/api/tools/room-sweep/stream", s.handleRoomSweepStream)
	mux.HandleFunc("/api/tools/passgen", s.handlePassGen)
	mux.HandleFunc("/api/tools/scam-shield", s.handleScamShield)
	mux.HandleFunc("/api/tools/photo-clean", s.handlePhotoClean)
	mux.HandleFunc("/api/tools/hardening", s.handleHardening)
	mux.HandleFunc("/api/tools/persistence", s.handlePersistence)
	mux.HandleFunc("/api/tools/lockdown-guide", s.handleLockdownGuide)
	indexBytes, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		panic(err)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			metaTag := fmt.Sprintf("<head>\n  <meta name=\"solwhale-csrf\" content=\"%s\">", s.CSRFToken)
			body := strings.Replace(string(indexBytes), "<head>", metaTag, 1)
			_, _ = io.WriteString(w, body)
			return
		}
		fileServer.ServeHTTP(w, r)
	})

	return s.withSecurityHeaders(mux)
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func validateLoopbackAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid bind address %q: %w", addr, err)
	}
	if !isLoopbackHost(host) {
		return fmt.Errorf("refusing to bind to non-loopback address %q (only 127.0.0.1, ::1, or localhost allowed)", addr)
	}
	if portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 0 || port > 65535 {
			return fmt.Errorf("invalid port in bind address %q", addr)
		}
	}
	return nil
}

func isAllowedHost(hostHeader, boundAddr string) bool {
	if hostHeader == "" {
		return false
	}
	h, portStr, err := net.SplitHostPort(hostHeader)
	if err != nil {
		// Bare host without port
		if strings.ContainsAny(hostHeader, ":/@ ") {
			return false
		}
		h = hostHeader
		portStr = ""
	} else {
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p < 1 || p > 65535 {
			return false
		}
	}
	if !isLoopbackHost(h) {
		return false
	}
	if boundAddr != "" {
		_, boundPort, err := net.SplitHostPort(boundAddr)
		if err != nil || portStr != boundPort {
			return false
		}
	}
	return true
}

func isAllowedOrigin(origin, hostHeader, boundAddr string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if !isAllowedHost(u.Host, boundAddr) {
		return false
	}
	if boundAddr != "" {
		_, oPort, err := net.SplitHostPort(u.Host)
		_, bPort, berr := net.SplitHostPort(boundAddr)
		if err != nil || berr != nil || oPort != bPort {
			return false
		}
	} else if hostHeader != "" && !strings.EqualFold(u.Host, hostHeader) {
		return false
	}
	return true
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")

		if !isAllowedHost(r.Host, s.BoundAddr) {
			http.Error(w, "Invalid Host header", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			origin := r.Header.Get("Origin")
			if origin != "" && !isAllowedOrigin(origin, r.Host, s.BoundAddr) {
				http.Error(w, "Cross-origin requests blocked", http.StatusForbidden)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/api/") {
				tok := r.Header.Get("X-SolWhale-Token")
				if s.CSRFToken == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(s.CSRFToken)) != 1 {
					http.Error(w, "Missing or invalid CSRF token", http.StatusForbidden)
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	localIP, localSubnet := tools.DetectLocalNetwork()
	writeJSON(w, http.StatusOK, map[string]any{
		"appName":          "SolWhale Desktop",
		"version":          AppVersion,
		"indicatorsCount":  s.DomainIdx.Count(),
		"indicatorsSource": s.DomainIdx.Meta.Source,
		"indicatorsDate":   s.DomainIdx.Meta.Updated,
		"referenceUrl":     s.DomainIdx.Meta.ReferenceURL,
		"stalkerwareCount": len(s.StalkerIdx.Meta.Packages),
		"detectedBackups":  iphone.DetectBackups(),
		"localIP":          localIP,
		"localSubnet":      localSubnet,
		"os":               runtime.GOOS,
	})
}

func (s *Server) handleScanNDJSON(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<20)

	var reader io.Reader
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(64 << 20); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Could not parse uploaded file."})
			return
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing file field."})
			return
		}
		defer file.Close()
		reader = file
	} else {
		reader = r.Body
	}

	report, err := iphone.ScanNDJSON(reader, s.DomainIdx)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleScanBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON request."})
		return
	}
	if strings.TrimSpace(req.Path) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Backup folder path is required."})
		return
	}
	report, err := iphone.ScanBackup(req.Path, s.DomainIdx)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleScanADB(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	report := android.ScanADB(r.Context(), s.ADBRunner, s.StalkerIdx)
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleRoomSweep(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req tools.RoomSweepRequest
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req)
	report, err := tools.RunRoomSweep(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, report)
}


func (s *Server) handleRoomSweepStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req tools.RoomSweepRequest
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req)

	// Validate subnet before switching to SSE so bad requests get 400 JSON
	if sub := strings.TrimSpace(req.Subnet); sub != "" {
		ip, _, err := net.ParseCIDR(sub)
		if err != nil {
			ip = net.ParseIP(sub)
		}
		if ip == nil || ip.To4() == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "enter a valid LAN subnet such as 192.168.1.0/24"})
			return
		}
		v4 := ip.To4()
		if v4[0] != 10 && !(v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) && !(v4[0] == 192 && v4[1] == 168) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Room Sweep only scans local LAN ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)"})
			return
		}
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher, _ := w.(http.Flusher)

	sendEvent := func(event string, payload any) {
		b, err := json.Marshal(payload)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
		if flusher != nil {
			flusher.Flush()
		}
	}

	report, err := tools.RunRoomSweepWithProgress(r.Context(), req, func(p tools.SweepProgress) {
		sendEvent("progress", p)
	})
	if err != nil {
		sendEvent("error", map[string]string{"error": err.Error()})
		return
	}
	sendEvent("done", report)
}

func (s *Server) handlePassGen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req tools.PassGenRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON request."})
		return
	}
	res, err := tools.GeneratePassword(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleScamShield(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req tools.ScamShieldRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON request."})
		return
	}
	res, err := tools.CheckURL(r.Context(), req, s.DomainIdx)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePhotoClean(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Could not parse image file (max 32 MB)."})
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing file field."})
		return
	}
	defer file.Close()

	raw, err := io.ReadAll(io.LimitReader(file, 32<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Could not read image bytes."})
		return
	}
	name := "photo.jpg"
	if header != nil && header.Filename != "" {
		name = header.Filename
	}
	res, err := tools.CleanPhotoMetadata(name, raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type sourceRequest struct {
	Source string `json:"source"`
	Path   string `json:"path"`
}

func decodeSource(w http.ResponseWriter, r *http.Request) (sourceRequest, bool) {
	var req sourceRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON request."})
		return req, false
	}
	req.Source = strings.ToLower(strings.TrimSpace(req.Source))
	if req.Source != "iphone" && req.Source != "android" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Choose iPhone or Android."})
		return req, false
	}
	if req.Source == "iphone" && strings.TrimSpace(req.Path) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Backup folder path is required."})
		return req, false
	}
	return req, true
}

func (s *Server) handleHardening(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	req, ok := decodeSource(w, r)
	if !ok {
		return
	}
	if req.Source == "android" {
		writeJSON(w, http.StatusOK, tools.CheckAndroidPosture(r.Context(), s.ADBRunner))
		return
	}
	rep, err := tools.CheckIPhoneBackup(req.Path)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handlePersistence(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	req, ok := decodeSource(w, r)
	if !ok {
		return
	}
	if req.Source == "android" {
		writeJSON(w, http.StatusOK, tools.InspectAndroidPersistence(r.Context(), s.ADBRunner))
		return
	}
	rep, err := tools.InspectIPhonePersistence(req.Path)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleLockdownGuide(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, tools.GetLockdownGuide())
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func ListenAndServe(ctx context.Context, addr string, openBrowser bool, srv *Server) error {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	if err := validateLoopbackAddr(addr); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv.BoundAddr = ln.Addr().String()
	url := fmt.Sprintf("http://%s/", ln.Addr().String())
	fmt.Printf("SolWhale Desktop v%s running locally at %s\n", AppVersion, url)
	fmt.Println("All data stays on this machine. Press Ctrl+C to stop.")

	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	if openBrowser {
		go func() {
			time.Sleep(200 * time.Millisecond)
			_ = launchBrowser(url)
		}()
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutCtx)
	}()

	err = httpServer.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func launchBrowser(url string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}
