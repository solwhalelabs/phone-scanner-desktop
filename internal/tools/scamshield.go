package tools

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/indicators"
)

type ScamShieldRequest struct {
	Input string `json:"input"`
	Live  bool   `json:"live"`
}

type ScamSignal struct {
	Severity string `json:"severity"` // "high" | "warn" | "info"
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

type ScamShieldReport struct {
	Input        string       `json:"input"`
	Normalized   string       `json:"normalized"`
	Host         string       `json:"host"`
	Verdict      string       `json:"verdict"` // "clean" | "caution" | "high"
	Score        int          `json:"score"`   // 0-100 risk score
	DNSIPs       []string     `json:"dnsIPs,omitempty"`
	TLSValid     *bool        `json:"tlsValid,omitempty"`
	TLSIssuer    string       `json:"tlsIssuer,omitempty"`
	TLSExpiresIn *int         `json:"tlsExpiresIn,omitempty"`
	FinalURL     string       `json:"finalURL,omitempty"`
	Signals      []ScamSignal `json:"signals"`
}

var riskyTLDs = map[string]bool{
	"tk": true, "ml": true, "ga": true, "cf": true, "gq": true,
	"zip": true, "mov": true, "top": true, "xyz": true, "click": true,
	"loan": true, "work": true, "cam": true, "icu": true, "buzz": true,
	"rest": true, "fit": true, "support": true,
}

var brandKeywords = map[string][]string{
	"paypal":    {"paypal.com"},
	"apple":     {"apple.com", "icloud.com"},
	"icloud":    {"icloud.com", "apple.com"},
	"google":    {"google.com", "googleapis.com"},
	"microsoft": {"microsoft.com", "live.com", "outlook.com"},
	"amazon":    {"amazon.com", "amazon.co.uk", "amazonaws.com"},
	"metamask":  {"metamask.io"},
	"phantom":   {"phantom.app", "phantom.com"},
	"coinbase":  {"coinbase.com"},
	"binance":   {"binance.com", "binance.us"},
	"ledger":    {"ledger.com"},
	"solflare":  {"solflare.com"},
	"revolut":   {"revolut.com"},
	"barclays":  {"barclays.co.uk", "barclays.com"},
	"hsbc":      {"hsbc.co.uk", "hsbc.com"},
	"chase":     {"chase.com"},
	"dhl":       {"dhl.com"},
	"fedex":     {"fedex.com"},
	"usps":      {"usps.com"},
	"hmrc":      {"gov.uk"},
}

var urlShorteners = map[string]bool{
	"bit.ly": true, "tinyurl.com": true, "t.co": true, "is.gd": true,
	"cutt.ly": true, "rb.gy": true, "ow.ly": true, "rebrand.ly": true,
}

func CheckURL(ctx context.Context, req ScamShieldRequest, domIdx *indicators.DomainIndex) (*ScamShieldReport, error) {
	raw := strings.TrimSpace(req.Input)
	if raw == "" {
		return nil, errors.New("enter a URL or domain to inspect")
	}

	normalized := raw
	if !strings.Contains(normalized, "://") {
		normalized = "https://" + normalized
	}
	u, err := url.Parse(normalized)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("could not parse URL or domain")
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	score := 0
	var signals []ScamSignal

	addSignal := func(sev, title, detail string, pts int) {
		score += pts
		signals = append(signals, ScamSignal{Severity: sev, Title: title, Detail: detail})
	}

	// 1. Embedded spyware indicator list
	if domIdx != nil {
		if ind, matched := domIdx.MatchDomain(host); matched {
			addSignal("high", "Spyware indicator match", "Matches embedded indicator: "+ind, 85)
		}
	}

	// 2. Credential-in-URL trick (https://apple.com@evil.com)
	if u.User != nil {
		addSignal("high", "Embedded credentials in URL", "Uses user@host trick often seen in phishing links", 45)
	}

	// 3. Raw IP address host
	if net.ParseIP(host) != nil {
		addSignal("warn", "Direct IP host", "Links to a raw IP instead of a domain name", 30)
	}

	// 4. Punycode / Homograph check
	if strings.Contains(host, "xn--") {
		addSignal("warn", "Punycode domain", "Internationalized xn-- label can disguise lookalike characters", 30)
	}
	if hasMixedScripts(host) {
		addSignal("high", "Mixed-script homograph", "Domain mixes non-Latin characters with ASCII", 50)
	}

	// 5. Suspicious TLD
	parts := strings.Split(host, ".")
	if len(parts) >= 2 {
		tld := parts[len(parts)-1]
		if riskyTLDs[tld] {
			addSignal("warn", "High-abuse TLD (."+tld+")", "Frequently used in disposable phishing campaigns", 20)
		}
	}

	// 6. Excessive subdomains or hyphen-stuffed labels
	if len(parts) >= 5 {
		addSignal("warn", "Deep subdomain chain", fmt.Sprintf("%d domain levels detected", len(parts)), 15)
	}
	if strings.Count(host, "-") >= 3 {
		addSignal("warn", "Hyphen-heavy domain", "Multiple hyphens in hostname", 15)
	}

	// 7. Brand impersonation heuristic
	for brand, official := range brandKeywords {
		if strings.Contains(host, brand) && !matchesAnyDomain(host, official) {
			addSignal("high", "Possible "+brand+" lookalike", "Contains '"+brand+"' outside official domain", 45)
			break
		}
	}

	// 8. URL shortener
	if urlShorteners[host] {
		addSignal("warn", "Shortened link", "Hides destination host until followed", 15)
	}

	// 9. Plain HTTP
	if strings.HasPrefix(strings.ToLower(raw), "http://") {
		addSignal("warn", "Unencrypted HTTP", "Link explicitly uses plaintext http://", 15)
	}

	report := &ScamShieldReport{
		Input:      raw,
		Normalized: normalized,
		Host:       host,
	}

	// 10. Optional live DNS / TLS / Redirect check
	if req.Live && net.ParseIP(host) == nil {
		lctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()

		ips, err := net.DefaultResolver.LookupHost(lctx, host)
		if err != nil {
			addSignal("warn", "DNS lookup failed", "Domain did not resolve from this machine", 20)
		} else {
			if len(ips) > 4 {
				ips = ips[:4]
			}
			report.DNSIPs = ips
		}

		// TLS handshake check
		dialer := &net.Dialer{Timeout: 3 * time.Second}
		conn, tlsErr := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, "443"), &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		})
		if tlsErr == nil {
			defer conn.Close()
			state := conn.ConnectionState()
			valid := true
			report.TLSValid = &valid
			if len(state.PeerCertificates) > 0 {
				cert := state.PeerCertificates[0]
				if len(cert.Issuer.Organization) > 0 {
					report.TLSIssuer = cert.Issuer.Organization[0]
				} else {
					report.TLSIssuer = cert.Issuer.CommonName
				}
				days := int(time.Until(cert.NotAfter).Hours() / 24)
				report.TLSExpiresIn = &days
			}
		} else if len(report.DNSIPs) > 0 {
			valid := false
			report.TLSValid = &valid
			addSignal("warn", "TLS handshake issue", tlsErr.Error(), 25)
		}

		// Lightweight HEAD redirect check
		if len(report.DNSIPs) > 0 {
			client := &http.Client{
				Timeout: 3 * time.Second,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					if len(via) >= 5 {
						return http.ErrUseLastResponse
					}
					return nil
				},
			}
			hreq, err := http.NewRequestWithContext(lctx, http.MethodHead, normalized, nil)
			if err == nil {
				hreq.Header.Set("User-Agent", "SolWhaleDesktop/2.0")
				resp, err := client.Do(hreq)
				if err == nil {
					_ = resp.Body.Close()
					if resp.Request != nil && resp.Request.URL != nil {
						finalURL := resp.Request.URL.String()
						report.FinalURL = finalURL
						finalHost := strings.ToLower(resp.Request.URL.Hostname())
						if finalHost != "" && finalHost != host && !strings.HasSuffix(finalHost, "."+host) && !strings.HasSuffix(host, "."+finalHost) {
							addSignal("warn", "Cross-domain redirect", "Redirects to "+finalHost, 20)
						}
					}
				}
			}
		}
	}

	if score > 100 {
		score = 100
	}
	report.Score = score
	switch {
	case score >= 45:
		report.Verdict = "high"
	case score >= 15:
		report.Verdict = "caution"
	default:
		report.Verdict = "clean"
	}
	if len(signals) == 0 {
		signals = append(signals, ScamSignal{
			Severity: "info",
			Title:    "No red flags detected",
			Detail:   "Passed local structure, indicator, and transport checks",
		})
	}
	report.Signals = signals
	return report, nil
}

func matchesAnyDomain(host string, domains []string) bool {
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func hasMixedScripts(s string) bool {
	hasASCII := false
	hasNonASCII := false
	for _, r := range s {
		if r == '.' || r == '-' || unicode.IsDigit(r) {
			continue
		}
		if r <= unicode.MaxASCII && unicode.IsLetter(r) {
			hasASCII = true
		} else if r > unicode.MaxASCII && unicode.IsLetter(r) {
			hasNonASCII = true
		}
	}
	return hasASCII && hasNonASCII
}
