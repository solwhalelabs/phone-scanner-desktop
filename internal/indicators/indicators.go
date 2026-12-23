package indicators

import (
	_ "embed"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

//go:embed mvt-indicators.json
var mvtRaw []byte

//go:embed android-stalkerware.json
var stalkerwareRaw []byte

type MVTMetadata struct {
	Source       string   `json:"source"`
	ReferenceURL string   `json:"referenceUrl"`
	Updated      string   `json:"updated"`
	Count        int      `json:"count"`
	ScopeNote    string   `json:"scopeNote"`
	Domains      []string `json:"domains"`
}

type DomainIndex struct {
	Meta    MVTMetadata
	domains map[string]struct{}
}

type StalkerwareEntry struct {
	Package string `json:"package"`
	Label   string `json:"label"`
}

type StalkerwareMetadata struct {
	Source         string             `json:"source"`
	RepositoryURL  string             `json:"repositoryUrl"`
	ReferenceURL   string             `json:"referenceUrl"`
	UpstreamCommit string             `json:"upstreamCommit"`
	Updated        string             `json:"updated"`
	Count          int                `json:"count"`
	ScopeNote      string             `json:"scopeNote"`
	Packages       []StalkerwareEntry `json:"packages"`
}

type StalkerwareIndex struct {
	Meta     StalkerwareMetadata
	packages map[string]string
}

func LoadDomainIndex() (*DomainIndex, error) {
	var meta MVTMetadata
	if err := json.Unmarshal(mvtRaw, &meta); err != nil {
		return nil, err
	}
	m := make(map[string]struct{}, len(meta.Domains))
	for _, d := range meta.Domains {
		norm := NormalizeHost(d)
		if norm != "" {
			m[norm] = struct{}{}
		}
	}
	return &DomainIndex{
		Meta:    meta,
		domains: m,
	}, nil
}

func (idx *DomainIndex) Count() int {
	if idx == nil {
		return 0
	}
	return len(idx.domains)
}

func NormalizeHost(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = strings.ToLower(u.Hostname())
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, ":"); i >= 0 && !strings.Contains(s, "]") {
		s = s[:i]
	}
	s = strings.Trim(s, " .\"'<>()[]{}")
	if !strings.Contains(s, ".") || strings.ContainsAny(s, " \t\r\n@") {
		return ""
	}
	return s
}

func (idx *DomainIndex) MatchDomain(raw string) (string, bool) {
	if idx == nil {
		return "", false
	}
	host := NormalizeHost(raw)
	if host == "" {
		return "", false
	}
	if _, ok := idx.domains[host]; ok {
		return host, true
	}
	parts := strings.Split(host, ".")
	for i := 1; i < len(parts)-1; i++ {
		candidate := strings.Join(parts[i:], ".")
		if _, ok := idx.domains[candidate]; ok {
			return candidate, true
		}
	}
	return "", false
}

var urlRegex = regexp.MustCompile(`(?i)(?:https?://[^\s"'<>()\[\]{}]+|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|biz|co|io|me|tv|mx|online|site|xyz|top|club|live|news|pro|cc|ru|de|uk|fr|es|it|nl|ca|au|in|jp|cn|ch|se|no|eu|us|app|dev|link|click|mobi|tel|asia|name|ws|bz|tk|ml|ga|cf|gq|pw|su|la|to|ly|gl|gd|is|nu|im|vc|ac|sh|ag|am|fm|st|sx|gg|al|md|ro|pl|cz|sk|hu|tr|il|ae|sa|eg|za|br|ar|cl|pe|ve|pk|id|my|ph|sg|th|vn|kr|tw|hk)\b)`)

func ExtractHostsFromText(text string) []string {
	matches := urlRegex.FindAllString(text, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(matches))
	out := make([]string, 0, len(matches))
	for _, raw := range matches {
		h := NormalizeHost(raw)
		if h == "" {
			continue
		}
		if _, exists := seen[h]; exists {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out
}

func LoadStalkerwareIndex() (*StalkerwareIndex, error) {
	var meta StalkerwareMetadata
	if err := json.Unmarshal(stalkerwareRaw, &meta); err != nil {
		return nil, err
	}
	m := make(map[string]string, len(meta.Packages))
	for _, p := range meta.Packages {
		pkg := strings.TrimSpace(strings.ToLower(p.Package))
		if pkg != "" {
			m[pkg] = p.Label
		}
	}
	return &StalkerwareIndex{
		Meta:     meta,
		packages: m,
	}, nil
}

func (s *StalkerwareIndex) MatchPackage(pkg string) (string, bool) {
	if s == nil {
		return "", false
	}
	norm := strings.TrimSpace(strings.ToLower(pkg))
	label, ok := s.packages[norm]
	return label, ok
}
