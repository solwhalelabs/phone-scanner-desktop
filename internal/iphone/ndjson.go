package iphone

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/indicators"
)

type NDJSONMatch struct {
	Domain    string `json:"domain"`
	Indicator string `json:"indicator"`
	BundleID  string `json:"bundleId,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
	Line      int    `json:"line"`
}

type NDJSONReport struct {
	Status          string        `json:"status"`
	LinesParsed     int           `json:"linesParsed"`
	UniqueDomains   int           `json:"uniqueDomains"`
	IndicatorsCount int           `json:"indicatorsCount"`
	Matches         []NDJSONMatch `json:"matches"`
}

type privacyRecord struct {
	Domain    string `json:"domain"`
	Context   string `json:"context"`
	BundleID  string `json:"bundleID"`
	TimeStamp string `json:"timeStamp"`
	Accessor  *struct {
		Identifier string `json:"identifier"`
	} `json:"accessor"`
}

func ScanNDJSONFile(path string, idx *indicators.DomainIndex) (*NDJSONReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ScanNDJSON(f, idx)
}

func ScanNDJSON(r io.Reader, idx *indicators.DomainIndex) (*NDJSONReport, error) {
	scanner := bufio.NewScanner(r)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 4*1024*1024)

	seenDomains := make(map[string]struct{})
	seenMatches := make(map[string]struct{})
	matches := make([]NDJSONMatch, 0)
	linesParsed := 0

	for scanner.Scan() {
		lineNum := linesParsed + 1
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		linesParsed++

		var rec privacyRecord
		if strings.HasPrefix(line, "{") && json.Unmarshal([]byte(line), &rec) == nil {
			bundle := rec.BundleID
			if bundle == "" && rec.Accessor != nil {
				bundle = rec.Accessor.Identifier
			}
			candidates := make([]string, 0, 2)
			if rec.Domain != "" {
				candidates = append(candidates, rec.Domain)
			}
			if rec.Context != "" {
				candidates = append(candidates, indicators.ExtractHostsFromText(rec.Context)...)
			}
			for _, c := range candidates {
				host := indicators.NormalizeHost(c)
				if host == "" {
					continue
				}
				seenDomains[host] = struct{}{}
				if ind, ok := idx.MatchDomain(host); ok {
					key := host + "|" + ind + "|" + bundle
					if _, dup := seenMatches[key]; !dup {
						seenMatches[key] = struct{}{}
						matches = append(matches, NDJSONMatch{
							Domain:    host,
							Indicator: ind,
							BundleID:  bundle,
							Timestamp: rec.TimeStamp,
							Line:      lineNum,
						})
					}
				}
			}
			continue
		}

		for _, host := range indicators.ExtractHostsFromText(line) {
			seenDomains[host] = struct{}{}
			if ind, ok := idx.MatchDomain(host); ok {
				key := host + "|" + ind
				if _, dup := seenMatches[key]; !dup {
					seenMatches[key] = struct{}{}
					matches = append(matches, NDJSONMatch{
						Domain:    host,
						Indicator: ind,
						Line:      lineNum,
					})
				}
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Indicator != matches[j].Indicator {
			return matches[i].Indicator < matches[j].Indicator
		}
		return matches[i].Line < matches[j].Line
	})

	status := "clean"
	if len(matches) > 0 {
		status = "matches"
	}

	return &NDJSONReport{
		Status:          status,
		LinesParsed:     linesParsed,
		UniqueDomains:   len(seenDomains),
		IndicatorsCount: idx.Count(),
		Matches:         matches,
	}, nil
}
