package iphone

import (
	"bytes"
	"encoding/xml"
	"strings"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/indicators"
)

type ProfileAlert struct {
	Path          string   `json:"path"`
	DisplayName   string   `json:"displayName"`
	Organization  string   `json:"organization,omitempty"`
	Identifier    string   `json:"identifier,omitempty"`
	PayloadTypes  []string `json:"payloadTypes"`
	Reasons       []string `json:"reasons"`
	DomainMatches []string `json:"domainMatches,omitempty"`
	Severity      string   `json:"severity"`
}

var riskyPayloadTypes = map[string]string{
	"com.apple.mdm":                  "Remote device management (MDM) profile",
	"com.apple.vpn.managed":          "Managed VPN configuration",
	"com.apple.vpn.managed.applayer": "Per-app managed VPN configuration",
	"com.apple.security.root":        "Custom trusted root certificate",
	"com.apple.security.pkcs1":       "Installed certificate payload",
	"com.apple.security.pkcs12":      "Installed private key / certificate payload",
	"com.apple.webcontent-filter":    "Web content filter / traffic inspection",
	"com.apple.dnsSettings.managed":  "Custom DNS routing profile",
	"com.apple.proxy.http.global":    "Global HTTP traffic proxy",
}

func ParseProfileBytes(path string, data []byte, idx *indicators.DomainIndex) *ProfileAlert {
	if len(data) == 0 {
		return nil
	}

	displayName := ""
	organization := ""
	identifier := ""
	payloadTypes := make([]string, 0)
	seenTypes := make(map[string]struct{})
	reasons := make([]string, 0)
	seenReasons := make(map[string]struct{})

	// Try XML plist parsing first
	if bytes.Contains(data, []byte("<plist")) || bytes.Contains(data, []byte("<dict>")) {
		dec := xml.NewDecoder(bytes.NewReader(data))
		var currentKey string
		for {
			tok, err := dec.Token()
			if err != nil {
				break
			}
			se, ok := tok.(xml.StartElement)
			if !ok {
				continue
			}
			switch se.Name.Local {
			case "key":
				var k string
				if dec.DecodeElement(&k, &se) == nil {
					currentKey = strings.TrimSpace(k)
				}
			case "string":
				var v string
				if dec.DecodeElement(&v, &se) == nil {
					v = strings.TrimSpace(v)
					switch currentKey {
					case "PayloadDisplayName":
						if displayName == "" {
							displayName = v
						}
					case "PayloadOrganization":
						if organization == "" {
							organization = v
						}
					case "PayloadIdentifier":
						if identifier == "" {
							identifier = v
						}
					case "PayloadType":
						if v != "" && v != "Configuration" {
							if _, dup := seenTypes[v]; !dup {
								seenTypes[v] = struct{}{}
								payloadTypes = append(payloadTypes, v)
							}
						}
					}
				}
				currentKey = ""
			default:
				if se.Name.Local != "dict" && se.Name.Local != "array" && se.Name.Local != "plist" {
					currentKey = ""
				}
			}
		}
	}

	// Fallback raw scan for binary plists or signed CMS-wrapped .mobileconfig files
	rawStr := string(data)
	for pType := range riskyPayloadTypes {
		if strings.Contains(rawStr, pType) {
			if _, dup := seenTypes[pType]; !dup {
				seenTypes[pType] = struct{}{}
				payloadTypes = append(payloadTypes, pType)
			}
		}
	}

	for _, pType := range payloadTypes {
		if reason, risky := riskyPayloadTypes[pType]; risky {
			if _, dup := seenReasons[reason]; !dup {
				seenReasons[reason] = struct{}{}
				reasons = append(reasons, reason)
			}
		}
	}

	domainMatches := make([]string, 0)
	seenDom := make(map[string]struct{})
	for _, host := range indicators.ExtractHostsFromText(rawStr) {
		if ind, ok := idx.MatchDomain(host); ok {
			if _, dup := seenDom[ind]; !dup {
				seenDom[ind] = struct{}{}
				domainMatches = append(domainMatches, ind)
			}
		}
	}

	if len(reasons) == 0 && len(domainMatches) == 0 {
		return nil
	}

	severity := "medium"
	if len(domainMatches) > 0 {
		severity = "high"
	} else {
		for _, pt := range payloadTypes {
			if pt == "com.apple.mdm" || pt == "com.apple.security.root" || pt == "com.apple.proxy.http.global" {
				severity = "high"
				break
			}
		}
	}

	if displayName == "" {
		displayName = "Unnamed Configuration Profile"
	}

	return &ProfileAlert{
		Path:          path,
		DisplayName:   displayName,
		Organization:  organization,
		Identifier:    identifier,
		PayloadTypes:  payloadTypes,
		Reasons:       reasons,
		DomainMatches: domainMatches,
		Severity:      severity,
	}
}
