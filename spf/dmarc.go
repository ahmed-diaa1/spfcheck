package spf

import (
	"fmt"
	"strings"
)

// Policy is a parsed DMARC record.
type Policy struct {
	Record      string   `json:"record"`
	Version     string   `json:"version"`
	Policy      string   `json:"policy"`                     // p= none, quarantine, reject
	SubPolicy   string   `json:"subdomain_policy,omitempty"` // sp=
	Percent     int      `json:"percent"`                    // pct=, 100 when absent
	DKIMAlign   string   `json:"dkim_alignment"`             // r or s
	SPFAlign    string   `json:"spf_alignment"`              // r or s
	AggregateTo []string `json:"aggregate_reports,omitempty"`
	Problems    []string `json:"problems,omitempty"`
}

// ParseDMARC reads the first v=DMARC1 record in a set of TXT strings.
func ParseDMARC(txts []string) (Policy, bool) {
	for _, raw := range txts {
		t := strings.TrimSpace(raw)
		if !strings.HasPrefix(strings.ToUpper(t), "V=DMARC1") {
			continue
		}
		p := Policy{Record: t, Version: "DMARC1", Percent: 100, DKIMAlign: "r", SPFAlign: "r"}
		for _, field := range strings.Split(t, ";") {
			field = strings.TrimSpace(field)
			if field == "" {
				continue
			}
			key, value, ok := strings.Cut(field, "=")
			if !ok {
				p.Problems = append(p.Problems, "field without a value: "+field)
				continue
			}
			key = strings.ToLower(strings.TrimSpace(key))
			value = strings.TrimSpace(value)
			switch key {
			case "v":
				p.Version = value
			case "p":
				p.Policy = strings.ToLower(value)
			case "sp":
				p.SubPolicy = strings.ToLower(value)
			case "pct":
				if _, err := fmt.Sscanf(value, "%d", &p.Percent); err != nil {
					p.Problems = append(p.Problems, "pct is not a number: "+value)
				}
			case "adkim":
				p.DKIMAlign = strings.ToLower(value)
			case "aspf":
				p.SPFAlign = strings.ToLower(value)
			case "rua":
				for _, uri := range strings.Split(value, ",") {
					uri = strings.TrimSpace(uri)
					if uri != "" {
						p.AggregateTo = append(p.AggregateTo, uri)
					}
				}
			}
		}
		if p.Policy == "" {
			p.Problems = append(p.Problems, "no p= tag, so the record states no policy")
		}
		switch p.Policy {
		case "", "none", "quarantine", "reject":
		default:
			p.Problems = append(p.Problems, "p="+p.Policy+" is not a valid policy")
		}
		if p.DKIMAlign != "r" && p.DKIMAlign != "s" {
			p.Problems = append(p.Problems, "adkim must be r or s")
		}
		if p.SPFAlign != "r" && p.SPFAlign != "s" {
			p.Problems = append(p.Problems, "aspf must be r or s")
		}
		return p, true
	}
	return Policy{}, false
}

// Aligned reports whether an authenticated domain is aligned with the From
// domain, under relaxed or strict rules. Relaxed compares the organisational
// domain, so mail.example.com aligns with example.com; strict compares the
// whole name.
func Aligned(from, authenticated, mode string) bool {
	if from == "" || authenticated == "" {
		return false
	}
	from = strings.ToLower(strings.TrimSuffix(from, "."))
	authenticated = strings.ToLower(strings.TrimSuffix(authenticated, "."))
	if mode == "s" {
		return from == authenticated
	}
	return orgDomain(from) == orgDomain(authenticated)
}

// orgDomain is a deliberately small approximation of the organisational
// domain: the last two labels, or three when the second level is a known
// two-letter public suffix such as co.uk. A full public suffix list is a
// separate problem, and guessing wrong here only makes alignment stricter.
func orgDomain(host string) string {
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	last := labels[len(labels)-1]
	second := labels[len(labels)-2]
	if len(second) == 2 && len(last) == 2 {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return strings.Join(labels[len(labels)-2:], ".")
}
