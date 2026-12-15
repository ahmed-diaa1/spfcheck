// Package spf parses and evaluates SPF records (RFC 7208) for a single sender
// address, without sending mail or trusting anything the record claims.
package spf

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// permanent marks an error that will not go away by trying again, which the
// RFC distinguishes from a temporary DNS failure.
type permanent struct{ msg string }

func (p permanent) Error() string { return p.msg }

func permErrorf(format string, args ...any) error {
	return permanent{msg: fmt.Sprintf(format, args...)}
}

// Verdict is the SPF result for one address.
type Verdict string

const (
	Pass      Verdict = "pass"
	Fail      Verdict = "fail"
	SoftFail  Verdict = "softfail"
	Neutral   Verdict = "neutral"
	None      Verdict = "none"
	PermError Verdict = "permerror"
	TempError Verdict = "temperror"
)

// Resolver is the DNS the evaluation needs. Tests supply a map; the command
// supplies the real resolver.
type Resolver interface {
	LookupTXT(name string) ([]string, error)
	LookupIP(name string) ([]net.IP, error)
	LookupMX(name string) ([]string, error)
}

// Result is what the evaluation decided and why.
type Result struct {
	Domain    string  `json:"domain"`
	IP        string  `json:"ip"`
	Verdict   Verdict `json:"verdict"`
	Record    string  `json:"record,omitempty"`
	Mechanism string  `json:"matched_mechanism,omitempty"`
	Lookups   int     `json:"dns_lookups"`
	Reason    string  `json:"reason,omitempty"`
}

const (
	maxLookups = 10
	maxVoid    = 2
)

type evaluator struct {
	r        Resolver
	lookups  int
	voids    int
	seen     map[string]bool
	lastErr  error
	tempFail bool
}

// Check evaluates the sender address against the domain's SPF record.
func Check(ip net.IP, domain string, r Resolver) Result {
	res := Result{Domain: domain, IP: ip.String()}
	records, err := r.LookupTXT(domain)
	if err != nil {
		res.Verdict = TempError
		res.Reason = "TXT lookup failed: " + err.Error()
		return res
	}
	record := findSPF(records)
	if record == "" {
		res.Verdict = None
		res.Reason = "no SPF record published"
		return res
	}
	res.Record = record
	e := &evaluator{r: r, seen: map[string]bool{domain: true}}
	verdict, mechanism, reason := e.evaluate(record, ip, domain)
	res.Verdict, res.Mechanism, res.Reason, res.Lookups = verdict, mechanism, reason, e.lookups
	return res
}

// findSPF returns the v=spf1 record from a set of TXT strings. More than one is
// a permanent error per the RFC, but the caller reports that separately.
func findSPF(txts []string) string {
	for _, t := range txts {
		t = strings.TrimSpace(t)
		if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			return t
		}
	}
	return ""
}

// CountSPFRecords exists because publishing two is a common and silent mistake.
func CountSPFRecords(txts []string) int {
	n := 0
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
			n++
		}
	}
	return n
}

type mechanism struct {
	qualifier byte
	name      string
	value     string
	cidr      int
}

func parseMechanism(token string) mechanism {
	m := mechanism{qualifier: '+'}
	if len(token) > 0 && strings.ContainsRune("+-~?", rune(token[0])) {
		m.qualifier = token[0]
		token = token[1:]
	}
	if i := strings.IndexAny(token, ":/"); i >= 0 {
		m.name = token[:i]
		m.value = token[i:]
	} else {
		m.name = token
	}
	if i := strings.LastIndex(m.value, "/"); i >= 0 {
		fmt.Sscanf(m.value[i+1:], "%d", &m.cidr)
	}
	return m
}

func (e *evaluator) evaluate(record string, ip net.IP, domain string) (Verdict, string, string) {
	fields := strings.Fields(record)[1:] // drop v=spf1
	redirect := ""
	for _, raw := range fields {
		if strings.HasPrefix(strings.ToLower(raw), "redirect=") {
			redirect = raw[len("redirect="):]
			continue
		}
		if strings.Contains(raw, "=") {
			continue // other modifiers do not affect the result
		}
		m := parseMechanism(raw)
		matched, err := e.match(m, ip, domain)
		if err != nil {
			var p permanent
			if errors.As(err, &p) {
				return PermError, raw, err.Error()
			}
			return TempError, raw, err.Error()
		}
		if !matched {
			continue
		}
		switch m.qualifier {
		case '-':
			return Fail, raw, "matched " + raw
		case '~':
			return SoftFail, raw, "matched " + raw
		case '?':
			return Neutral, raw, "matched " + raw
		default:
			return Pass, raw, "matched " + raw
		}
	}
	if redirect != "" {
		return e.follow(redirect, ip, "redirect")
	}
	return Neutral, "", "no mechanism matched and no redirect"
}

func (e *evaluator) follow(target string, ip net.IP, why string) (Verdict, string, string) {
	if e.seen[target] {
		return PermError, "", "redirect loop at " + target
	}
	if e.lookups >= maxLookups {
		return PermError, "", fmt.Sprintf("more than %d DNS lookups", maxLookups)
	}
	e.seen[target] = true
	records, err := e.r.LookupTXT(target)
	if err != nil {
		return TempError, "", "TXT lookup for " + target + " failed: " + err.Error()
	}
	e.lookups++
	record := findSPF(records)
	if record == "" {
		return PermError, "", why + " target " + target + " has no SPF record"
	}
	v, m, reason := e.evaluate(record, ip, target)
	return v, m, why + ": " + reason
}

func (e *evaluator) match(m mechanism, ip net.IP, domain string) (bool, error) {
	switch strings.ToLower(m.name) {
	case "all":
		return true, nil
	case "ip4", "ip6":
		_, block, err := net.ParseCIDR(strings.TrimPrefix(m.value, ":"))
		if err != nil {
			return false, nil
		}
		return block.Contains(ip), nil
	case "a":
		if e.lookups >= maxLookups {
			return false, fmt.Errorf("more than %d DNS lookups", maxLookups)
		}
		host := domain
		if v := strings.TrimPrefix(m.value, ":"); v != "" && !strings.HasPrefix(v, "/") {
			host = v
		}
		ips, err := e.r.LookupIP(host)
		e.lookups++
		if err != nil || len(ips) == 0 {
			e.voids++
			if e.voids > maxVoid {
				return false, fmt.Errorf("more than %d void lookups", maxVoid)
			}
			return false, nil
		}
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		if m.cidr > 0 {
			bits = m.cidr
		}
		for _, candidate := range ips {
			if contains(ip, candidate, bits) {
				return true, nil
			}
		}
		return false, nil
	case "mx":
		if e.lookups >= maxLookups {
			return false, fmt.Errorf("more than %d DNS lookups", maxLookups)
		}
		hosts, err := e.r.LookupMX(domain)
		e.lookups++
		if err != nil || len(hosts) == 0 {
			e.voids++
			if e.voids > maxVoid {
				return false, fmt.Errorf("more than %d void lookups", maxVoid)
			}
			return false, nil
		}
		for _, h := range hosts {
			ips, err := e.r.LookupIP(h)
			e.lookups++
			if err != nil {
				continue
			}
			for _, candidate := range ips {
				if contains(ip, candidate, 32) {
					return true, nil
				}
			}
		}
		return false, nil
	case "include":
		target := strings.TrimPrefix(m.value, ":")
		if e.seen[target] {
			return false, fmt.Errorf("include loop at %s", target)
		}
		if e.lookups >= maxLookups {
			return false, permErrorf("more than %d DNS lookups", maxLookups)
		}
		e.seen[target] = true
		records, err := e.r.LookupTXT(target)
		e.lookups++
		if err != nil {
			return false, fmt.Errorf("TXT lookup for %s failed: %v", target, err)
		}
		record := findSPF(records)
		if record == "" {
			return false, permErrorf("%s has no SPF record", target)
		}
		v, _, reason := e.evaluate(record, ip, target)
		// A broken record inside the include is the caller's problem too: the
		// RFC says an include that cannot be evaluated makes the whole check a
		// permanent error, not a silent "did not match".
		if v == PermError {
			return false, permErrorf("include %s: %s", target, reason)
		}
		if v == TempError {
			return false, fmt.Errorf("include %s: %s", target, reason)
		}
		return v == Pass, nil
	default:
		// ptr, exists and the macro mechanisms are not evaluated: they are rare,
		// and guessing at them would be worse than saying so.
		return false, nil
	}
}

// contains reports whether ip falls inside the network of candidate with the
// given prefix length.
func contains(ip, candidate net.IP, bits int) bool {
	var mask net.IPMask
	if ip.To4() != nil && candidate.To4() != nil {
		mask = net.CIDRMask(bits, 32)
	} else {
		mask = net.CIDRMask(bits, 128)
	}
	network := &net.IPNet{IP: candidate.Mask(mask), Mask: mask}
	return network.Contains(ip)
}
