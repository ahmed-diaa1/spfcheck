package spf

import (
	"errors"
	"net"
	"testing"
)

type fakeResolver struct {
	txt map[string][]string
	ips map[string][]net.IP
	mx  map[string][]string
	err map[string]bool
}

func (f *fakeResolver) LookupTXT(name string) ([]string, error) {
	if f.err[name] {
		return nil, errors.New("dns failure")
	}
	return f.txt[name], nil
}

func (f *fakeResolver) LookupIP(name string) ([]net.IP, error) {
	if f.err[name] {
		return nil, errors.New("dns failure")
	}
	return f.ips[name], nil
}

func (f *fakeResolver) LookupMX(name string) ([]string, error) {
	if f.err[name] {
		return nil, errors.New("dns failure")
	}
	return f.mx[name], nil
}

func ip(s string) net.IP { return net.ParseIP(s) }

func TestAllMechanismVerdicts(t *testing.T) {
	cases := []struct {
		record  string
		verdict Verdict
	}{
		{"v=spf1 ip4:203.0.113.0/24 -all", Pass},
		{"v=spf1 ip4:198.51.100.0/24 -all", Fail},
		{"v=spf1 ip4:198.51.100.0/24 ~all", SoftFail},
		{"v=spf1 ip4:198.51.100.0/24 ?all", Neutral},
		{"v=spf1 -all", Fail},
		{"v=spf1 +all", Pass},
	}
	for _, c := range cases {
		r := &fakeResolver{txt: map[string][]string{"example.com": {c.record}}}
		got := Check(ip("203.0.113.9"), "example.com", r)
		if got.Verdict != c.verdict {
			t.Errorf("%s: verdict = %s, want %s (%s)", c.record, got.Verdict, c.verdict, got.Reason)
		}
	}
}

func TestNoRecordIsNone(t *testing.T) {
	r := &fakeResolver{txt: map[string][]string{"example.com": {"google-site-verification=abc"}}}
	got := Check(ip("203.0.113.9"), "example.com", r)
	if got.Verdict != None {
		t.Fatalf("verdict = %s", got.Verdict)
	}
}

func TestMultipleRecordsAreCounted(t *testing.T) {
	txts := []string{"v=spf1 -all", "v=spf1 ip4:203.0.113.0/24 -all"}
	if n := CountSPFRecords(txts); n != 2 {
		t.Errorf("count = %d, want 2", n)
	}
}

func TestIncludeFollowsAndMatches(t *testing.T) {
	r := &fakeResolver{txt: map[string][]string{
		"example.com":      {"v=spf1 include:_spf.example.net -all"},
		"_spf.example.net": {"v=spf1 ip4:203.0.113.0/24 -all"},
	}}
	got := Check(ip("203.0.113.9"), "example.com", r)
	if got.Verdict != Pass {
		t.Fatalf("verdict = %s (%s)", got.Verdict, got.Reason)
	}
	if got.Lookups != 1 {
		t.Errorf("lookups = %d, want 1 (the include target only)", got.Lookups)
	}
}

func TestIncludeWithoutRecordIsPermError(t *testing.T) {
	r := &fakeResolver{txt: map[string][]string{
		"example.com": {"v=spf1 include:_spf.example.net -all"},
	}}
	got := Check(ip("203.0.113.9"), "example.com", r)
	if got.Verdict != PermError {
		t.Fatalf("verdict = %s (%s)", got.Verdict, got.Reason)
	}
}

func TestRedirectIsFollowed(t *testing.T) {
	r := &fakeResolver{txt: map[string][]string{
		"example.com":      {"v=spf1 redirect=_spf.example.net"},
		"_spf.example.net": {"v=spf1 ip4:203.0.113.0/24 -all"},
	}}
	got := Check(ip("203.0.113.9"), "example.com", r)
	if got.Verdict != Pass {
		t.Fatalf("verdict = %s (%s)", got.Verdict, got.Reason)
	}
}

func TestLookupLimitIsEnforced(t *testing.T) {
	// A chain of includes longer than the limit is a permanent error. Each
	// level carries only the include, so the chain has to be followed to the
	// end instead of failing early on a trailing -all.
	r := &fakeResolver{txt: map[string][]string{}}
	for i := 0; i < 15; i++ {
		next := "d" + string(rune('a'+i))
		cur := "d" + string(rune('a'+i-1))
		if i == 0 {
			cur = "example.com"
		}
		if i == 14 {
			r.txt[cur] = []string{"v=spf1 +all"}
			break
		}
		r.txt[cur] = []string{"v=spf1 include:" + next}
	}
	got := Check(ip("203.0.113.9"), "example.com", r)
	if got.Verdict != PermError {
		t.Fatalf("verdict = %s, reason %s", got.Verdict, got.Reason)
	}
}

func TestARecordMechanism(t *testing.T) {
	r := &fakeResolver{
		txt: map[string][]string{"example.com": {"v=spf1 a -all"}},
		ips: map[string][]net.IP{"example.com": {ip("203.0.113.9")}},
	}
	if got := Check(ip("203.0.113.9"), "example.com", r); got.Verdict != Pass {
		t.Errorf("verdict = %s (%s)", got.Verdict, got.Reason)
	}
	if got := Check(ip("198.51.100.1"), "example.com", r); got.Verdict != Fail {
		t.Errorf("verdict = %s (%s)", got.Verdict, got.Reason)
	}
}

func TestMXMechanism(t *testing.T) {
	r := &fakeResolver{
		txt: map[string][]string{"example.com": {"v=spf1 mx -all"}},
		mx:  map[string][]string{"example.com": {"mail.example.com"}},
		ips: map[string][]net.IP{"mail.example.com": {ip("203.0.113.9")}},
	}
	if got := Check(ip("203.0.113.9"), "example.com", r); got.Verdict != Pass {
		t.Errorf("verdict = %s (%s)", got.Verdict, got.Reason)
	}
}

func TestIPv6Mechanism(t *testing.T) {
	r := &fakeResolver{txt: map[string][]string{"example.com": {"v=spf1 ip6:2001:db8::/32 -all"}}}
	if got := Check(ip("2001:db8::5"), "example.com", r); got.Verdict != Pass {
		t.Errorf("verdict = %s (%s)", got.Verdict, got.Reason)
	}
	if got := Check(ip("2001:dead::5"), "example.com", r); got.Verdict != Fail {
		t.Errorf("verdict = %s (%s)", got.Verdict, got.Reason)
	}
}

func TestDNSFailureIsTempError(t *testing.T) {
	r := &fakeResolver{err: map[string]bool{"example.com": true}}
	if got := Check(ip("203.0.113.9"), "example.com", r); got.Verdict != TempError {
		t.Errorf("verdict = %s", got.Verdict)
	}
}
