package spf

import "testing"

func TestParseDMARCBasic(t *testing.T) {
	p, ok := ParseDMARC([]string{"google-site-verification=x", "v=DMARC1; p=quarantine; pct=50; rua=mailto:dmarc@example.com, mailto:other@example.com; adkim=s"})
	if !ok {
		t.Fatal("record not found")
	}
	if p.Policy != "quarantine" || p.Percent != 50 || p.DKIMAlign != "s" || p.SPFAlign != "r" {
		t.Errorf("parsed = %+v", p)
	}
	if len(p.AggregateTo) != 2 {
		t.Errorf("rua = %v", p.AggregateTo)
	}
	if len(p.Problems) != 0 {
		t.Errorf("problems = %v", p.Problems)
	}
}

func TestParseDMARCDefaults(t *testing.T) {
	p, ok := ParseDMARC([]string{"v=DMARC1; p=reject"})
	if !ok {
		t.Fatal("record not found")
	}
	if p.Percent != 100 {
		t.Errorf("pct default = %d", p.Percent)
	}
	if p.SPFAlign != "r" || p.DKIMAlign != "r" {
		t.Errorf("alignment defaults = %s/%s", p.SPFAlign, p.DKIMAlign)
	}
}

func TestParseDMARCReportsProblems(t *testing.T) {
	p, ok := ParseDMARC([]string{"v=DMARC1; p=bogus; adkim=x; pct=half"})
	if !ok {
		t.Fatal("record not found")
	}
	if len(p.Problems) != 3 {
		t.Errorf("problems = %v", p.Problems)
	}
	noPolicy, _ := ParseDMARC([]string{"v=DMARC1; rua=mailto:a@example.com"})
	if len(noPolicy.Problems) == 0 {
		t.Error("a record without p= should be reported")
	}
}

func TestParseDMARCAbsent(t *testing.T) {
	if _, ok := ParseDMARC([]string{"v=spf1 -all"}); ok {
		t.Error("SPF record parsed as DMARC")
	}
}

func TestAlignedRelaxed(t *testing.T) {
	cases := []struct {
		from, auth string
		want       bool
	}{
		{"mail.example.com", "example.com", true},
		{"example.com", "mail.example.com", true},
		{"example.com", "example.net", false},
		{"a.b.example.co.uk", "example.co.uk", true},
		{"example.co.uk", "example.com", false},
	}
	for _, c := range cases {
		if got := Aligned(c.from, c.auth, "r"); got != c.want {
			t.Errorf("Aligned(%s, %s, r) = %v, want %v", c.from, c.auth, got, c.want)
		}
	}
}

func TestAlignedStrict(t *testing.T) {
	if !Aligned("example.com", "example.com", "s") {
		t.Error("identical domains should align strictly")
	}
	if Aligned("mail.example.com", "example.com", "s") {
		t.Error("subdomain should not align strictly")
	}
	if Aligned("", "example.com", "s") {
		t.Error("empty domain should never align")
	}
}
