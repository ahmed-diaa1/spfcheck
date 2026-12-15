package main

import (
	"encoding/json"
	"testing"

	"github.com/ahmed-diaa1/spfcheck/spf"
)

func TestBuildOutputWithoutFromKeepsTheSpfHalf(t *testing.T) {
	out := buildOutput(spf.Result{Domain: "example.com", Verdict: spf.Pass}, "", spf.Policy{}, false, false)
	if out.FromDomain != "" || out.DMARC != nil || out.Aligned != nil || out.Outcome != "" {
		t.Fatalf("DMARC fields should be empty without -from: %+v", out)
	}
	if out.Verdict != spf.Pass {
		t.Errorf("verdict lost: %+v", out)
	}
}

func TestBuildOutputCarriesTheAlignmentAnswer(t *testing.T) {
	policy := spf.Policy{Policy: "reject", SPFAlign: "r"}
	out := buildOutput(spf.Result{Domain: "bounce.example", Verdict: spf.Pass}, "example.com", policy, true, false)
	if out.DMARC == nil || out.Aligned == nil {
		t.Fatalf("alignment missing: %+v", out)
	}
	if *out.Aligned {
		t.Error("aligned should be false")
	}
	if out.Outcome == "" {
		t.Error("outcome sentence missing")
	}

	// The struct has to survive the encoder, since that is what callers read.
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"verdict", "from_domain", "dmarc", "aligned", "outcome"} {
		if _, ok := back[key]; !ok {
			t.Errorf("json is missing %q: %s", key, raw)
		}
	}
}

func TestBuildOutputWithoutDMARC(t *testing.T) {
	out := buildOutput(spf.Result{Domain: "example.com", Verdict: spf.Fail}, "example.org", spf.Policy{}, false, false)
	if out.DMARC != nil || out.Aligned != nil {
		t.Errorf("no record means no policy to report: %+v", out)
	}
	if out.Outcome == "" {
		t.Error("the absence of a record should be said out loud")
	}
}
