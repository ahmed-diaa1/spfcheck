// spfcheck evaluates an SPF record for one sender address, or shows the record
// a domain publishes and what is wrong with it.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/ahmed-diaa1/spfcheck/dkim"
	"github.com/ahmed-diaa1/spfcheck/spf"
)

// dnsResolver is the real thing: the system resolver, with a timeout so a
// broken name server does not hang the command.
type dnsResolver struct{ timeout time.Duration }

func (d dnsResolver) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d.timeout)
}

func (d dnsResolver) LookupTXT(name string) ([]string, error) {
	ctx, cancel := d.ctx()
	defer cancel()
	return net.DefaultResolver.LookupTXT(ctx, name)
}

func (d dnsResolver) LookupIP(name string) ([]net.IP, error) {
	ctx, cancel := d.ctx()
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, name)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	return out, nil
}

func (d dnsResolver) LookupMX(name string) ([]string, error) {
	ctx, cancel := d.ctx()
	defer cancel()
	mxs, err := net.DefaultResolver.LookupMX(ctx, name)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(mxs))
	for _, m := range mxs {
		out = append(out, strings.TrimSuffix(m.Host, "."))
	}
	return out, nil
}

func main() {
	var (
		domain   = flag.String("domain", "", "domain whose SPF record to evaluate")
		from     = flag.String("from", "", "the visible From domain, to check DMARC alignment against the SPF result")
		ipStr    = flag.String("ip", "", "sender address to check against the record")
		jsonOut  = flag.Bool("json", false, "print the result as JSON")
		timeout  = flag.Duration("timeout", 5*time.Second, "DNS timeout per lookup")
		dkimFile = flag.String("dkim", "", "verify the DKIM signature of a message file instead of checking SPF")
	)
	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintf(out, "usage: spfcheck -domain example.com [-ip 203.0.113.9]\n\n")
		fmt.Fprintf(out, "With -ip, evaluates the domain's SPF record for that sender address and\n")
		fmt.Fprintf(out, "prints the verdict and the mechanism that decided it. Without -ip, prints\n")
		fmt.Fprintf(out, "the record and the problems that make it invalid.\n\n")
		fmt.Fprintf(out, "Add -from to also read the DMARC record and report whether the SPF result\n")
		fmt.Fprintf(out, "aligns with the domain the recipient sees.\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	if *dkimFile != "" {
		os.Exit(verifyDKIMFile(*dkimFile, dnsResolver{timeout: *timeout}, *jsonOut))
	}
	if *domain == "" {
		fmt.Fprintln(os.Stderr, "spfcheck: -domain is required")
		flag.Usage()
		os.Exit(2)
	}
	domainName := strings.TrimSuffix(strings.TrimSpace(*domain), ".")
	r := dnsResolver{timeout: *timeout}

	txts, err := r.LookupTXT(domainName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "spfcheck: TXT lookup for %s failed: %v\n", domainName, err)
		os.Exit(1)
	}
	count := spf.CountSPFRecords(txts)

	if *ipStr == "" {
		record := ""
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
				record = t
			}
		}
		if record == "" {
			fmt.Printf("%s publishes no SPF record\n", domainName)
			os.Exit(1)
		}
		fmt.Printf("%s\n\n%s\n", domainName, record)
		if count > 1 {
			fmt.Printf("\n%d SPF records are published. More than one is a permanent error: receivers cannot tell which to use.\n", count)
			os.Exit(1)
		}
		checkRecordShape(record)
		return
	}

	addr := net.ParseIP(strings.TrimSpace(*ipStr))
	if addr == nil {
		fmt.Fprintf(os.Stderr, "spfcheck: %q is not an IP address\n", *ipStr)
		os.Exit(2)
	}

	res := spf.Check(addr, domainName, r)

	var dmarc spf.Policy
	var haveDMARC, aligned bool
	fromDomain := strings.TrimSuffix(strings.TrimSpace(*from), ".")
	if fromDomain != "" {
		dmarcTXT, err := r.LookupTXT("_dmarc." + fromDomain)
		if err == nil {
			dmarc, haveDMARC = spf.ParseDMARC(dmarcTXT)
		}
		if haveDMARC {
			aligned = spf.Aligned(fromDomain, res.Domain, dmarc.SPFAlign)
		}
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(buildOutput(res, fromDomain, dmarc, haveDMARC, aligned)); err != nil {
			fmt.Fprintf(os.Stderr, "spfcheck: %v\n", err)
			os.Exit(1)
		}
	} else {
		fmt.Printf("%-10s %s\n", "domain", res.Domain)
		fmt.Printf("%-10s %s\n", "address", res.IP)
		fmt.Printf("%-10s %s\n", "verdict", res.Verdict)
		if res.Mechanism != "" {
			fmt.Printf("%-10s %s\n", "matched", res.Mechanism)
		}
		fmt.Printf("%-10s %d\n", "lookups", res.Lookups)
		if res.Reason != "" {
			fmt.Printf("%-10s %s\n", "reason", res.Reason)
		}
		if count > 1 {
			fmt.Printf("%-10s %d SPF records published, which is a permanent error on its own\n", "warning", count)
		}
		if fromDomain != "" {
			if !haveDMARC {
				fmt.Printf("%-10s no DMARC record at _dmarc.%s, so SPF alone decides nothing about policy\n", "dmarc", fromDomain)
			} else {
				fmt.Printf("%-10s p=%s (adkim=%s aspf=%s pct=%d)\n", "dmarc", dmarc.Policy, dmarc.DKIMAlign, dmarc.SPFAlign, dmarc.Percent)
				fmt.Printf("%-10s %s (aspf=%s, from=%s, spf domain=%s)\n", "aligned", yesNo(aligned), dmarc.SPFAlign, fromDomain, res.Domain)
				if res.Verdict == spf.Pass && aligned {
					fmt.Printf("%-10s passes DMARC through SPF\n", "result")
				} else if res.Verdict == spf.Pass {
					fmt.Printf("%-10s SPF passed, but as %s, which does not align with %s; DKIM would have to carry it\n", "result", res.Domain, fromDomain)
				} else {
					fmt.Printf("%-10s SPF did not pass, so DMARC depends on DKIM\n", "result")
				}
			}
		}
	}

	if res.Verdict != spf.Pass {
		os.Exit(1)
	}
	if fromDomain != "" && (!haveDMARC || !aligned) {
		os.Exit(1)
	}
}

// checkRecordShape reports the mistakes that are visible without any DNS: a
// record with no terminating mechanism, or one that ends in +all.
func checkRecordShape(record string) {
	fields := strings.Fields(record)
	if len(fields) < 2 {
		fmt.Println("\nThe record has no mechanisms. A receiver has nothing to evaluate.")
		return
	}
	// A record that is nothing but a redirect is valid: the decision belongs to
	// the target record, so there is no all mechanism to look for here.
	if len(fields) == 2 && strings.HasPrefix(strings.ToLower(fields[1]), "redirect=") {
		fmt.Println("\nThe whole record is a redirect; the decision comes from the target's record.")
		return
	}
	last := fields[len(fields)-1]
	switch {
	case strings.HasSuffix(last, "all") && strings.HasPrefix(last, "+"):
		fmt.Println("\nThe record ends in +all, which authorises every address on the internet.")
	case !strings.HasSuffix(last, "all"):
		fmt.Println("\nThe record does not end in an all mechanism, so unmatched senders get a neutral result instead of a decision.")
	}
}

// verifyDKIMFile checks the signature on a message and returns an exit code.
func verifyDKIMFile(path string, r dnsResolver, jsonOut bool) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "spfcheck: %v\n", err)
		return 1
	}
	lookup := func(domain, selector string) (string, error) {
		txts, err := r.LookupTXT(selector + "._domainkey." + domain)
		if err != nil {
			return "", err
		}
		// A long key is published as several strings that belong together.
		return strings.Join(txts, ""), nil
	}
	res := dkim.Verify(strings.ReplaceAll(string(raw), "\n", "\r\n"), lookup)

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(os.Stderr, "spfcheck: %v\n", err)
			return 1
		}
	} else {
		fmt.Printf("%-10s %s\n", "domain", res.Domain)
		fmt.Printf("%-10s %s\n", "selector", res.Selector)
		fmt.Printf("%-10s %s\n", "status", res.Status)
		if res.BodyHash != "" {
			fmt.Printf("%-10s %s\n", "body hash", res.BodyHash)
		}
		if res.Reason != "" {
			fmt.Printf("%-10s %s\n", "reason", res.Reason)
		}
	}
	if res.Status != "pass" {
		return 1
	}
	return 0
}

// jsonOutput is the shape printed by -json. It carries the DMARC half as well,
// because a caller that asked for -from and -json needs the alignment answer and
// used to lose it.
type jsonOutput struct {
	spf.Result
	FromDomain string      `json:"from_domain,omitempty"`
	DMARC      *spf.Policy `json:"dmarc,omitempty"`
	Aligned    *bool       `json:"aligned,omitempty"`
	Outcome    string      `json:"outcome,omitempty"`
}

func buildOutput(res spf.Result, fromDomain string, dmarc spf.Policy, haveDMARC, aligned bool) jsonOutput {
	out := jsonOutput{Result: res, FromDomain: fromDomain}
	if fromDomain == "" {
		return out
	}
	if !haveDMARC {
		out.Outcome = "no DMARC record at _dmarc." + fromDomain
		return out
	}
	policy := dmarc
	align := aligned
	out.DMARC = &policy
	out.Aligned = &align
	switch {
	case res.Verdict == spf.Pass && aligned:
		out.Outcome = "passes DMARC through SPF"
	case res.Verdict == spf.Pass:
		out.Outcome = "SPF passed but does not align; DKIM would have to carry it"
	default:
		out.Outcome = "SPF did not pass; DMARC depends on DKIM"
	}
	return out
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
