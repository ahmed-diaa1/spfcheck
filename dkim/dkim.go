package dkim

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Signature is a parsed DKIM-Signature header.
type Signature struct {
	Domain    string   // d=
	Selector  string   // s=
	Algorithm string   // a=
	Headers   []string // h=, in the order they were signed
	BodyHash  string   // bh=
	Value     string   // b=
	Canon     Canonicalisation
	Length    int // l=, -1 when absent
	Raw       string
}

// Result is the outcome of a verification.
type Result struct {
	Domain    string `json:"domain"`
	Selector  string `json:"selector"`
	Algorithm string `json:"algorithm"`
	Status    string `json:"status"` // pass, fail, permerror, temperror
	Reason    string `json:"reason,omitempty"`
	BodyHash  string `json:"body_hash_ok"`
}

// KeyLookup returns the TXT record at <selector>._domainkey.<domain>.
type KeyLookup func(domain, selector string) (string, error)

// ParseSignature reads the tag list of a DKIM-Signature header value.
func ParseSignature(value string) (Signature, error) {
	sig := Signature{Length: -1, Raw: value}
	tags := map[string]string{}
	for _, field := range strings.Split(value, ";") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		key, val, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		// Values can be folded across lines; the whitespace inside them is not
		// significant for any tag we use.
		tags[key] = strings.Join(strings.Fields(val), "")
	}
	if tags["v"] != "1" {
		return sig, errors.New("not a DKIM1 signature (v= is not 1)")
	}
	for _, required := range []string{"d", "s", "h", "bh", "b"} {
		if tags[required] == "" {
			return sig, fmt.Errorf("signature is missing %s=", required)
		}
	}
	sig.Domain = tags["d"]
	sig.Selector = tags["s"]
	sig.Algorithm = strings.ToLower(tags["a"])
	sig.BodyHash = tags["bh"]
	sig.Value = tags["b"]
	sig.Canon = ParseCanonicalisation(tags["c"])
	for _, h := range strings.Split(tags["h"], ":") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			sig.Headers = append(sig.Headers, h)
		}
	}
	if l, ok := tags["l"]; ok {
		n, err := strconv.Atoi(l)
		if err != nil || n < 0 {
			return sig, fmt.Errorf("l= is not a number: %q", l)
		}
		sig.Length = n
	}
	if !strings.HasPrefix(sig.Algorithm, "rsa-sha256") {
		return sig, fmt.Errorf("unsupported algorithm %q (only rsa-sha256 is verified)", sig.Algorithm)
	}
	return sig, nil
}

// Verify checks the signature on a raw message. The lookup function supplies
// the public key, so the caller decides where DNS comes from.
func Verify(raw string, lookup KeyLookup) Result {
	header, body := splitMessage(raw)
	fields := headerFields(header)

	// The last DKIM-Signature in the header block is the one that was added last.
	var sigValue string
	for _, f := range fields {
		if strings.EqualFold(strings.TrimSpace(f[0]), "DKIM-Signature") {
			sigValue = f[1]
		}
	}
	if sigValue == "" {
		return Result{Status: "none", Reason: "no DKIM-Signature header"}
	}
	sig, err := ParseSignature(sigValue)
	if err != nil {
		return Result{Status: "permerror", Reason: err.Error()}
	}
	res := Result{Domain: sig.Domain, Selector: sig.Selector, Algorithm: sig.Algorithm}

	// Body hash first: it is cheap, and a mismatch makes the rest pointless.
	bodyCanon := CanonicalBody(body, sig.Canon.Body, sig.Length)
	sum := sha256.Sum256([]byte(bodyCanon))
	want := base64.StdEncoding.EncodeToString(sum[:])
	if strings.TrimSpace(sig.BodyHash) != want {
		res.Status = "fail"
		res.BodyHash = "mismatch"
		res.Reason = "body hash does not match; the body was changed after signing"
		return res
	}
	res.BodyHash = "ok"

	// The signing input: every header named in h=, taken from the bottom of the
	// message upwards, then the DKIM-Signature header itself with b= emptied.
	var input strings.Builder
	used := map[string]int{}
	for _, name := range sig.Headers {
		name = strings.ToLower(name)
		seen := used[name]
		used[name]++
		matches := [][2]string{}
		for _, f := range fields {
			if strings.EqualFold(strings.TrimSpace(f[0]), name) {
				matches = append(matches, f)
			}
		}
		if len(matches) == 0 {
			return Result{Domain: sig.Domain, Selector: sig.Selector, Status: "permerror",
				Reason: "the signature names a header that is not in the message: " + name}
		}
		idx := len(matches) - 1 - seen
		if idx < 0 {
			idx = 0
		}
		f := matches[idx]
		input.WriteString(CanonicalHeader(strings.TrimSpace(f[0]), f[1], sig.Canon.Header))
	}

	// The signature header is canonicalised with its b= value removed and no
	// trailing CRLF, which is the one place the rules differ.
	stripped := stripSignatureValue(sig.Raw)
	dkimHeader := CanonicalHeader("DKIM-Signature", stripped, sig.Canon.Header)
	input.WriteString(strings.TrimSuffix(dkimHeader, "\r\n"))

	keyTXT, err := lookup(sig.Domain, sig.Selector)
	if err != nil {
		res.Status = "temperror"
		res.Reason = "public key lookup failed: " + err.Error()
		return res
	}
	key, err := parsePublicKey(keyTXT)
	if err != nil {
		res.Status = "permerror"
		res.Reason = err.Error()
		return res
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig.Value))
	if err != nil {
		res.Status = "permerror"
		res.Reason = "b= is not valid base64"
		return res
	}
	digest := sha256.Sum256([]byte(input.String()))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		res.Status = "fail"
		res.Reason = "signature does not verify against the published key"
		return res
	}
	res.Status = "pass"
	return res
}

// stripSignatureValue removes the b= value from the signature header and keeps
// the tag in place, which is what the verifier is supposed to hash.
func stripSignatureValue(raw string) string {
	var out []string
	for _, field := range strings.Split(raw, ";") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(field)), "b=") {
			name := strings.SplitN(field, "=", 2)[0]
			out = append(out, name+"=")
			continue
		}
		out = append(out, field)
	}
	return strings.Join(out, ";")
}

// parsePublicKey reads the p= value from a DKIM key record.
func parsePublicKey(txt string) (*rsa.PublicKey, error) {
	var p string
	for _, field := range strings.Split(txt, ";") {
		field = strings.TrimSpace(field)
		if strings.HasPrefix(field, "p=") {
			p = strings.Join(strings.Fields(field[2:]), "")
			break
		}
	}
	if p == "" {
		return nil, errors.New("the key record has no p= value; the key was revoked")
	}
	der, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return nil, fmt.Errorf("key is not valid base64: %w", err)
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("key is not a public key: %w", err)
	}
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("key is not an RSA key")
	}
	return rsaKey, nil
}
