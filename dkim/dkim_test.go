package dkim

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestCanonicalHeaderRelaxed(t *testing.T) {
	got := CanonicalHeader("SUBJECT", "  hello   world  ", "relaxed")
	if got != "subject:hello world\r\n" {
		t.Errorf("got %q", got)
	}
	folded := CanonicalHeader("To", " a@example.com,\r\n\tb@example.com ", "relaxed")
	if folded != "to:a@example.com, b@example.com\r\n" {
		t.Errorf("folded = %q", folded)
	}
}

func TestCanonicalHeaderSimpleKeepsEverything(t *testing.T) {
	got := CanonicalHeader("Subject", "  hello   world ", "simple")
	if got != "Subject:  hello   world \r\n" {
		t.Errorf("got %q", got)
	}
}

func TestCanonicalBodyRelaxed(t *testing.T) {
	body := "hello   world \r\n\r\nsecond\tline\r\n\r\n\r\n"
	got := CanonicalBody(body, "relaxed", -1)
	want := "hello world\r\n\r\nsecond line\r\n"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestCanonicalBodySimple(t *testing.T) {
	body := "hello   world \r\n\r\nsecond\tline\r\n\r\n"
	got := CanonicalBody(body, "simple", -1)
	want := "hello   world \r\n\r\nsecond\tline\r\n"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestCanonicalBodyEmpty(t *testing.T) {
	if got := CanonicalBody("", "relaxed", -1); got != "\r\n" {
		t.Errorf("empty body canonicalised to %q", got)
	}
	if got := CanonicalBody("\r\n\r\n", "simple", -1); got != "\r\n" {
		t.Errorf("blank body canonicalised to %q", got)
	}
}

func TestCanonicalBodyLength(t *testing.T) {
	body := "abcdefghij\r\n"
	if got := CanonicalBody(body, "simple", 5); got != "abcde\r\n" {
		t.Errorf("l=5 gave %q", got)
	}
}

func TestParseSignatureDefaultsAndErrors(t *testing.T) {
	sig, err := ParseSignature("v=1; a=rsa-sha256; d=example.com; s=mail; h=from:to; bh=abc; b=def")
	if err != nil {
		t.Fatal(err)
	}
	if sig.Canon.Header != "simple" || sig.Canon.Body != "simple" {
		t.Errorf("default canonicalisation = %+v", sig.Canon)
	}
	if sig.Length != -1 {
		t.Errorf("length default = %d", sig.Length)
	}
	if _, err := ParseSignature("v=1; d=example.com"); err == nil {
		t.Error("expected an error for a signature missing tags")
	}
	if _, err := ParseSignature("v=2; a=rsa-sha256; d=x; s=y; h=from; bh=a; b=b"); err == nil {
		t.Error("expected an error for a non-DKIM1 signature")
	}
}

// signMessage builds a signed message the way a sender would. It is used only
// by the tests, so the verifier can be exercised without a captured sample.
func signMessage(t *testing.T, key *rsa.PrivateKey, headers []string, body string, canon string, domain, selector string) string {
	t.Helper()
	headerBlock := "From: sender@example.com\r\nTo: rcpt@example.net\r\nSubject: hello   world\r\nDate: Tue, 15 Dec 2026 09:00:00 +0000\r\n"
	c := ParseCanonicalisation(canon)

	bodyCanon := CanonicalBody(body, c.Body, -1)
	sum := sha256.Sum256([]byte(bodyCanon))
	bh := base64.StdEncoding.EncodeToString(sum[:])

	sigValue := "v=1; a=rsa-sha256; c=" + canon + "; d=" + domain + "; s=" + selector +
		"; h=" + strings.Join(headers, ":") + "; bh=" + bh + "; b="

	fields := headerFields(headerBlock)
	var input strings.Builder
	for _, name := range headers {
		for _, f := range fields {
			if strings.EqualFold(strings.TrimSpace(f[0]), name) {
				input.WriteString(CanonicalHeader(strings.TrimSpace(f[0]), f[1], c.Header))
				break
			}
		}
	}
	// The header as it appears in the message carries one space after the colon,
	// and simple canonicalisation hashes the value exactly as written.
	input.WriteString(strings.TrimSuffix(CanonicalHeader("DKIM-Signature", " "+sigValue, c.Header), "\r\n"))

	digest := sha256.Sum256([]byte(input.String()))
	raw, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signed := sigValue + base64.StdEncoding.EncodeToString(raw)
	return "DKIM-Signature: " + signed + "\r\n" + headerBlock + "\r\n" + body
}

func keyRecord(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
}

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestVerifyPassesOnAnIntactMessage(t *testing.T) {
	key := newKey(t)
	record := keyRecord(t, key)
	for _, canon := range []string{"simple/simple", "relaxed/relaxed", "relaxed/simple", "simple/relaxed"} {
		msg := signMessage(t, key, []string{"from", "to", "subject", "date"}, "hello\r\nworld\r\n", canon, "example.com", "mail")
		res := Verify(msg, func(domain, selector string) (string, error) { return record, nil })
		if res.Status != "pass" {
			t.Fatalf("%s: status = %s (%s)", canon, res.Status, res.Reason)
		}
		if res.BodyHash != "ok" {
			t.Errorf("%s: body hash = %s", canon, res.BodyHash)
		}
	}
}

func TestVerifyFailsWhenTheBodyChanges(t *testing.T) {
	key := newKey(t)
	record := keyRecord(t, key)
	msg := signMessage(t, key, []string{"from", "to", "subject"}, "transfer 100\r\n", "relaxed/relaxed", "example.com", "mail")
	tampered := strings.Replace(msg, "transfer 100", "transfer 900", 1)
	res := Verify(tampered, func(domain, selector string) (string, error) { return record, nil })
	if res.Status != "fail" {
		t.Fatalf("status = %s (%s)", res.Status, res.Reason)
	}
	if res.BodyHash != "mismatch" {
		t.Errorf("body hash = %s", res.BodyHash)
	}
}

func TestVerifyFailsWhenASignedHeaderChanges(t *testing.T) {
	key := newKey(t)
	record := keyRecord(t, key)
	msg := signMessage(t, key, []string{"from", "subject"}, "body\r\n", "relaxed/relaxed", "example.com", "mail")
	tampered := strings.Replace(msg, "Subject: hello   world", "Subject: invoice", 1)
	res := Verify(tampered, func(domain, selector string) (string, error) { return record, nil })
	if res.Status != "fail" {
		t.Fatalf("status = %s (%s)", res.Status, res.Reason)
	}
	if res.BodyHash != "ok" {
		t.Errorf("the body did not change, so the body hash should still match: %s", res.BodyHash)
	}
}

func TestVerifyMissingHeaderIsPermError(t *testing.T) {
	key := newKey(t)
	record := keyRecord(t, key)
	msg := signMessage(t, key, []string{"from", "x-missing"}, "body\r\n", "relaxed/relaxed", "example.com", "mail")
	res := Verify(msg, func(domain, selector string) (string, error) { return record, nil })
	if res.Status != "permerror" {
		t.Fatalf("status = %s (%s)", res.Status, res.Reason)
	}
}

func TestVerifyKeyLookupFailureIsTempError(t *testing.T) {
	key := newKey(t)
	msg := signMessage(t, key, []string{"from"}, "body\r\n", "relaxed/relaxed", "example.com", "mail")
	res := Verify(msg, func(domain, selector string) (string, error) { return "", errors.New("no such host") })
	if res.Status != "temperror" {
		t.Fatalf("status = %s (%s)", res.Status, res.Reason)
	}
}

func TestVerifyRevokedKeyIsPermError(t *testing.T) {
	key := newKey(t)
	msg := signMessage(t, key, []string{"from"}, "body\r\n", "relaxed/relaxed", "example.com", "mail")
	res := Verify(msg, func(domain, selector string) (string, error) { return "v=DKIM1; p=", nil })
	if res.Status != "permerror" {
		t.Fatalf("status = %s (%s)", res.Status, res.Reason)
	}
}

func TestVerifyNoSignature(t *testing.T) {
	res := Verify("From: a@b.c\r\n\r\nbody\r\n", func(domain, selector string) (string, error) { return "", nil })
	if res.Status != "none" {
		t.Fatalf("status = %s", res.Status)
	}
}

// TestVerifyExternalVectors checks signatures produced by a different DKIM
// implementation, which is the only way to know that this one is not simply
// agreeing with itself. The files and their provenance are described in
// testdata/dkim/SOURCE.md.
func TestVerifyExternalVectors(t *testing.T) {
	keyBytes, err := os.ReadFile("../testdata/dkim/synth-rsa-test1._domainkey.test.example.com.txt")
	if err != nil {
		t.Fatal(err)
	}
	key := string(keyBytes)
	lookup := func(domain, selector string) (string, error) { return key, nil }

	for _, name := range []string{
		"synth-rsa-relaxed-relaxed.eml",
		"synth-rsa-relaxed-simple.eml",
		"synth-rsa-simple-simple.eml",
	} {
		raw, err := os.ReadFile("../testdata/dkim/" + name)
		if err != nil {
			t.Fatal(err)
		}
		msg := strings.ReplaceAll(string(raw), "\r\n", "\n")
		msg = strings.ReplaceAll(msg, "\n", "\r\n")
		res := Verify(msg, lookup)
		if res.Status != "pass" {
			t.Errorf("%s: status = %s (%s)", name, res.Status, res.Reason)
		}
		if res.BodyHash != "ok" {
			t.Errorf("%s: body hash = %s", name, res.BodyHash)
		}
	}
}
