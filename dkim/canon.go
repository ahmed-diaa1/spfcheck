// Package dkim verifies a DKIM-Signature against the message it signs, following
// RFC 6376. It is a verifier only: nothing here signs mail.
package dkim

import "strings"

// Canonicalisation is the pair of body and header algorithms named by the c=
// tag, for example "relaxed/relaxed".
type Canonicalisation struct {
	Header string // "relaxed" or "simple"
	Body   string
}

// ParseCanonicalisation reads the c= tag, defaulting to simple/simple.
func ParseCanonicalisation(tag string) Canonicalisation {
	c := Canonicalisation{Header: "simple", Body: "simple"}
	if tag == "" {
		return c
	}
	parts := strings.Split(strings.ToLower(tag), "/")
	if len(parts) > 0 && parts[0] != "" {
		c.Header = parts[0]
	}
	if len(parts) > 1 && parts[1] != "" {
		c.Body = parts[1]
	}
	return c
}

// CanonicalHeader returns the canonical form of one header field, including its
// trailing CRLF, which is what gets hashed.
func CanonicalHeader(name, value string, mode string) string {
	if mode == "relaxed" {
		name = strings.ToLower(strings.TrimSpace(name))
		value = strings.Join(strings.Fields(value), " ")
		return name + ":" + value + "\r\n"
	}
	// simple: the field exactly as it appeared, with its CRLF.
	return name + ":" + value + "\r\n"
}

// CanonicalBody returns the canonical body. length limits the number of body
// octets taken, from the l= tag; a negative length means the whole body.
func CanonicalBody(body string, mode string, length int) string {
	if length >= 0 && length < len(body) {
		body = body[:length]
	}
	lines := strings.Split(body, "\r\n")
	if mode == "relaxed" {
		for i, line := range lines {
			lines[i] = strings.Join(strings.Fields(line), " ")
		}
	}
	// Trailing empty lines are removed in both modes.
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return "\r\n"
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

// splitMessage separates the header block from the body at the first empty
// line. A message with no body has an empty string for one.
func splitMessage(raw string) (header, body string) {
	if i := strings.Index(raw, "\r\n\r\n"); i >= 0 {
		return raw[:i], raw[i+4:]
	}
	if i := strings.Index(raw, "\n\n"); i >= 0 {
		return raw[:i], raw[i+2:]
	}
	return raw, ""
}

// headerFields splits a header block into name and value, keeping folded lines
// attached to the field they belong to.
func headerFields(header string) [][2]string {
	header = strings.ReplaceAll(header, "\r\n", "\n")
	var fields [][2]string
	var current []string
	flush := func() {
		if len(current) == 0 {
			return
		}
		joined := strings.Join(current, "\r\n")
		name, value, found := strings.Cut(joined, ":")
		if !found {
			current = nil
			return
		}
		fields = append(fields, [2]string{name, value})
		current = nil
	}
	for _, line := range strings.Split(header, "\n") {
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			current = append(current, line)
			continue
		}
		flush()
		current = []string{line}
	}
	flush()
	return fields
}
