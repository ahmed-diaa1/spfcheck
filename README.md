# spfcheck

SPF is the record that tells the world which servers may send mail as your domain. It is also the record most likely to be wrong in a way nobody notices, because the failure mode is silent: mail that should be delivered gets rejected somewhere you never see, or a record that ends in `+all` quietly authorises the whole internet to send as you.

spfcheck evaluates a domain's record against a sender address and tells you which mechanism decided it. It also reads the record on its own and points out the mistakes you can see without sending a single email.

```
$ spfcheck -domain gmail.com -ip 209.85.220.41
domain     gmail.com
address    209.85.220.41
verdict    pass
matched    ip4:209.85.128.0/17
lookups    1
reason     redirect: matched ip4:209.85.128.0/17
```

```
$ spfcheck -domain gmail.com -ip 8.8.8.8
domain     gmail.com
address    8.8.8.8
verdict    softfail
matched    ~all
lookups    1
reason     redirect: matched ~all
```

The matched mechanism is the useful part. "Fail" tells you the mail will be rejected; `matched -all` tells you it fell through the entire record and hit the final catch-all, which is a different problem from matching a specific `ip4:` line that you forgot to remove.

## Building it

```
go build -o spfcheck .
```

Standard library only, including the DNS client.

## Using it

```
spfcheck -domain example.com                  # the record and what is wrong with it
spfcheck -domain example.com -ip 203.0.113.9  # evaluate one sender
spfcheck -domain example.com -ip 203.0.113.9 -json
```

| Flag | Default | Meaning |
|---|---|---|
| `-domain` | required | domain whose TXT records to read |
| `-ip` | none | sender address to evaluate; without it the record is only inspected |
| `-from` | none | the visible From domain, to check DMARC alignment against the SPF result |
| `-json` | off | print the result as JSON, including the DMARC policy and the alignment answer when `-from` is given |
| `-timeout` | 5s | DNS timeout per lookup |
| `-version` | off | print the version and exit |

Exit codes: `0` when the verdict is pass (or the record looks structurally sound when no address was given), `1` for anything else, `2` for a bad command line. With `-from`, `0` also requires the SPF result to align with the From domain, because that is the question a script is really asking.

## What it evaluates

Mechanisms: `all`, `ip4`, `ip6`, `a`, `mx` and `include`, with the four qualifiers `+`, `-`, `~` and `?`, plus the `redirect=` modifier. That covers almost every record published in practice.

The two limits the RFC puts on evaluation are enforced, because they are what stop a record from turning into a DNS amplification tool:

- **Ten DNS lookups.** `include`, `a`, `mx` and `redirect` each cost one. Going over is a permanent error, and the report says so instead of quietly returning a result.
- **Two void lookups.** A lookup that returns nothing counts, and a third one is a permanent error.

Errors are split the way the RFC splits them. A missing record behind an `include` is a permanent error; a DNS server that does not answer is a temporary one. The difference matters because a receiver retries the second and rejects the first.

When no address is given, the record is checked for the mistakes that need no DNS:

- more than one `v=spf1` record, which is a permanent error because a receiver cannot tell which one to use
- a record ending in `+all`, which authorises every address on the internet
- a record that never ends in an `all` mechanism, so unmatched senders get a neutral result instead of a decision

## DMARC alignment

SPF on its own does not decide whether mail is delivered. Receivers check whether the domain SPF authenticated is *aligned* with the domain the recipient sees, and `-from` does that check:

```
$ spfcheck -domain sendgrid.net -ip 167.89.0.1 -from gmail.com
verdict    pass
matched    ip4:167.89.0.0/17
dmarc      p=none (adkim=r aspf=r pct=100)
aligned    no (aspf=r, from=gmail.com, spf domain=sendgrid.net)
result     SPF passed, but as sendgrid.net, which does not align with gmail.com; DKIM would have to carry it
```

That is the difference between "SPF passed" and "the mail will be accepted". A bounce domain passing SPF for its own name does nothing for the visible From domain, which is the mistake that makes an otherwise correct setup fail DMARC.

Alignment follows the record: relaxed (`aspf=r`) compares organisational domains, so `mail.example.com` aligns with `example.com`; strict (`aspf=s`) compares the whole name. The organisational domain here is the last two labels, or three when the second level is a two-letter suffix such as `co.uk`. A real public suffix list is a separate problem, and this approximation errs towards stricter alignment rather than looser.

The DMARC record is parsed for `p`, `sp`, `pct`, `adkim`, `aspf` and `rua`, and the report lists the record's own mistakes: no `p=` tag, an invalid policy, or an alignment mode that is not `r` or `s`.

## DKIM verification

With `-dkim message.eml` the tool checks the signature on a message instead of SPF. The output looks like this (the fields, not a captured run: a pass needs the sender's real key in DNS, which is what the verifier looks up):

```
domain     example.com
selector   mail
status     pass
body hash  ok
```

What it does, in the order that matters:

1. Parses the last `DKIM-Signature` header in the message.
2. Canonicalises the body using the `c=` algorithms and the `l=` length, hashes it with SHA-256, and compares it with `bh=`. A mismatch means the body changed after signing, and the report says so instead of going on to the signature.
3. Builds the signing input from the headers named in `h=`, taken from the bottom of the message upwards as the RFC requires, then the signature header itself with `b=` emptied and no trailing CRLF.
4. Fetches `p=` from `<selector>._domainkey.<domain>` and verifies the RSA signature.

All four canonicalisation combinations are supported (`simple` and `relaxed` for header and body), because senders use all four in practice and a verifier that only handles relaxed/relaxed rejects a lot of real mail.

Statuses follow the same vocabulary as SPF: `pass`, `fail`, `permerror`, `temperror`, and `none` when there is no signature at all. A revoked key (`p=` empty) is a permanent error, a DNS failure is a temporary one, and a signature that names a header the message does not contain is permanent, because no amount of retrying will add it.

## Limits

Macros (`%{d}`, `%{ir}` and friends) are not expanded, and the `ptr` and `exists` mechanisms are not evaluated. They are rare, and a wrong guess would be worse than saying nothing, so a record that depends on them gets a result that does not use them.

The DKIM verifier has been tested two ways: with generated keys covering every canonicalisation combination, and against three signed messages produced by a different DKIM implementation, kept in `testdata/dkim` with their source and licence recorded there. The second set matters more, because it is the only way to know the verifier is not simply agreeing with itself.

It has still not been run against a captured message from a real sender on the open internet, so treat it as tested rather than proven.

Only `rsa-sha256` is verified. Ed25519 signatures and the older `rsa-sha1` are rejected with a clear reason rather than silently reported as a failure.

`-from` alignment does not consult DKIM, so a message that fails SPF alignment and passes DKIM is reported as "SPF passed, not aligned" and not as a DMARC pass. Checking both is a two-command job today.

It evaluates the record the domain publishes now. It does not tell you what a receiver saw when the mail was sent, and it does not know about any local overrides the receiver applies.

## Tests

```
go test ./...
```

The DNS is behind a small interface, so every test runs against a fake resolver with no network: each qualifier and verdict, `ip4` and `ip6` matching, `a` and `mx`, `include` following and matching, an `include` whose target has no record (permanent error), `redirect`, a chain longer than the lookup limit, the record count for a domain that publishes two, and a DNS failure producing a temporary error.

The DKIM side has tests for each canonicalisation function with hand-written expected output, all four header/body combinations through a full sign and verify, a changed body, a changed signed header, a missing header, a key lookup failure, a revoked key and a message with no signature at all. The signing in those tests uses a generated RSA key, so the verifier is exercised end to end without depending on a captured sample.

On top of that, `TestVerifyExternalVectors` runs the verifier against three messages signed by a different implementation (from dfinity/internet-identity, Apache-2.0, with provenance in `testdata/dkim/SOURCE.md`). All three pass, including `simple/simple`, which is the combination most likely to be got wrong.

The command's own JSON assembly has tests too, because the first version of it printed only the SPF half and silently dropped the DMARC answer.

The DMARC side has its own tests: a full record, the defaults for an absent `pct` and alignment mode, a record with three mistakes in it, an absent record, relaxed alignment across subdomains and across `co.uk`, and strict alignment rejecting a subdomain.

The command itself was also run against live records: `gmail.com` (a pure redirect to `_spf.google.com`), `github.com` (eleven mechanisms and five includes) and `microsoft.com`. The alignment path was run against `gmail.com` and against `sendgrid.net` with `-from gmail.com`, which is the not-aligned case above.

## Licence

No licence yet. Open an issue if you want to use it and I will add one.
