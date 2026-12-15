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
| `-json` | off | print the result as JSON |
| `-timeout` | 5s | DNS timeout per lookup |

Exit codes: `0` when the verdict is pass (or the record looks structurally sound when no address was given), `1` for anything else, `2` for a bad command line. That makes it usable in a loop over your own domains.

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

## Limits

Macros (`%{d}`, `%{ir}` and friends) are not expanded, and the `ptr` and `exists` mechanisms are not evaluated. They are rare, and a wrong guess would be worse than saying nothing, so a record that depends on them gets a result that does not use them.

This checks SPF only. It says nothing about DKIM, and nothing about DMARC alignment, so a `pass` here does not mean the mail will pass DMARC. A message can pass SPF as the bounce domain and still fail DMARC because the visible From domain is different.

It evaluates the record the domain publishes now. It does not tell you what a receiver saw when the mail was sent, and it does not know about any local overrides the receiver applies.

## Tests

```
go test ./...
```

The DNS is behind a small interface, so every test runs against a fake resolver with no network: each qualifier and verdict, `ip4` and `ip6` matching, `a` and `mx`, `include` following and matching, an `include` whose target has no record (permanent error), `redirect`, a chain longer than the lookup limit, the record count for a domain that publishes two, and a DNS failure producing a temporary error.

The command itself was also run against live records: `gmail.com` (a pure redirect to `_spf.google.com`), `github.com` (eleven mechanisms and five includes) and `microsoft.com`.

## Licence

No licence yet. Open an issue if you want to use it and I will add one.
