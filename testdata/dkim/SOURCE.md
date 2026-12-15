# Where these came from

The three `.eml` files and the key in this directory are test vectors from
[dfinity/internet-identity](https://github.com/dfinity/internet-identity/tree/main/test_vectors/dkim),
used under the Apache License 2.0. They were not produced by this project.

They are here because they were signed by a different DKIM implementation than
the one in this repository's tests, so they check the canonicalisation and the
signature verification against something independent of my own code. That is the
whole point of keeping them.

Each `.eml` is a real RFC 5322 message carrying a DKIM-Signature, and the `.txt`
is the DKIM key record the signature validates against. The domain is
`test.example.com` and the selector is `test1`, so the key would normally be
published at `test1._domainkey.test.example.com`; the tests supply it directly
instead of asking DNS.

Do not edit these files. A changed byte changes what they prove.
