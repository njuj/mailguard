# Changelog

## 0.3.1

### Output
- Text output: each check line starts with its status word (`pass`, `warn`, `fail`, `info`) instead of a
  symbol, and DNS errors start with `info`. JSON output is unchanged.

## 0.3.0

### Security
- DNS answers were read whole and parsed without checks. A 30 MB answer was accepted (60 MB peak); deeply
  nested JSON raised `RecursionError`, and an answer of the wrong shape raised `AttributeError`,
  `KeyError` or `TypeError`, which ended the whole report for that domain. An answer over 1 MiB or of the
  wrong shape is now a DNS error, and a record without string data is skipped.
- SPF fan-out: the walk counted every lookup in the tree, so a record whose includes include each other
  several times grew exponentially (8 includes per level, 12 levels: still running after 60 s), and
  3,000 `a:` terms made 6,000 DNS queries. Lookups stop after 30 (receivers stop at 11); later terms are
  still read, so `all` is found, but not looked up. The same two records now take 31 lookups and 14 or
  62 queries.
- `%{d<5000 digits>}` raised `ValueError` on Python 3.11+ and ended the report. A transformer larger than
  any name now means all parts, as RFC 7208 §7.3 says.
- Macro expansion was not length-limited: 16,000 `%{s}` made a 352,012-character query name. Names are
  now cut to 253 characters from the left (RFC 7208 §7.3).
- A DKIM key nested inside itself (SubjectPublicKeyInfo in SubjectPublicKeyInfo) raised `RecursionError`;
  the parser now opens one level, as the format has.
- MTA-STS: the socket timeout applied to each read, so a policy host sending one byte every 1.5 s held a
  scan with a 3 s timeout for about 390 s. The timeout now covers the whole fetch. A policy over 64 KB was
  cut silently and could read as invalid; it is now reported as over the size RFC 8461 §3.3 suggests.
- Terminal injection: escape sequences and bidi overrides in a DMARC tag or an MTA-STS `mx:` line reached
  the text report raw. Record text is now printed with control, bidi and invisible characters escaped.
- `--fix` wrote record values between quotes as they came. A `"` or `(` in a term broke the generated
  line or opened a multi-line group that swallowed the records after it, and a value over 255 bytes was
  one invalid string. Values are now written in master-file syntax (`\DDD` for quotes, backslashes and
  non-ASCII) and split into strings of at most 255 bytes; an external report domain is escaped the same
  way in the owner name.
- A policy host answering a malformed status line raised `http.client.BadStatusLine` and ended the
  report; a DNS name the resolver URL can't encode (a lone surrogate in an MX answer) raised
  `UnicodeEncodeError`. Both are now errors listed with the report.
- A domain argument such as `example.com@127.0.0.1` became the host part of the MTA-STS URL. Arguments
  must now be host names.
- Memory: authorized IPv4 space was held as one `ipaddress` object per address. 30 `mx:` terms naming
  10 hosts with 4,000 shared addresses each took 12 s and 641 MB; ranges are now integer pairs held
  once (4.4 s, 26 MB).

### Detection
- SERVFAIL, REFUSED and other DNS failures were read as an empty answer, so an `include:` whose lookup
  failed was reported as "has no SPF record", a permerror. They are now DNS errors (listed under `dns:`),
  not a verdict about the record.
- An SPF record over the lookup budget reads "needs more than 30 DNS lookups"; the grade is unchanged
  (any count over 10 is permerror).

### Known limitations
- A DNS failure on one of the domain's own records is listed, but its check still reads as if the record
  were missing.
- The lookup budget bounds queries, not addresses: 30 `mx:` terms naming 10 hosts with 4,000 different
  addresses each still take 17 s and 300 MB before network time.
- The MTA-STS fetch has its own 10 s limit; `--timeout` applies to DNS queries.
- The resolver is trusted: no DNSSEC validation, and answer names in a CNAME chain are not checked.

### Output
- Unchanged for well-formed records: report `--json --fix` and the text report for 3,000 synthetic
  domains are identical to 0.2.0.
