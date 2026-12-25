# dmarc-spf-lint

An offline linter for DMARC and SPF records.

Most of the DMARC and SPF problems that break mail are visible in the record text itself: a
policy that enforces nothing, a `pct` that leaves most of the domain unprotected, no `rua`
address so nobody sees the reports, an SPF record with eleven DNS-lookup mechanisms, `ptr`
still in the chain, `+all` at the end. Reading the record by hand works until it doesn't, and
then the mistake is silent.

This script reads a record you already have and lists what is wrong with it, with the reason.

## What it checks

**DMARC**

| Check | Severity |
| --- | --- |
| `v=DMARC1` present, first in the record, correct version | error |
| `p=` present and one of `none` / `quarantine` / `reject` | error |
| `p=none` (monitoring only, spoofing still allowed) | warning |
| `sp=` valid, and not weaker than `p` | error / warning |
| `pct=` an integer 0-100, and below 100 called out | error / warning |
| `rua=` / `ruf=` present, `mailto:` addresses with an address in them | error / warning |
| no `rua=` (no aggregate reports at all) | warning |
| `adkim=` / `aspf=` are `r` or `s` | error |
| `fo=` values from `0:1:d:s` | error |
| `rf=` is `afrf` | warning |
| `ri=` a positive number, and under an hour flagged | error / warning |
| duplicate tags, malformed chunks | error |
| unknown tags (usually a typo of a real one) | warning |

**SPF**

| Check | Severity |
| --- | --- |
| starts with `v=spf1` | error |
| count of DNS-lookup mechanisms (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`) against the RFC 7208 limit of 10, with a warning from 8 | error / warning |
| `+all`, or a bare `all` (which is `+all`) | error |
| `?all` (neutral, no policy) | warning |
| no `all` and no `redirect=` (unmatched mail returns Neutral) | warning |
| `ptr` (deprecated, RFC 7208 section 5.5) | warning |
| `redirect=` used alongside `all` (dead code) | warning |
| `ip4:` / `ip6:` networks that do not parse, including bad CIDR lengths | error |
| unknown mechanisms (`includes:` and similar typos) | error |
| duplicate mechanisms (the second one can never match) | warning |
| `exp=` present but not counted as a lookup | note |

## Files

```
dmarclint.py          the linter and CLI
test_dmarclint.py     unit tests
sample-records.txt    example records for `file` mode
```

## Requirements

Python 3.8 or newer. No dependencies, no install step, standard library only.

## Usage

```bash
python3 dmarclint.py dmarc "v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com"
python3 dmarclint.py spf   "v=spf1 include:_spf.google.com ip4:192.0.2.0/24 -all"
python3 dmarclint.py file  sample-records.txt
python3 dmarclint.py dmarc "v=DMARC1; p=none" --json
```

Get the record first, then paste it in quotes:

```bash
dig +short TXT _dmarc.example.com
dig +short TXT example.com | grep spf1
```

Example run against the sample file:

```
$ python3 dmarclint.py file sample-records.txt
DMARC record: v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com
  WARNING dmarc.p-none               p=none asks receivers to deliver everything and report. It is a good starting point, but it enforces nothing: anyone can still spoof the domain.
  0 error(s), 1 warning(s), 0 note(s)

DMARC record: v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc-reports@example.com; adkim=s; aspf=s
  0 error(s), 0 warning(s), 0 note(s)

SPF record: v=spf1 include:_spf.google.com include:sendgrid.net ip4:192.0.2.0/24 -all
  NOTE    spf.hardfail-all           -all rejects anything that does not match. Good once the sender list is complete.
  0 error(s), 0 warning(s), 1 note(s)

SPF record: v=spf1 include:_spf.google.com include:servers.mcsv.net include:mailgun.org ... -all
  ERROR   spf.too-many-lookups       11 mechanisms that cost a DNS lookup (...): RFC 7208 caps this at 10; above that the record returns permerror and your mail fails SPF.
  NOTE    spf.hardfail-all           -all rejects anything that does not match. Good once the sender list is complete.
  1 error(s), 0 warning(s), 1 note(s)
```

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | no errors (warnings and notes may still be printed) |
| 1 | at least one error |
| 2 | usage problem: bad arguments, unreadable file, unknown record type |

Exit code 1 makes it usable as a gate in a deploy script or CI job: lint the record you are
about to publish and stop if it has an error.

### Records file

One record per line, `#` for comments, optional `dmarc` or `spf` prefix to force the type.
Without a prefix the linter reads the `v=` tag.

## What it does not do

- **It does not query DNS.** It lints the text you paste. It cannot tell you whether that
  record is the one actually published, or whether a second SPF record exists (two SPF records
  break SPF, and that is only visible in the zone).
- **It does not follow includes.** It counts the lookup mechanisms in the record it was given.
  A record with 9 `include:`s can still exceed the 10-lookup limit once the included domains
  add their own lookups, and this tool will not see that.
- **It does not check DKIM.** No selector discovery, no key length, no signing test.
- **It does not test alignment or delivery.** It never sends mail, so it cannot tell you
  whether your legitimate senders actually pass DMARC. That needs real messages and the
  aggregate reports.
- **It does not verify that the `rua` mailbox exists** or that the receiver of those reports
  accepts them.
- **DMARC policy severity is opinionated.** `p=none` is a warning because it enforces nothing,
  which is the point of a starting record; the tool does not know your rollout stage.

## Tests

37 unit tests, no external services:

```bash
python3 -m unittest test_dmarclint
```

Run on Python 3.10.12: 37 tests, all passing. The CLI was run by hand against
`sample-records.txt` and returns the output shown above. Nothing here has been run
against a live DNS zone or a real mail flow, because the script never touches the network.

---

Written while doing DMARC and email-security work: https://www.fiverr.com/cloudshift360
