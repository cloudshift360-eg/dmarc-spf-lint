#!/usr/bin/env python3
"""dmarclint - offline linter for DMARC and SPF records.

You give it the TXT record text you already pulled with dig, host, nslookup
or a DNS console. It does not query DNS and does not know your real zone, so
it checks the record you paste, nothing else.

Usage:
    python3 dmarclint.py dmarc "v=DMARC1; p=none; rua=mailto:dmarc@example.com"
    python3 dmarclint.py spf   "v=spf1 include:_spf.example.com -all"
    python3 dmarclint.py file  examples/sample-records.txt
    python3 dmarclint.py dmarc "..." --json

Exit codes:
    0  no errors (warnings and notes may still be present)
    1  at least one error
    2  usage problem (bad arguments, unreadable file, unknown record type)

Only the Python 3 standard library is used. Tested on Python 3.10.
"""

import ipaddress
import json
import sys

ERROR = "error"
WARNING = "warning"
NOTE = "note"

DMARC_POLICIES = ("none", "quarantine", "reject")
DMARC_KNOWN_TAGS = {
    "v", "p", "sp", "pct", "rua", "ruf", "adkim", "aspf",
    "fo", "rf", "ri", "np", "psd",
}
# Mechanisms that make a receiver do DNS lookups. RFC 7208 section 4.6.4
# caps these at 10 per SPF record (permerror above that).
SPF_LOOKUP_MECHS = {"include", "a", "mx", "ptr", "exists", "redirect"}
SPF_KNOWN_MECHS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}


def finding(severity, code, message):
    return {"severity": severity, "code": code, "message": message}


def _split_pairs(record):
    """Split a tag=value record into (pairs, malformed) lists.

    Semicolon separated, tolerant of extra spaces and a trailing semicolon.
    """
    pairs, malformed = [], []
    for chunk in record.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "=" not in chunk:
            malformed.append(chunk)
            continue
        name, _, value = chunk.partition("=")
        pairs.append((name.strip(), value.strip()))
    return pairs, malformed


# --------------------------------------------------------------------------
# DMARC
# --------------------------------------------------------------------------

def lint_dmarc(record):
    findings = []
    tags = {}
    order = []

    if not record or not record.strip():
        findings.append(finding(ERROR, "dmarc.empty", "The record is empty."))
        return _result("dmarc", record, tags, findings)

    pairs, malformed = _split_pairs(record)
    for chunk in malformed:
        findings.append(finding(
            ERROR, "dmarc.malformed-tag",
            "'%s' is not a tag=value pair; receivers may drop the whole record." % chunk,
        ))

    for name, value in pairs:
        key = name.lower()
        if key in tags:
            findings.append(finding(
                ERROR, "dmarc.duplicate-tag",
                "Tag '%s' appears more than once. Receivers keep the first value and "
                "ignore the rest, so the record does not mean what it looks like." % key,
            ))
            continue
        tags[key] = value
        order.append(key)

    if not order:
        findings.append(finding(ERROR, "dmarc.missing-v", "No v= tag found. A DMARC record must start with v=DMARC1."))
    else:
        if order[0] != "v":
            findings.append(finding(
                ERROR, "dmarc.v-not-first",
                "v=DMARC1 must be the first tag in the record; receivers ignore a record "
                "where it is not.",
            ))
        if "v" in tags and tags["v"].strip().upper() != "DMARC1":
            findings.append(finding(
                ERROR, "dmarc.bad-v",
                "v=%s is not a DMARC version. Use v=DMARC1." % tags["v"],
            ))

    # p= is required
    policy = tags.get("p", "").strip().lower()
    if "p" not in tags:
        findings.append(finding(ERROR, "dmarc.missing-p", "p= is required. Use p=none, p=quarantine or p=reject."))
    elif policy not in DMARC_POLICIES:
        findings.append(finding(
            ERROR, "dmarc.bad-p",
            "p=%s is not a valid policy. Use none, quarantine or reject." % tags["p"],
        ))
    elif policy == "none":
        findings.append(finding(
            WARNING, "dmarc.p-none",
            "p=none asks receivers to deliver everything and report. It is a good starting "
            "point, but it enforces nothing: anyone can still spoof the domain.",
        ))

    # sp= optional, must be valid, and weaker than p is worth a look
    sub_policy = tags.get("sp", "").strip().lower()
    if "sp" in tags:
        if sub_policy not in DMARC_POLICIES:
            findings.append(finding(
                ERROR, "dmarc.bad-sp",
                "sp=%s is not a valid policy. Use none, quarantine or reject." % tags["sp"],
            ))
        elif policy in DMARC_POLICIES and sub_policy == "none" and policy != "none":
            findings.append(finding(
                WARNING, "dmarc.weak-sp",
                "p=%s but sp=none: subdomains are not protected by the parent policy. "
                "That is common while you are still mapping senders, but it is a hole "
                "attackers use with any subdomain." % policy,
            ))

    # pct=
    if "pct" in tags:
        raw = tags["pct"].strip()
        try:
            pct = int(raw)
            if not 0 <= pct <= 100:
                raise ValueError
        except ValueError:
            findings.append(finding(ERROR, "dmarc.bad-pct", "pct=%s must be an integer from 0 to 100." % raw))
        else:
            if pct < 100:
                findings.append(finding(
                    WARNING, "dmarc.partial-pct",
                    "pct=%d applies the policy to %d%% of mail; the rest is handled as if "
                    "p=none." % (pct, pct),
                ))

    # rua= / ruf=
    for tag, label in (("rua", "aggregate"), ("ruf", "failure")):
        if tag not in tags:
            if tag == "rua":
                findings.append(finding(
                    WARNING, "dmarc.missing-rua",
                    "No rua= address: you get no aggregate reports, so you will not see who "
                    "sends as the domain or what fails DMARC.",
                ))
            continue
        uris = [u.strip() for u in tags[tag].split(",") if u.strip()]
        if not uris:
            findings.append(finding(ERROR, "dmarc.empty-" + tag, "%s= has no URI in it." % tag))
            continue
        for uri in uris:
            if not uri.lower().startswith("mailto:"):
                findings.append(finding(
                    WARNING, "dmarc.non-mailto-" + tag,
                    "%s URI '%s' is not a mailto: address. mailto: is what DMARC defines for "
                    "%s reports; other schemes are ignored by most receivers." % (tag, uri, label),
                ))
            elif "@" not in uri:
                findings.append(finding(ERROR, "dmarc.bad-" + tag, "%s URI '%s' has no address in it." % (tag, uri)))

    # adkim= / aspf=
    for tag in ("adkim", "aspf"):
        if tag in tags:
            value = tags[tag].strip().lower()
            if value not in ("r", "s"):
                findings.append(finding(
                    ERROR, "dmarc.bad-" + tag,
                    "%s=%s must be r (relaxed) or s (strict)." % (tag, tags[tag]),
                ))

    # fo=
    if "fo" in tags:
        values = [v.strip().lower() for v in tags["fo"].split(":") if v.strip()]
        bad = [v for v in values if v not in ("0", "1", "d", "s")]
        if bad or not values:
            findings.append(finding(
                ERROR, "dmarc.bad-fo",
                "fo=%s must be a colon-separated list from 0, 1, d, s (for example fo=0:1:d)."
                % tags["fo"],
            ))

    # rf=
    if "rf" in tags:
        value = tags["rf"].strip().lower()
        if value != "afrf":
            findings.append(finding(
                WARNING, "dmarc.bad-rf",
                "rf=%s: afrf is the only report format receivers implement in practice." % tags["rf"],
            ))

    # ri=
    if "ri" in tags:
        raw = tags["ri"].strip()
        try:
            ri = int(raw)
            if ri <= 0:
                raise ValueError
        except ValueError:
            findings.append(finding(ERROR, "dmarc.bad-ri", "ri=%s must be a positive number of seconds." % raw))
        else:
            if ri < 3600:
                findings.append(finding(
                    WARNING, "dmarc.small-ri",
                    "ri=%d seconds asks for reports more often than once an hour; many "
                    "reporters ignore anything below 86400 (the default)." % ri,
                ))

    # unknown tags
    for key in tags:
        if key not in DMARC_KNOWN_TAGS:
            findings.append(finding(
                WARNING, "dmarc.unknown-tag",
                "Tag '%s' is not a DMARC tag this linter knows; receivers ignore unknown "
                "tags, so check it is not a typo of a real one." % key,
            ))

    return _result("dmarc", record, tags, findings)


# --------------------------------------------------------------------------
# SPF
# --------------------------------------------------------------------------

def _check_cidr(arg, version):
    """Validate an optional /nn suffix on a: or mx: arguments."""
    if "/" not in arg:
        return None
    cidr = arg.rsplit("/", 1)[1]
    limit = 32 if version == 4 else 128
    if not cidr.isdigit():
        return "CIDR length '%s' is not a number." % cidr
    if not 0 <= int(cidr) <= limit:
        return "CIDR length /%s is outside 0-/%d." % (cidr, limit)
    return None


def lint_spf(record):
    findings = []
    detail = {"lookup_mechanisms": [], "has_all": False, "all_qualifier": None, "has_redirect": False}

    if not record or not record.strip():
        findings.append(finding(ERROR, "spf.empty", "The record is empty."))
        return _result("spf", record, {}, findings, detail)

    tokens = record.split()
    if tokens[0].lower() != "v=spf1":
        findings.append(finding(
            ERROR, "spf.missing-version",
            "The record must start with v=spf1. '%s' is not that." % tokens[0],
        ))
        return _result("spf", record, {}, findings, detail)

    seen = {}
    for token in tokens[1:]:
        original = token
        qualifier = ""
        body = token
        if body[0] in "+-~?":
            qualifier = body[0]
            body = body[1:]
        if not body:
            findings.append(finding(ERROR, "spf.empty-mechanism", "'%s' is a qualifier with no mechanism." % original))
            continue

        if "=" in body:
            name, _, arg = body.partition("=")
        elif ":" in body:
            name, _, arg = body.partition(":")
        else:
            name, arg = body, ""
        name = name.lower()

        if name == "all":
            detail["has_all"] = True
            detail["all_qualifier"] = qualifier or "+"
            continue

        if name == "redirect":
            if qualifier:
                findings.append(finding(
                    ERROR, "spf.qualified-redirect",
                    "'%s': a qualifier on redirect= is not allowed." % original,
                ))
            if not arg:
                findings.append(finding(ERROR, "spf.redirect-no-domain", "redirect= needs a domain."))
            detail["has_redirect"] = True
            detail["lookup_mechanisms"].append(original)
            continue

        if name == "exp":
            if not arg:
                findings.append(finding(ERROR, "spf.exp-no-domain", "exp= needs a domain."))
            continue  # exp= does not count toward the lookup limit

        if name not in SPF_KNOWN_MECHS:
            findings.append(finding(
                ERROR, "spf.unknown-mechanism",
                "'%s' is not an SPF mechanism or modifier. A record with an unknown "
                "mechanism fails to parse, so it returns permerror and protects nothing."
                % original,
            ))
            continue

        if name in ("include", "exists") and not arg:
            findings.append(finding(ERROR, "spf.%s-no-domain" % name, "'%s' needs a domain." % original))
        if name in ("ip4", "ip6"):
            try:
                ipaddress.ip_network(arg, strict=False)
            except ValueError:
                findings.append(finding(
                    ERROR, "spf.bad-" + name,
                    "'%s' does not hold a valid %s network." % (original, "IPv4" if name == "ip4" else "IPv6"),
                ))
        if name in ("a", "mx"):
            problem = _check_cidr(arg, 4)
            if problem:
                findings.append(finding(WARNING, "spf.bad-cidr", "'%s': %s" % (original, problem)))
        if name == "ptr":
            findings.append(finding(
                WARNING, "spf.ptr",
                "ptr is deprecated (RFC 7208 section 5.5), slow for receivers and counted "
                "against the lookup limit. Drop it and list the senders instead.",
            ))

        if name in SPF_LOOKUP_MECHS:
            detail["lookup_mechanisms"].append(original)

        key = (name, arg.lower())
        if key in seen:
            findings.append(finding(
                WARNING, "spf.duplicate-mechanism",
                "'%s' repeats '%s'. The second one can never match, and both count toward "
                "the lookup limit." % (original, seen[key]),
            ))
        else:
            seen[key] = original

    lookups = detail["lookup_mechanisms"]
    count = len(lookups)
    if count > 10:
        findings.append(finding(
            ERROR, "spf.too-many-lookups",
            "%d mechanisms that cost a DNS lookup (include, a, mx, ptr, exists, redirect): "
            "%s. RFC 7208 caps this at 10; above that the record returns permerror and "
            "your mail fails SPF." % (count, ", ".join(lookups)),
        ))
    elif count >= 8:
        findings.append(finding(
            WARNING, "spf.lookup-headroom",
            "%d of the 10 allowed DNS-lookup mechanisms are used here (%s). Anything nested "
            "inside the include: domains adds to the receiver's own count, so you have "
            "little headroom left." % (count, ", ".join(lookups)),
        ))

    if detail["has_all"] and detail["has_redirect"]:
        findings.append(finding(
            WARNING, "spf.redirect-ignored",
            "The record has both all and redirect=. redirect= is only used when no "
            "mechanism matches, so it is dead code next to all.",
        ))
    if not detail["has_all"] and not detail["has_redirect"]:
        findings.append(finding(
            WARNING, "spf.no-all",
            "No all mechanism and no redirect=: mail that matches nothing returns Neutral, "
            "which most receivers treat as no policy. End the record with -all or ~all.",
        ))

    qualifier = detail["all_qualifier"]
    if qualifier in ("+", ""):
        findings.append(finding(
            ERROR, "spf.plus-all",
            "all with a + qualifier (bare 'all' counts as +all) lets any server on the "
            "internet send as this domain and pass SPF. Use -all or ~all.",
        ))
    elif qualifier == "?":
        findings.append(finding(
            WARNING, "spf.neutral-all",
            "?all returns Neutral for everything that does not match, which is the same as "
            "having no policy for those senders. Use ~all or -all.",
        ))
    elif qualifier == "~":
        findings.append(finding(
            NOTE, "spf.softfail-all",
            "~all is a soft fail: receivers are told to mark, not reject. Fine while you "
            "are still finding legitimate senders.",
        ))
    elif qualifier == "-":
        findings.append(finding(NOTE, "spf.hardfail-all", "-all rejects anything that does not match. Good once the sender list is complete."))

    return _result("spf", record, {}, findings, detail)


# --------------------------------------------------------------------------
# shared
# --------------------------------------------------------------------------

def _result(kind, record, tags, findings, detail=None):
    counts = {ERROR: 0, WARNING: 0, NOTE: 0}
    for item in findings:
        counts[item["severity"]] += 1
    result = {
        "kind": kind,
        "record": record,
        "tags": tags,
        "findings": findings,
        "counts": counts,
    }
    if detail is not None:
        result["detail"] = detail
    return result


def detect_kind(record):
    head = record.strip().split()[0].lower() if record.strip() else ""
    if head == "v=spf1":
        return "spf"
    return "dmarc"


def lint(record, kind=None):
    kind = (kind or detect_kind(record)).lower()
    if kind == "dmarc":
        return lint_dmarc(record)
    if kind == "spf":
        return lint_spf(record)
    raise ValueError("unknown record type: %s (use dmarc or spf)" % kind)


def format_text(result):
    lines = []
    lines.append("%s record: %s" % (result["kind"].upper(), result["record"]))
    for item in result["findings"]:
        lines.append("  %-7s %-26s %s" % (item["severity"].upper(), item["code"], item["message"]))
    counts = result["counts"]
    lines.append(
        "  %d error(s), %d warning(s), %d note(s)"
        % (counts[ERROR], counts[WARNING], counts[NOTE])
    )
    return "\n".join(lines)


def read_records_file(path):
    records = []
    with open(path, "r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            kind = None
            lowered = line.lower()
            if lowered.startswith("dmarc "):
                kind, line = "dmarc", line[6:].strip()
            elif lowered.startswith("spf "):
                kind, line = "spf", line[4:].strip()
            records.append((number, kind, line))
    return records


def main(argv):
    args = list(argv)
    as_json = False
    if "--json" in args:
        args.remove("--json")
        as_json = True

    if len(args) < 2:
        sys.stderr.write(__doc__)
        return 2

    mode = args[0].lower()
    results = []
    if mode in ("dmarc", "spf"):
        if len(args) < 2:
            sys.stderr.write("Missing the record text.\n")
            return 2
        results.append(lint(args[1], mode))
    elif mode == "file":
        try:
            records = read_records_file(args[1])
        except OSError as exc:
            sys.stderr.write("Cannot read %s: %s\n" % (args[1], exc))
            return 2
        if not records:
            sys.stderr.write("No records found in %s\n" % args[1])
            return 2
        for _number, kind, text in records:
            try:
                results.append(lint(text, kind))
            except ValueError as exc:
                sys.stderr.write("%s\n" % exc)
                return 2
    else:
        sys.stderr.write("Unknown mode '%s'. Use dmarc, spf or file.\n" % mode)
        return 2

    if as_json:
        print(json.dumps({"results": results}, indent=2))
    else:
        for index, result in enumerate(results):
            if index:
                print()
            print(format_text(result))

    return 1 if any(r["counts"][ERROR] for r in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
