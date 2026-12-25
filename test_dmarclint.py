#!/usr/bin/env python3
"""Tests for dmarclint. Run with: python3 -m unittest test_dmarclint"""

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import dmarclint  # noqa: E402


def codes(result):
    return [f["code"] for f in result["findings"]]


def severities(result):
    return {f["code"]: f["severity"] for f in result["findings"]}


GOOD_DMARC = (
    "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com; "
    "ruf=mailto:dmarc@example.com; adkim=s; aspf=s; fo=1; pct=100; ri=86400"
)


class DmarcTests(unittest.TestCase):
    def test_clean_record_has_no_errors(self):
        result = dmarclint.lint_dmarc(GOOD_DMARC)
        self.assertEqual(result["counts"]["error"], 0, result["findings"])
        self.assertEqual(result["tags"]["p"], "reject")

    def test_p_none_is_a_warning_not_an_error(self):
        result = dmarclint.lint_dmarc("v=DMARC1; p=none; rua=mailto:d@example.com")
        self.assertIn("dmarc.p-none", codes(result))
        self.assertEqual(severities(result)["dmarc.p-none"], dmarclint.WARNING)
        self.assertEqual(result["counts"]["error"], 0)

    def test_missing_policy_is_an_error(self):
        result = dmarclint.lint_dmarc("v=DMARC1; rua=mailto:d@example.com")
        self.assertIn("dmarc.missing-p", codes(result))

    def test_invalid_policy_is_an_error(self):
        result = dmarclint.lint_dmarc("v=DMARC1; p=block; rua=mailto:d@example.com")
        self.assertIn("dmarc.bad-p", codes(result))

    def test_version_must_come_first(self):
        result = dmarclint.lint_dmarc("p=reject; v=DMARC1; rua=mailto:d@example.com")
        self.assertIn("dmarc.v-not-first", codes(result))

    def test_wrong_version_is_an_error(self):
        result = dmarclint.lint_dmarc("v=DMARC2; p=reject; rua=mailto:d@example.com")
        self.assertIn("dmarc.bad-v", codes(result))

    def test_missing_rua_warns_about_blind_spot(self):
        result = dmarclint.lint_dmarc("v=DMARC1; p=reject")
        self.assertIn("dmarc.missing-rua", codes(result))

    def test_partial_pct_warns(self):
        result = dmarclint.lint_dmarc("v=DMARC1; p=reject; pct=25; rua=mailto:d@example.com")
        self.assertIn("dmarc.partial-pct", codes(result))

    def test_pct_out_of_range_is_an_error(self):
        result = dmarclint.lint_dmarc("v=DMARC1; p=reject; pct=150; rua=mailto:d@example.com")
        self.assertIn("dmarc.bad-pct", codes(result))

    def test_duplicate_tag_is_an_error(self):
        result = dmarclint.lint_dmarc("v=DMARC1; p=reject; p=none; rua=mailto:d@example.com")
        self.assertIn("dmarc.duplicate-tag", codes(result))

    def test_bad_alignment_is_an_error(self):
        result = dmarclint.lint_dmarc("v=DMARC1; p=reject; adkim=x; rua=mailto:d@example.com")
        self.assertIn("dmarc.bad-adkim", codes(result))

    def test_weaker_subdomain_policy_warns(self):
        result = dmarclint.lint_dmarc("v=DMARC1; p=reject; sp=none; rua=mailto:d@example.com")
        self.assertIn("dmarc.weak-sp", codes(result))

    def test_unknown_tag_warns(self):
        result = dmarclint.lint_dmarc("v=DMARC1; p=reject; rua=mailto:d@example.com; ruaa=x")
        self.assertIn("dmarc.unknown-tag", codes(result))

    def test_non_mailto_report_uri_warns(self):
        result = dmarclint.lint_dmarc("v=DMARC1; p=reject; rua=https://example.com/r")
        self.assertIn("dmarc.non-mailto-rua", codes(result))

    def test_malformed_chunk_is_an_error(self):
        result = dmarclint.lint_dmarc("v=DMARC1; p=reject; rua=mailto:d@example.com; reject")
        self.assertIn("dmarc.malformed-tag", codes(result))

    def test_empty_record_is_an_error(self):
        result = dmarclint.lint_dmarc("   ")
        self.assertIn("dmarc.empty", codes(result))


class SpfTests(unittest.TestCase):
    def test_clean_record_has_no_errors(self):
        result = dmarclint.lint_spf("v=spf1 include:_spf.example.com ip4:192.0.2.0/24 -all")
        self.assertEqual(result["counts"]["error"], 0, result["findings"])
        self.assertEqual(result["detail"]["all_qualifier"], "-")
        self.assertEqual(len(result["detail"]["lookup_mechanisms"]), 1)

    def test_too_many_lookups_is_an_error(self):
        record = "v=spf1 " + " ".join("include:s%d.example.com" % i for i in range(11)) + " -all"
        result = dmarclint.lint_spf(record)
        self.assertIn("spf.too-many-lookups", codes(result))

    def test_eight_lookups_warns_about_headroom(self):
        record = "v=spf1 " + " ".join("include:s%d.example.com" % i for i in range(8)) + " -all"
        result = dmarclint.lint_spf(record)
        self.assertIn("spf.lookup-headroom", codes(result))
        self.assertNotIn("spf.too-many-lookups", codes(result))

    def test_plus_all_is_an_error(self):
        for record in ("v=spf1 include:_spf.example.com +all", "v=spf1 include:_spf.example.com all"):
            result = dmarclint.lint_spf(record)
            self.assertIn("spf.plus-all", codes(result), record)

    def test_missing_all_warns(self):
        result = dmarclint.lint_spf("v=spf1 include:_spf.example.com")
        self.assertIn("spf.no-all", codes(result))

    def test_ptr_warns(self):
        result = dmarclint.lint_spf("v=spf1 ptr -all")
        self.assertIn("spf.ptr", codes(result))

    def test_bad_ip4_is_an_error(self):
        result = dmarclint.lint_spf("v=spf1 ip4:192.0.2.300 -all")
        self.assertIn("spf.bad-ip4", codes(result))

    def test_bad_ip4_cidr_is_an_error(self):
        result = dmarclint.lint_spf("v=spf1 ip4:192.0.2.0/33 -all")
        self.assertIn("spf.bad-ip4", codes(result))

    def test_unknown_mechanism_is_an_error(self):
        result = dmarclint.lint_spf("v=spf1 includes:example.com -all")
        self.assertIn("spf.unknown-mechanism", codes(result))

    def test_duplicate_mechanism_warns(self):
        result = dmarclint.lint_spf("v=spf1 include:_spf.example.com include:_spf.example.com -all")
        self.assertIn("spf.duplicate-mechanism", codes(result))

    def test_exp_is_not_counted_as_a_lookup(self):
        record = "v=spf1 " + " ".join("include:s%d.example.com" % i for i in range(10)) + \
                 " exp=explain.example.com -all"
        result = dmarclint.lint_spf(record)
        self.assertEqual(len(result["detail"]["lookup_mechanisms"]), 10)
        self.assertNotIn("spf.too-many-lookups", codes(result))

    def test_redirect_counts_and_replaces_all(self):
        result = dmarclint.lint_spf("v=spf1 include:_spf.example.com redirect=_spf2.example.com")
        self.assertEqual(len(result["detail"]["lookup_mechanisms"]), 2)
        self.assertNotIn("spf.no-all", codes(result))

    def test_redirect_with_all_warns(self):
        result = dmarclint.lint_spf("v=spf1 include:_spf.example.com -all redirect=_spf2.example.com")
        self.assertIn("spf.redirect-ignored", codes(result))

    def test_missing_version_is_an_error(self):
        result = dmarclint.lint_spf("include:_spf.example.com -all")
        self.assertIn("spf.missing-version", codes(result))

    def test_softfail_is_only_a_note(self):
        result = dmarclint.lint_spf("v=spf1 include:_spf.example.com ~all")
        self.assertEqual(severities(result)["spf.softfail-all"], dmarclint.NOTE)


class CliTests(unittest.TestCase):
    def test_detect_kind(self):
        self.assertEqual(dmarclint.detect_kind("v=spf1 -all"), "spf")
        self.assertEqual(dmarclint.detect_kind("v=DMARC1; p=none"), "dmarc")

    def test_exit_code_one_on_error(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = dmarclint.main(["dmarc", "v=DMARC1; p=block"])
        self.assertEqual(code, 1)
        self.assertIn("ERROR", buffer.getvalue())

    def test_exit_code_zero_on_clean_record(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = dmarclint.main(["spf", "v=spf1 include:_spf.example.com -all"])
        self.assertEqual(code, 0)

    def test_json_output_parses(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = dmarclint.main(["dmarc", "v=DMARC1; p=none", "--json"])
        payload = json.loads(buffer.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(payload["results"][0]["kind"], "dmarc")
        self.assertIn("counts", payload["results"][0])

    def test_unknown_mode_exits_two(self):
        code = dmarclint.main(["bogus", "v=DMARC1"])
        self.assertEqual(code, 2)

    def test_file_mode_reads_examples(self):
        path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "sample-records.txt",
        )
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = dmarclint.main(["file", path])
        self.assertIn(code, (0, 1))
        self.assertIn("DMARC record", buffer.getvalue())
        self.assertIn("SPF record", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
