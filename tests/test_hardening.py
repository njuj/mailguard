"""Hostile DNS answers, records and policy hosts. Every answer is synthetic; nothing here touches the network."""

import base64
import email.message
import http.client
import io
import pathlib
import threading
import time
import tracemalloc
import unittest
from unittest import mock

from mailguard import cli, scanner
from mailguard.checks import dkim_key_bits, run_checks
from mailguard.fix import render as render_fix
from mailguard.model import Snapshot
from mailguard.resolver import DNSError, Resolver
from mailguard.spf import evaluate_spf, expand
from test_mailguard import FakeResolver, txt


class Answer(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def zone_lines(text: str) -> list[tuple[str, str]]:
    """(owner, joined TXT value) for each record line; raises ValueError where a master-file parser would."""
    records = []
    for line in text.splitlines():
        if line.startswith(";"):
            continue
        fields, i = [], 0
        while i < len(line):
            if line[i] == " ":
                i += 1
            elif line[i] in '();':
                raise ValueError(f"{line[i]!r} outside quotes: {line!r}")
            elif line[i] == '"':
                data, i = bytearray(), i + 1
                while line[i] != '"':           # IndexError on an unclosed quote
                    if line[i] == "\\":
                        data.append(int(line[i + 1:i + 4]))
                        i += 4
                    else:
                        data += line[i].encode()
                        i += 1
                if len(data) > 255:
                    raise ValueError(f"{len(data)}-byte character-string")
                fields.append(bytes(data))
                i += 1
            else:
                start = i
                while i < len(line) and line[i] not in ' "();':
                    i += 1
                fields.append(line[start:i])
        owner, cls, rtype, *data = fields
        if rtype == "TXT":
            if not all(isinstance(d, bytes) for d in data):
                raise ValueError(f"bare word in TXT data: {line!r}")
            records.append((owner, b"".join(data).decode()))
    return records


class ResolverAnswerTest(unittest.TestCase):
    def query(self, body: bytes) -> list[str]:
        """TXT for example.com from an endpoint that answers `body`."""
        with mock.patch("mailguard.resolver.urllib.request.urlopen", lambda req, timeout=None: Answer(body)):
            return Resolver().query("example.com", "TXT")

    def test_oversized_answer_is_a_dns_error(self):
        with self.assertRaisesRegex(DNSError, "larger than"):
            self.query(b'{"Status":0,"Answer":[{"type":16,"data":"' + b"a" * (2 << 20) + b'"}]}')

    def test_malformed_answer_is_a_dns_error(self):
        for body in (b"[" * 100000, b"[]", b'{"Answer":"x"}', b'{"Status":[2]}'):
            with self.subTest(body=body[:20]), self.assertRaises(DNSError):
                self.query(body)

    def test_malformed_records_are_skipped(self):
        for body in (b'{"Answer":[{"type":16}]}', b'{"Answer":[{"type":16,"data":5}]}', b'{"Answer":[null]}'):
            with self.subTest(body=body):
                self.assertEqual(self.query(body), [])

    def test_unencodable_name_is_a_dns_error(self):
        with mock.patch("mailguard.resolver.urllib.request.urlopen", lambda req, timeout=None: Answer(b"{}")), \
                self.assertRaises(DNSError):
            Resolver().query("mx\ud800.example.net", "A")

    def test_servfail_is_not_an_empty_answer(self):
        with self.assertRaisesRegex(DNSError, "SERVFAIL"):
            self.query(b'{"Status":2}')
        self.assertEqual(self.query(b'{"Status":3}'), [])


class SPFBudgetTest(unittest.TestCase):
    def test_fan_out_stops_at_the_lookup_budget(self):
        zone = {**txt("l6.example.net", "v=spf1 -all")}
        for level in range(6):
            zone.update(txt(f"l{level}.example.net",
                            "v=spf1 " + " ".join([f"include:l{level + 1}.example.net"] * 3) + " -all"))
        r = FakeResolver(zone)
        spf = evaluate_spf("example.com", ["v=spf1 include:l0.example.net -all"], r)
        self.assertEqual(spf.lookups, 31)
        self.assertIn("more than 30", spf.permerror)
        check = {c.id: c for c in run_checks(Snapshot("example.com", spf_records=[spf.record], spf=spf))}
        self.assertIn("needs more than 30 DNS lookups", check["spf-lookups"].detail)

    def test_budget_still_reads_the_all_qualifier(self):
        record = "v=spf1 " + " ".join(f"a:h{i}.example.net" for i in range(3000)) + " -all"
        r = FakeResolver({})
        spf = evaluate_spf("example.com", [record], r)
        self.assertEqual((spf.lookups, spf.all_qualifier), (31, "-"))
        self.assertLess(len(r.calls), 100)

    def test_shared_addresses_are_held_once(self):
        zone = {}
        for m in range(30):
            zone[(f"m{m}.example.net", "MX")] = [f"h{m}-{h}.example.net" for h in range(10)]
            for h in range(10):
                zone[(f"h{m}-{h}.example.net", "A")] = [f"10.0.{i >> 8}.{i & 255}" for i in range(400)]
        record = "v=spf1 " + " ".join(f"mx:m{m}.example.net" for m in range(30)) + " -all"
        tracemalloc.start()
        try:
            spf = evaluate_spf("example.com", [record], FakeResolver(zone))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(spf.ipv4_addresses, 400)
        self.assertLess(peak, 16 << 20)


class MacroTest(unittest.TestCase):
    def test_huge_digit_transformer_means_all_parts(self):
        self.assertEqual(expand("%{d" + "9" * 5000 + "}", "a.example.com"), "a.example.com")
        self.assertEqual(expand("%{d2}", "a.example.com"), "example.com")
        self.assertIsNone(evaluate_spf("example.com", ["v=spf1 exists:%{d" + "9" * 5000 + "}.x.example.net -all"],
                                       FakeResolver({})).permerror)

    def test_long_expansion_drops_labels_from_the_left(self):
        name = expand("%{s}." * 40 + "spf.example.net", "example.com")
        full = "postmaster@example.com." * 40 + "spf.example.net"
        self.assertTrue(full.endswith("." + name))                 # whole labels only
        self.assertTrue(253 - len("postmaster@example.") < len(name) <= 253)


class DKIMKeyTest(unittest.TestCase):
    def test_nested_key_info_is_not_followed(self):
        def der(tag, body):
            n = len(body)
            size = bytes([n]) if n < 128 else bytes([0x82]) + n.to_bytes(2, "big")
            return bytes([tag]) + size + body

        key = der(0x30, der(0x02, b"\x01") + der(0x02, b"\x01"))
        for _ in range(3000):
            key = der(0x30, der(0x30, b"") + der(0x03, b"\x00" + key))
            if len(key) > 60000:
                break
        self.assertIsNone(dkim_key_bits("v=DKIM1; p=" + base64.b64encode(key).decode()))


class PolicyFetchTest(unittest.TestCase):
    def opener(self, body=b"", wait=None, error=None):
        class Response(Answer):
            headers = email.message.Message()
        Response.headers["Content-Type"] = "text/plain"

        class Opener:
            def open(self, req, timeout=None):
                if error:
                    raise error
                if wait:
                    wait.wait(3)
                return Response(body)
        return mock.patch("mailguard.scanner.urllib.request.build_opener", lambda *a: Opener())

    def test_policy_over_64_kb_is_refused(self):
        body = b"version: STSv1\nmode: enforce\n" + b"# pad\n" * 11000 + b"mx: mx.example.com\nmax_age: 604800\n"
        with self.opener(body):
            policy, error = scanner.fetch_policy("example.com")
        self.assertIsNone(policy)
        self.assertIn("64 KB", error)

    def test_broken_http_answer_is_reported(self):
        with self.opener(error=http.client.BadStatusLine("XYZ garbage")):
            policy, error = scanner.fetch_policy("example.com")
        self.assertIsNone(policy)
        self.assertIn("XYZ garbage", error)

    def test_timeout_covers_the_whole_fetch(self):
        stall = threading.Event()
        self.addCleanup(stall.set)
        start = time.monotonic()
        with self.opener(wait=stall):
            policy, error = scanner.fetch_policy("example.com", timeout=0.2)
        self.assertLess(time.monotonic() - start, 2)
        self.assertIsNone(policy)
        self.assertIn("within 0.2 s", error)


class OutputTest(unittest.TestCase):
    ZONE = {**txt("example.com", "v=spf1 -all"),
            **txt("_dmarc.example.com", "v=DMARC1; p=quarantine; pct=5\x1b[8m\u202e; rua=mailto:d@example.com"),
            **txt("_mta-sts.example.com", "v=STSv1; id=1"),
            ("example.com", "MX"): ["mx.example.com"]}
    POLICY = "version: STSv1\nmode: enforce\nmx: other\u202e\x1b]0;title\x07.example.com\nmax_age: 604800\n"

    def test_record_text_cannot_drive_the_terminal(self):
        r = FakeResolver(self.ZONE)
        with mock.patch("mailguard.cli.audit",
                        lambda d, res: scanner.audit(d, r, fetch=lambda d: (self.POLICY, None))):
            text = cli.render(cli.report("example.com", r), False, cli.ASCII)
        self.assertEqual([ch for ch in text if not ch.isprintable() and ch != "\n"], [])
        self.assertIn("\\u202e", text)

    def fix(self, spf, dmarc="v=DMARC1; p=none; rua=mailto:d@example.com"):
        zone = {**txt("example.com", spf), **txt("_dmarc.example.com", dmarc),
                ("example.com", "MX"): ["mx.example.com"]}
        return render_fix(scanner.gather("example.com", FakeResolver(zone), fetch=lambda d: (None, "x")),
                          today="20260101")

    def test_fix_quotes_and_parens_stay_inside_one_record(self):
        records = dict(zone_lines(self.fix('v=spf1 ip4:198.51.100.0/24 x"( ~all')))
        self.assertEqual(records["@"], 'v=spf1 ip4:198.51.100.0/24 x"( -all')
        records = dict(zone_lines(self.fix("v=spf1 ~all", 'v=DMARC1; p=none; rua=mailto:d@example.com; '
                                                          'ruf=mailto:a"b@example.com; fo=1\x1b')))
        self.assertEqual(records["_dmarc"], 'v=DMARC1; p=quarantine; rua=mailto:d@example.com; '
                                            'ruf=mailto:a"b@example.com; fo=1\x1b')

    def test_fix_survives_a_lone_surrogate(self):
        records = dict(zone_lines(self.fix("v=spf1 ip4:198.51.100.0/24 x\ud800 ~all")))
        self.assertEqual(records["@"], "v=spf1 ip4:198.51.100.0/24 x\\ud800 -all")

    def test_fix_splits_long_text_into_255_byte_strings(self):
        spf = "v=spf1 " + " ".join(f"ip4:198.51.100.{i}" for i in range(40)) + " ~all"
        out = self.fix(spf)
        self.assertEqual(dict(zone_lines(out))["@"], spf.replace("~all", "-all"))
        self.assertEqual(sum(line.count('" "') for line in out.splitlines() if line.startswith("@")), 2)

    def test_external_report_domain_is_escaped_in_the_owner_name(self):
        out = self.fix("v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:d@x(y.example.net")
        owners = [owner for owner, _ in zone_lines(out)]
        self.assertIn("example.com._report._dmarc.x\\040y.example.net.", owners)


class InputTest(unittest.TestCase):
    def test_domain_with_url_characters_is_refused(self):
        for bad in ("example.com@127.0.0.1", "example.com/x", "exa mple.com", "example.com\u202e"):
            with self.subTest(domain=bad), self.assertRaises(ValueError):
                scanner.gather(bad, FakeResolver({}))
        self.assertEqual(scanner.gather("Bücher.example.", FakeResolver({})).domain, "bücher.example")


class SourceTest(unittest.TestCase):
    def test_no_bidi_or_invisible_characters_in_source(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        for path in [*root.glob("mailguard/*.py"), *root.glob("tests/*.py"), *root.glob("scripts/*.py")]:
            text = path.read_text(encoding="utf-8")
            bad = [hex(ord(ch)) for ch in text if not ch.isprintable() and ch not in "\n\t"]
            self.assertEqual(bad, [], path.name)


if __name__ == "__main__":
    unittest.main()
