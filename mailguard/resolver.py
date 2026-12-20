"""DNS over HTTPS. No DNS library and no dependency: just JSON over HTTPS to a public resolver."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from . import __version__

USER_AGENT = f"mailguard/{__version__} (+https://github.com/njuj/mailguard)"
DEFAULT_ENDPOINT = "https://dns.google/resolve"
TYPES = {"A": 1, "AAAA": 28, "TXT": 16, "MX": 15, "CNAME": 5}
# RFC 1035 response codes we care about.
NXDOMAIN = 3
RCODES = {1: "FORMERR", 2: "SERVFAIL", 4: "NOTIMP", 5: "REFUSED"}
# a DNS message is at most 64 KiB; its JSON form, escapes included, stays well under this
ANSWER_LIMIT = 1 << 20


class DNSError(RuntimeError):
    pass


def unquote_txt(data: str) -> str:
    """Join a possibly multi-string TXT record: '"v=spf1 a" " -all"' -> 'v=spf1 a -all'."""
    parts, i, n = [], 0, len(data)
    while i < n:
        if data[i] == '"':
            j = i + 1
            buf = []
            while j < n and data[j] != '"':
                if data[j] == "\\" and j + 1 < n:
                    j += 1
                buf.append(data[j])
                j += 1
            parts.append("".join(buf))
            i = j + 1
        else:
            i += 1
    return "".join(parts) if parts else data


class Resolver:
    def __init__(self, timeout: float = 10, endpoint: str = DEFAULT_ENDPOINT):
        self.timeout = timeout
        self.endpoint = endpoint
        self._cache: dict[tuple[str, str], list[str]] = {}

    def query(self, name: str, rrtype: str) -> list[str]:
        """Record data strings for name/type. [] for NXDOMAIN or no records; raises DNSError on failure."""
        key = (name.rstrip(".").lower(), rrtype)
        if key in self._cache:
            return self._cache[key]
        try:
            url = f"{self.endpoint}?{urllib.parse.urlencode({'name': name, 'type': rrtype})}"
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/dns-json"})
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read(ANSWER_LIMIT + 1)
            if len(body) > ANSWER_LIMIT:
                raise ValueError(f"answer larger than {ANSWER_LIMIT >> 20} MiB")
            doc = json.loads(body)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, RecursionError) as e:
            raise DNSError(f"{name} {rrtype}: {getattr(e, 'reason', e)}") from None
        status = doc.get("Status", 0) if isinstance(doc, dict) else None
        if not isinstance(status, int) or not isinstance(doc.get("Answer", []), list):
            raise DNSError(f"{name} {rrtype}: malformed answer from {self.endpoint}")
        if status == NXDOMAIN:
            return self._cache.setdefault(key, [])
        if status != 0:     # SERVFAIL and friends say nothing about whether the record exists
            raise DNSError(f"{name} {rrtype}: {RCODES.get(status, f'rcode {status}')}")
        answers = [a for a in doc.get("Answer", [])
                   if isinstance(a, dict) and a.get("type") == TYPES[rrtype] and isinstance(a.get("data"), str)]
        if rrtype == "TXT":
            out = [unquote_txt(a["data"]) for a in answers]
        elif rrtype == "MX":
            out = [a["data"].split(None, 1)[-1].rstrip(".") for a in answers]  # "10 mx.example.com." -> host
        else:
            out = [a["data"].rstrip(".") for a in answers]
        return self._cache.setdefault(key, out)
