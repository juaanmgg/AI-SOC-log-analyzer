"""Collection of suspicious lines grouped by source IP."""

import re
from collections import defaultdict
from collections.abc import Iterable

from hawksift.services.whitelist import normalize_ip

# 403/404 only count as error text or as the status code that follows the request in
# an access log (``"GET /x HTTP/1.1" 404 196``); that way a 200 whose body is 404
# bytes long (``"GET / HTTP/1.1" 200 404``) is not collected.
WEB_ERROR_PATTERN = r'403 forbidden|404 not found|"\s(?:403|404)\s'

SUSPICIOUS_KEYWORDS = re.compile(
    rf"failed|invalid|error|unauthorized|denied|{WEB_ERROR_PATTERN}", re.IGNORECASE
)

_LEADING_PUNCTUATION = "(<\"'"
_TRAILING_PUNCTUATION = ".,;)>\"']"
_BRACKETED = re.compile(r"^\[(?P<address>[^\]]+)\](?::\d+)?$")
_IPV4_WITH_PORT = re.compile(r"^(?P<address>\d{1,3}(?:\.\d{1,3}){3}):\d+$")


def parse_ip_token(token: str) -> str | None:
    """Parses a token as an IP (IPv4/IPv6) and returns it in canonical form.

    Accepts ``key=value`` (e.g. ``rhost=``), brackets with or without a port,
    ``IPv4:port``, trailing punctuation and the ``::ffff:`` prefix of mapped IPv4.
    """
    value = token.rsplit("=", 1)[-1].lstrip(_LEADING_PUNCTUATION)
    stripped = value.rstrip(_TRAILING_PUNCTUATION)
    for candidate in (value, stripped, stripped.rstrip(":")):
        for pattern in (_BRACKETED, _IPV4_WITH_PORT):
            match = pattern.match(candidate)
            if match:
                candidate = match.group("address")
        address = normalize_ip(candidate)
        if address is not None:
            return str(address)
    return None


def _last_ip_after(tokens: list[str], marker: str) -> str | None:
    for index in range(len(tokens) - 2, -1, -1):
        if tokens[index].lower() == marker:
            ip = parse_ip_token(tokens[index + 1])
            if ip is not None:
                return ip
    return None


def _last_ip_before(tokens: list[str], marker: str) -> str | None:
    for index in range(len(tokens) - 1, 0, -1):
        if tokens[index].lower() == marker:
            ip = parse_ip_token(tokens[index - 1])
            if ip is not None:
                return ip
    return None


def extract_source_ip(line: str) -> str | None:
    """Extracts the source IP of a log line, validated with ``ipaddress``.

    Priority:
    1. The first field, if it is an IP (Apache/Nginx access logs).
    2. The IP after the *last* ``from`` (SSH). The last one is used because sshd
       writes the real IP at the end and what comes before (e.g. the user name) is
       controlled by the attacker.
    3. The IP right before the last ``port`` (``... user X 203.0.113.5 port 22``).
    4. The first token that is a valid IP.
    """
    tokens = line.split()
    if not tokens:
        return None
    first_field = parse_ip_token(tokens[0])
    if first_field is not None:
        return first_field
    anchored = _last_ip_after(tokens, "from") or _last_ip_before(tokens, "port")
    if anchored is not None:
        return anchored
    for token in tokens[1:]:
        ip = parse_ip_token(token)
        if ip is not None:
            return ip
    return None


def collect_suspicious_logs(lines: Iterable[str]) -> dict[str, list[str]]:
    """Groups by source IP the lines that contain suspicious keywords."""
    grouped: dict[str, list[str]] = defaultdict(list)
    for line in lines:
        if not SUSPICIOUS_KEYWORDS.search(line):
            continue
        ip = extract_source_ip(line)
        if ip is not None:
            grouped[ip].append(line.strip())
    return dict(grouped)
