"""Recolección de líneas sospechosas agrupadas por IP origen."""

import re
from collections import defaultdict
from collections.abc import Iterable

from hawksift.services.whitelist import normalize_ip

# 403/404 solo cuentan como texto de error o como código de estado que sigue a la
# petición en un access log (``"GET /x HTTP/1.1" 404 196``); así un 200 cuyo cuerpo
# mide 404 bytes (``"GET / HTTP/1.1" 200 404``) no se recolecta.
WEB_ERROR_PATTERN = r'403 forbidden|404 not found|"\s(?:403|404)\s'

SUSPICIOUS_KEYWORDS = re.compile(
    rf"failed|invalid|error|unauthorized|denied|{WEB_ERROR_PATTERN}", re.IGNORECASE
)

_LEADING_PUNCTUATION = "(<\"'"
_TRAILING_PUNCTUATION = ".,;)>\"']"
_BRACKETED = re.compile(r"^\[(?P<address>[^\]]+)\](?::\d+)?$")
_IPV4_WITH_PORT = re.compile(r"^(?P<address>\d{1,3}(?:\.\d{1,3}){3}):\d+$")


def parse_ip_token(token: str) -> str | None:
    """Interpreta un token como IP (IPv4/IPv6) y la devuelve en forma canónica.

    Admite ``clave=valor`` (p. ej. ``rhost=``), corchetes con o sin puerto,
    ``IPv4:puerto``, puntuación final y el prefijo ``::ffff:`` de IPv4 mapeadas.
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
    """Extrae la IP origen de una línea de log, validada con ``ipaddress``.

    Prioridad:
    1. El primer campo, si es una IP (access logs de Apache/Nginx).
    2. La IP tras el *último* ``from`` (SSH). Se toma el último porque sshd escribe
       la IP real al final y lo anterior (p. ej. el nombre de usuario) lo controla
       el atacante.
    3. La IP justo antes del último ``port`` (``... user X 203.0.113.5 port 22``).
    4. El primer token que sea una IP válida.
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
    """Agrupa por IP origen las líneas que contienen palabras clave sospechosas."""
    grouped: dict[str, list[str]] = defaultdict(list)
    for line in lines:
        if not SUSPICIOUS_KEYWORDS.search(line):
            continue
        ip = extract_source_ip(line)
        if ip is not None:
            grouped[ip].append(line.strip())
    return dict(grouped)
