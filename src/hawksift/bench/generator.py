"""Deterministic generator of synthetic logs with ground-truth labels.

The same seed produces exactly the same files, so the dataset works as a regression test
in CI. It only uses documentation ranges (RFC 5737 and RFC 3849): nothing generated
points at a real machine.

Scenario names and ``tipo`` values are part of the label format (``labels.jsonl``,
``bench/baseline.json``) and stay in Spanish until the planned contract migration.
"""

from __future__ import annotations

import ipaddress
import json
import random
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

Source = Literal["auth", "access"]

GENERATOR_VERSION = 1
DEFAULT_START = datetime(2026, 1, 5, 0, 0, tzinfo=timezone.utc)
HOSTNAME = "srv01"

_IPV4_RANGES = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
_IPV6_RANGE = "2001:db8::/32"
_IPV6_SHARE = 0.15

LEGIT_USERS = ("juan", "maria", "deploy", "backup", "carlos", "lucia")
ATTACK_USERS = (
    "root",
    "admin",
    "test",
    "user",
    "oracle",
    "postgres",
    "ubuntu",
    "git",
    "ftpuser",
    "pi",
    "guest",
    "support",
)
SITE_PAGES = (
    "/",
    "/index.html",
    "/blog/",
    "/blog/primer-post",
    "/blog/segundo-post",
    "/contacto",
    "/assets/app.css",
    "/assets/app.js",
    "/img/logo.png",
)
SCAN_PATHS = (
    "/wp-admin/",
    "/wp-login.php",
    "/.env",
    "/.git/config",
    "/phpmyadmin/",
    "/admin/",
    "/config.php",
    "/backup.zip",
    "/server-status",
    "/cgi-bin/luci",
    "/actuator/health",
    "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
    "/.aws/credentials",
    "/xmlrpc.php",
)
BROWSER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
)
SCANNER_AGENTS = (
    "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
    "Mozilla/5.0 zgrab/0.x",
    "python-requests/2.32.3",
    "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
)


@dataclass(frozen=True, order=True)
class LogEvent:
    """A log line with its timestamp and the file it belongs to."""

    timestamp: datetime
    source: Source
    line: str


@dataclass(frozen=True)
class Label:
    """Ground truth of an IP: which scenario it belongs to and whether it is malicious."""

    ip: str
    scenario: str
    malicious: bool
    tipo: str | None = None


@dataclass
class Dataset:
    """Generated dataset: time-ordered events and one label per IP."""

    seed: int
    start: datetime
    duration: timedelta
    events: list[LogEvent] = field(default_factory=list)
    labels: list[Label] = field(default_factory=list)

    def lines(self, source: Source) -> list[str]:
        return [event.line for event in self.events if event.source == source]


class IPPool:
    """Hands out unique, deterministic IPs from the documentation ranges."""

    def __init__(self, rng: random.Random) -> None:
        self._rng = rng
        self._used: set[str] = set()
        self._v4 = [
            str(host) for network in _IPV4_RANGES for host in ipaddress.ip_network(network).hosts()
        ]
        rng.shuffle(self._v4)
        self._v6_network = ipaddress.IPv6Network(_IPV6_RANGE)

    def take(self) -> str:
        if self._rng.random() < _IPV6_SHARE or not self._v4:
            return self._take_v6()
        ip = self._v4.pop()
        self._used.add(ip)
        return ip

    def _take_v6(self) -> str:
        while True:
            offset = self._rng.randrange(1, 2**64)
            ip = str(self._v6_network[offset])
            if ip not in self._used:
                self._used.add(ip)
                return ip


@dataclass
class _Context:
    rng: random.Random
    pool: IPPool
    start: datetime
    duration: timedelta

    def instant(self, earliest: float = 0.0, latest: float = 1.0) -> datetime:
        """Random instant between two fractions of the total duration."""
        fraction = self.rng.uniform(earliest, latest)
        return self.start + timedelta(seconds=int(self.duration.total_seconds() * fraction))

    @property
    def end(self) -> datetime:
        return self.start + self.duration


# --- Line formats ------------------------------------------------------------------


# Fixed abbreviations: ``%b`` depends on the locale and the syslog format doesn't.
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _syslog_prefix(rng: random.Random, when: datetime) -> str:
    pid = rng.randrange(1000, 65000)
    return f"{_MONTHS[when.month - 1]} {when.day:>2} {when:%H:%M:%S} {HOSTNAME} sshd[{pid}]:"


def _port(rng: random.Random) -> int:
    return rng.randrange(32768, 61000)


def ssh_failed(rng: random.Random, when: datetime, ip: str, user: str, *, known: bool) -> str:
    invalid = "" if known else "invalid user "
    return (
        f"{_syslog_prefix(rng, when)} Failed password for {invalid}{user} "
        f"from {ip} port {_port(rng)} ssh2"
    )


def ssh_invalid_user(rng: random.Random, when: datetime, ip: str, user: str) -> str:
    return f"{_syslog_prefix(rng, when)} Invalid user {user} from {ip} port {_port(rng)}"


def ssh_accepted(rng: random.Random, when: datetime, ip: str, user: str, method: str) -> str:
    return (
        f"{_syslog_prefix(rng, when)} Accepted {method} for {user} from {ip} port {_port(rng)} ssh2"
    )


def access_line(
    rng: random.Random, when: datetime, ip: str, path: str, status: int, agent: str
) -> str:
    size = rng.randrange(150, 48000) if status == 200 else rng.randrange(150, 600)
    method = "POST" if path.endswith(("login.php", "xmlrpc.php")) else "GET"
    stamp = f"{when:%d}/{_MONTHS[when.month - 1]}/{when:%Y:%H:%M:%S} +0000"
    return f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"'


# --- Scenarios -----------------------------------------------------------------------

Emit = Callable[[datetime, Source, str], None]


def scenario_normal_ssh(ctx: _Context, emit: Emit) -> list[Label]:
    """Administrators who log in without failures or with a single wrong password."""
    labels = []
    for user in LEGIT_USERS:
        ip = ctx.pool.take()
        for _ in range(ctx.rng.randint(2, 6)):
            when = ctx.instant(0.0, 0.98)
            if ctx.rng.random() < 0.25:
                emit(when, "auth", ssh_failed(ctx.rng, when, ip, user, known=True))
                when += timedelta(seconds=ctx.rng.randint(4, 20))
            method = ctx.rng.choice(("publickey", "password"))
            emit(when, "auth", ssh_accepted(ctx.rng, when, ip, user, method))
        labels.append(Label(ip, "normal_ssh", malicious=False))
    return labels


def scenario_usuario_despistado(ctx: _Context, emit: Emit) -> list[Label]:
    """Legitimate users who fail 3-5 times in a row before getting it right.

    It is the classic false-positive trap: by volume it looks like brute force, but it is
    always the same existing user and it ends in a successful login.
    """
    labels = []
    for user in ctx.rng.sample(LEGIT_USERS, 2):
        ip = ctx.pool.take()
        when = ctx.instant(0.05, 0.9)
        for _ in range(ctx.rng.randint(3, 5)):
            emit(when, "auth", ssh_failed(ctx.rng, when, ip, user, known=True))
            when += timedelta(seconds=ctx.rng.randint(3, 12))
        emit(when, "auth", ssh_accepted(ctx.rng, when, ip, user, "password"))
        labels.append(Label(ip, "usuario_despistado", malicious=False))
    return labels


def scenario_normal_web(ctx: _Context, emit: Emit) -> list[Label]:
    """Visitors browsing the site; some request a resource that does not exist."""
    labels = []
    for _ in range(25):
        ip = ctx.pool.take()
        agent = ctx.rng.choice(BROWSER_AGENTS)
        for _ in range(ctx.rng.randint(1, 3)):
            when = ctx.instant(0.0, 0.97)
            for _ in range(ctx.rng.randint(2, 8)):
                emit(
                    when,
                    "access",
                    access_line(ctx.rng, when, ip, ctx.rng.choice(SITE_PAGES), 200, agent),
                )
                if ctx.rng.random() < 0.1:
                    missing = ctx.rng.choice(("/favicon.ico", "/apple-touch-icon.png"))
                    emit(when, "access", access_line(ctx.rng, when, ip, missing, 404, agent))
                when += timedelta(seconds=ctx.rng.randint(2, 40))
        labels.append(Label(ip, "normal_web", malicious=False))
    return labels


def scenario_enlace_roto(ctx: _Context, emit: Emit) -> list[Label]:
    """A legitimate visitor who hits broken links several times within a minute."""
    ip = ctx.pool.take()
    agent = ctx.rng.choice(BROWSER_AGENTS)
    when = ctx.instant(0.1, 0.9)
    for index in range(ctx.rng.randint(3, 5)):
        path = f"/blog/post-antiguo-{index + 1}"
        emit(when, "access", access_line(ctx.rng, when, ip, path, 404, agent))
        when += timedelta(seconds=ctx.rng.randint(3, 10))
    emit(when, "access", access_line(ctx.rng, when, ip, "/blog/", 200, agent))
    return [Label(ip, "enlace_roto", malicious=False)]


def scenario_fuerza_bruta_rapida(ctx: _Context, emit: Emit) -> list[Label]:
    """Dozens of SSH attempts within a couple of minutes from a single IP."""
    labels = []
    for _ in range(2):
        ip = ctx.pool.take()
        when = ctx.instant(0.05, 0.9)
        for _ in range(ctx.rng.randint(30, 80)):
            user = ctx.rng.choice(ATTACK_USERS)
            if ctx.rng.random() < 0.3:
                emit(when, "auth", ssh_invalid_user(ctx.rng, when, ip, user))
            emit(when, "auth", ssh_failed(ctx.rng, when, ip, user, known=user == "root"))
            when += timedelta(seconds=ctx.rng.randint(1, 4))
        labels.append(Label(ip, "fuerza_bruta_rapida", malicious=True, tipo="Fuerza Bruta SSH"))
    return labels


def scenario_fuerza_bruta_lenta(ctx: _Context, emit: Emit) -> list[Label]:
    """One attempt every 2-10 minutes for the whole capture: invisible to the window."""
    labels = []
    for _ in range(2):
        ip = ctx.pool.take()
        when = ctx.instant(0.0, 0.05)
        while when < ctx.end:
            user = ctx.rng.choice(ATTACK_USERS)
            emit(when, "auth", ssh_failed(ctx.rng, when, ip, user, known=user == "root"))
            when += timedelta(seconds=ctx.rng.randint(120, 600))
        labels.append(Label(ip, "fuerza_bruta_lenta", malicious=True, tipo="Fuerza Bruta SSH"))
    return labels


def scenario_ataque_distribuido(ctx: _Context, emit: Emit) -> list[Label]:
    """Many IPs with 1-2 attempts each against the same list of users."""
    labels = []
    targets = ctx.rng.sample(ATTACK_USERS, 4)
    for _ in range(40):
        ip = ctx.pool.take()
        for _ in range(ctx.rng.randint(1, 2)):
            when = ctx.instant(0.0, 0.99)
            user = ctx.rng.choice(targets)
            emit(when, "auth", ssh_failed(ctx.rng, when, ip, user, known=user == "root"))
        labels.append(Label(ip, "ataque_distribuido", malicious=True, tipo="Fuerza Bruta SSH"))
    return labels


def scenario_escaneo_web(ctx: _Context, emit: Emit) -> list[Label]:
    """Bursts of requests to sensitive paths with a scanner user agent."""
    labels = []
    for _ in range(2):
        ip = ctx.pool.take()
        agent = ctx.rng.choice(SCANNER_AGENTS)
        when = ctx.instant(0.05, 0.9)
        for _ in range(ctx.rng.randint(40, 100)):
            path = ctx.rng.choice(SCAN_PATHS)
            status = 403 if path in ("/server-status", "/.git/config") else 404
            emit(when, "access", access_line(ctx.rng, when, ip, path, status, agent))
            when += timedelta(milliseconds=ctx.rng.randint(200, 2500))
        labels.append(Label(ip, "escaneo_web", malicious=True, tipo="Web Scanner / Probing"))
    return labels


SCENARIOS: dict[str, Callable[[_Context, Emit], list[Label]]] = {
    "normal_ssh": scenario_normal_ssh,
    "usuario_despistado": scenario_usuario_despistado,
    "normal_web": scenario_normal_web,
    "enlace_roto": scenario_enlace_roto,
    "fuerza_bruta_rapida": scenario_fuerza_bruta_rapida,
    "fuerza_bruta_lenta": scenario_fuerza_bruta_lenta,
    "ataque_distribuido": scenario_ataque_distribuido,
    "escaneo_web": scenario_escaneo_web,
}


def generate_dataset(
    seed: int = 42,
    hours: float = 6.0,
    start: datetime = DEFAULT_START,
    scenarios: Iterable[str] | None = None,
) -> Dataset:
    """Generates a reproducible dataset with the given scenarios (all by default)."""
    if hours <= 0:
        raise ValueError("hours must be positive")
    names = list(scenarios) if scenarios is not None else list(SCENARIOS)
    unknown = [name for name in names if name not in SCENARIOS]
    if unknown:
        raise ValueError(f"Unknown scenarios: {', '.join(unknown)}")

    rng = random.Random(seed)
    duration = timedelta(hours=hours)
    ctx = _Context(rng=rng, pool=IPPool(rng), start=start, duration=duration)
    dataset = Dataset(seed=seed, start=start, duration=duration)

    def emit(when: datetime, source: Source, line: str) -> None:
        # Logs only keep seconds: that way the in-memory dataset and the one read from
        # disk replay the same.
        if when < ctx.end:
            dataset.events.append(LogEvent(when.replace(microsecond=0), source, line))

    for name in names:
        dataset.labels.extend(SCENARIOS[name](ctx, emit))
    dataset.events.sort()
    dataset.labels.sort(key=lambda label: (label.scenario, label.ip))
    return dataset


def write_dataset(dataset: Dataset, out_dir: str | Path) -> dict[str, Path]:
    """Writes ``auth.log``, ``access.log``, ``labels.jsonl`` and ``meta.json``."""
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    paths = {
        "auth": directory / "auth.log",
        "access": directory / "access.log",
        "labels": directory / "labels.jsonl",
        "meta": directory / "meta.json",
    }
    sources: tuple[Source, ...] = ("auth", "access")
    for source in sources:
        lines = dataset.lines(source)
        paths[source].write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    paths["labels"].write_text(
        "".join(json.dumps(asdict(label), ensure_ascii=False) + "\n" for label in dataset.labels),
        encoding="utf-8",
    )
    meta = {
        "generator_version": GENERATOR_VERSION,
        "seed": dataset.seed,
        "start": dataset.start.isoformat(),
        "hours": dataset.duration.total_seconds() / 3600,
        "scenarios": dict(sorted(Counter(label.scenario for label in dataset.labels).items())),
    }
    paths["meta"].write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", "utf-8")
    return paths
