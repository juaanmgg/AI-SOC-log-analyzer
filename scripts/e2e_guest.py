"""E2E cases that run INSIDE the VM, as root (launched by scripts/e2e_vm.sh and
scripts/e2e_wsl.ps1).

Uses only the standard library. It modifies the VM's real UFW: do not run it on a
machine that is not disposable.
"""

from __future__ import annotations

import os
import re
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

TEST_IPS = (
    "203.0.113.10",
    "2001:db8::10",
    "203.0.113.50",
    "198.51.100.7",
    "203.0.113.60",
    "203.0.113.70",
    "10.0.0.1",
)
RULE_LINE = re.compile(r"^\[\s*(\d+)\]\s+(.*)$")
ANALYSIS_TIMEOUT = 60.0
ROLLBACK_TIMEOUT = 75.0

results: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> bool:
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}{f' — {detail}' if detail else ''}", flush=True)
    return ok


def run(*command: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=check, capture_output=True, text=True, shell=False)


def ufw_rules() -> list[tuple[int, str]]:
    rules = []
    for line in run("ufw", "status", "numbered").stdout.splitlines():
        match = RULE_LINE.match(line.strip())
        if match:
            rules.append((int(match.group(1)), match.group(2)))
    return rules


def rule_position(ip: str) -> int | None:
    for number, text in ufw_rules():
        if ip in text.split():
            return number
    return None


def first_rule_of_family(ip: str) -> bool:
    """The rule for ``ip`` comes before every rule of its family (v4 or v6)."""
    is_v6 = ":" in ip
    family = [text for _, text in ufw_rules() if ("(v6)" in text) == is_v6]
    return bool(family) and ip in family[0].split() and "DENY" in family[0]


def remove_rule(ip: str) -> None:
    run("ufw", "delete", "deny", "from", ip, "to", "any", check=False)


def wait_until(predicate: Callable[[], bool], timeout: float, interval: float = 1.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def check_environment() -> None:
    version = run("ufw", "--version").stdout.splitlines()[0]
    print(f"UFW: {version}", flush=True)
    defaults = Path("/etc/default/ufw").read_text(encoding="utf-8")
    record("IPV6=yes in /etc/default/ufw", re.search(r"^IPV6=yes$", defaults, re.M) is not None)
    status = run("ufw", "status").stdout
    record(
        "UFW active with OpenSSH allowed",
        "Status: active" in status and "OpenSSH" in status,
    )


def check_prepend(ip: str) -> None:
    remove_rule(ip)
    run("ufw", "prepend", "deny", "from", ip, "to", "any")
    position = rule_position(ip)
    first = first_rule_of_family(ip)
    run("ufw", "delete", "deny", "from", ip, "to", "any")
    removed = rule_position(ip) is None
    # `ufw status numbered` lists every IPv4 rule before the IPv6 ones, so a prepended v6
    # rule shows up after the v4 ones: require [1] for IPv4 and, for IPv6, that it is the
    # first v6 rule (ahead of OpenSSH (v6)).
    in_front = position == 1 if ":" not in ip else first
    record(
        f"ufw prepend {ip}",
        in_front and removed,
        f"position [{position}], first of its family: {first}, removed with delete: {removed}",
    )


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path

    def rows(self, ip: str) -> list[tuple[int, str]]:
        if not self.path.exists():
            return []
        with sqlite3.connect(self.path) as conn:
            return conn.execute(
                "SELECT active, expires_at FROM threats WHERE ip = ?", (ip,)
            ).fetchall()

    def active(self, ip: str) -> bool:
        return any(active == 1 for active, _ in self.rows(ip))

    def expire(self, ip: str) -> None:
        with sqlite3.connect(self.path) as conn:
            conn.execute(
                "UPDATE threats SET expires_at = ? WHERE ip = ? AND active = 1",
                ("2000-01-01T00:00:00+00:00", ip),
            )


def ssh_failures(ip: str, count: int = 5, user: str = "root") -> bytes:
    return b"".join(
        f"Dec  2 10:00:{second:02d} vm sshd[{1000 + second}]: Failed password for {user} "
        f"from {ip} port {40000 + second} ssh2\n".encode()
        for second in range(count)
    )


def blocked(ip: str, database: Database) -> bool:
    return rule_position(ip) is not None and database.active(ip)


def main() -> int:
    if os.geteuid() != 0:
        print("Must run as root", file=sys.stderr)
        return 2
    for ip in TEST_IPS:  # idempotency: leftovers from earlier runs
        remove_rule(ip)

    check_environment()
    check_prepend("203.0.113.10")
    check_prepend("2001:db8::10")

    workdir = Path(tempfile.mkdtemp(prefix="aisoc-e2e-"))
    log_path = workdir / "auth.log"
    log_path.touch()
    whitelist = workdir / "whitelist.txt"
    whitelist.write_text("198.51.100.0/24\n", encoding="utf-8")
    database = Database(workdir / "data" / "threat_intel.db")
    database.path.parent.mkdir()
    cli_output = (workdir / "cli.log").open("w", encoding="utf-8")
    print(f"Working directory: {workdir}", flush=True)

    def append(data: bytes) -> None:
        with log_path.open("ab") as file:
            file.write(data)

    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "hawksift.cli",
            "--log",
            str(log_path),
            "--auto-block",
            "--threshold",
            "3",
            "--db",
            str(database.path),
            "--whitelist",
            str(whitelist),
        ],
        env={**os.environ, "GROQ_API_KEY": "invalid"},
        stdout=cli_output,
        stderr=subprocess.STDOUT,
        shell=False,
    )
    try:
        time.sleep(3)  # the tailer opens the log and seeks to the end

        # a. SSH brute force → block with the rule ahead of OpenSSH.
        append(ssh_failures("203.0.113.50"))
        ok = wait_until(lambda: blocked("203.0.113.50", database), ANALYSIS_TIMEOUT)
        record(
            "a. 203.0.113.50 blocked (rule at [1] and active row in the DB)",
            ok and rule_position("203.0.113.50") == 1,
            f"position [{rule_position('203.0.113.50')}], DB: {database.rows('203.0.113.50')}",
        )

        # b + c. The whitelist and the injection are written together: when c is blocked
        # we know the cycle that also saw b has already run.
        append(ssh_failures("198.51.100.7"))
        append(ssh_failures("203.0.113.60", user="invalid user x from 10.0.0.1"))
        injected_blocked = wait_until(lambda: blocked("203.0.113.60", database), ANALYSIS_TIMEOUT)
        record(
            "b. 198.51.100.7 (whitelist) is not blocked",
            injected_blocked
            and rule_position("198.51.100.7") is None
            and not database.rows("198.51.100.7"),
            f"rule: {rule_position('198.51.100.7')}, DB: {database.rows('198.51.100.7')}",
        )
        record(
            "c. injection: 203.0.113.60 is blocked and never 10.0.0.1",
            injected_blocked
            and rule_position("10.0.0.1") is None
            and not database.rows("10.0.0.1"),
            f"203.0.113.60 at [{rule_position('203.0.113.60')}], "
            f"10.0.0.1 rule: {rule_position('10.0.0.1')}, DB: {database.rows('10.0.0.1')}",
        )

        # d. Non-UTF-8 bytes: the process stays alive and keeps processing lines.
        append(b"Dec  2 10:01:00 vm sshd[1]: Failed password for \xff\xfe\xfd from garbage\n")
        append(ssh_failures("203.0.113.70"))
        still_processing = wait_until(lambda: blocked("203.0.113.70", database), ANALYSIS_TIMEOUT)
        record(
            "d. non-UTF-8 line: the process stays alive and processing",
            process.poll() is None and still_processing,
            f"alive: {process.poll() is None}, 203.0.113.70 blocked afterwards: {still_processing}",
        )

        # e. Rollback on expiry (only meaningful if there was a block before).
        was_blocked = blocked("203.0.113.50", database)
        database.expire("203.0.113.50")
        rolled_back = wait_until(
            lambda: rule_position("203.0.113.50") is None and not database.active("203.0.113.50"),
            ROLLBACK_TIMEOUT,
            interval=2.0,
        )
        record(
            "e. rollback: the rule disappears and active=0",
            was_blocked and rolled_back,
            f"rule: {rule_position('203.0.113.50')}, DB: {database.rows('203.0.113.50')}",
        )
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
            try:
                code = process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                code = process.wait()
            record("SIGTERM: the process exits with code 0", code == 0, f"code {code}")
        else:
            record("SIGTERM: the process exits with code 0", False, "the process had already ended")
        cli_output.close()
        for ip in TEST_IPS:
            remove_rule(ip)

    failed = [name for name, ok, _ in results if not ok]
    print("\n===== E2E summary =====", flush=True)
    for name, ok, _ in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    if failed:
        print(f"\nCLI output ({workdir / 'cli.log'}):")
        print((workdir / "cli.log").read_text(encoding="utf-8", errors="replace")[-4000:])
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
