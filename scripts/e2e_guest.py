"""Casos E2E que se ejecutan DENTRO de la VM, como root (los lanza scripts/e2e_vm.sh).

Solo usa la biblioteca estándar. Modifica el UFW real de la VM: no lo ejecutes en
una máquina que no sea desechable.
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
    """La regla de ``ip`` precede a todas las de su familia (v4 o v6)."""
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
    record("IPV6=yes en /etc/default/ufw", re.search(r"^IPV6=yes$", defaults, re.M) is not None)
    status = run("ufw", "status").stdout
    record(
        "UFW activo con OpenSSH permitido",
        "Status: active" in status and "OpenSSH" in status,
    )


def check_prepend(ip: str) -> None:
    remove_rule(ip)
    run("ufw", "prepend", "deny", "from", ip, "to", "any")
    position = rule_position(ip)
    first = first_rule_of_family(ip)
    run("ufw", "delete", "deny", "from", ip, "to", "any")
    removed = rule_position(ip) is None
    # `ufw status numbered` lista todas las reglas IPv4 antes que las IPv6, así que una
    # regla v6 antepuesta aparece tras las v4: se exige [1] en IPv4 y, en IPv6, que sea
    # la primera regla v6 (delante de OpenSSH (v6)).
    in_front = position == 1 if ":" not in ip else first
    record(
        f"ufw prepend {ip}",
        in_front and removed,
        f"posición [{position}], primera de su familia: {first}, borrada con delete: {removed}",
    )


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path

    def rows(self, ip: str) -> list[tuple[int, str]]:
        if not self.path.exists():
            return []
        with sqlite3.connect(self.path) as conn:
            return conn.execute(
                "SELECT activo, expira_en FROM amenazas WHERE ip = ?", (ip,)
            ).fetchall()

    def active(self, ip: str) -> bool:
        return any(activo == 1 for activo, _ in self.rows(ip))

    def expire(self, ip: str) -> None:
        with sqlite3.connect(self.path) as conn:
            conn.execute(
                "UPDATE amenazas SET expira_en = ? WHERE ip = ? AND activo = 1",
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
        print("Debe ejecutarse como root", file=sys.stderr)
        return 2
    for ip in TEST_IPS:  # idempotencia: restos de ejecuciones anteriores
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
    print(f"Directorio de trabajo: {workdir}", flush=True)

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
        time.sleep(3)  # el tailer abre el log y se sitúa al final

        # a. Fuerza bruta SSH → bloqueo con la regla delante de OpenSSH.
        append(ssh_failures("203.0.113.50"))
        ok = wait_until(lambda: blocked("203.0.113.50", database), ANALYSIS_TIMEOUT)
        record(
            "a. 203.0.113.50 bloqueada (regla en [1] y fila activa en la BD)",
            ok and rule_position("203.0.113.50") == 1,
            f"posición [{rule_position('203.0.113.50')}], BD: {database.rows('203.0.113.50')}",
        )

        # b + c. La whitelist y la inyección se escriben juntas: cuando c se bloquea
        # sabemos que el ciclo que también veía b ya se ejecutó.
        append(ssh_failures("198.51.100.7"))
        append(ssh_failures("203.0.113.60", user="invalid user x from 10.0.0.1"))
        injected_blocked = wait_until(lambda: blocked("203.0.113.60", database), ANALYSIS_TIMEOUT)
        record(
            "b. 198.51.100.7 (whitelist) no se bloquea",
            injected_blocked
            and rule_position("198.51.100.7") is None
            and not database.rows("198.51.100.7"),
            f"regla: {rule_position('198.51.100.7')}, BD: {database.rows('198.51.100.7')}",
        )
        record(
            "c. inyección: se bloquea 203.0.113.60 y nunca 10.0.0.1",
            injected_blocked
            and rule_position("10.0.0.1") is None
            and not database.rows("10.0.0.1"),
            f"203.0.113.60 en [{rule_position('203.0.113.60')}], "
            f"10.0.0.1 regla: {rule_position('10.0.0.1')}, BD: {database.rows('10.0.0.1')}",
        )

        # d. Bytes no UTF-8: el proceso sigue vivo y sigue procesando líneas.
        append(b"Dec  2 10:01:00 vm sshd[1]: Failed password for \xff\xfe\xfd from garbage\n")
        append(ssh_failures("203.0.113.70"))
        still_processing = wait_until(lambda: blocked("203.0.113.70", database), ANALYSIS_TIMEOUT)
        record(
            "d. línea no UTF-8: el proceso sigue vivo y procesando",
            process.poll() is None and still_processing,
            f"vivo: {process.poll() is None}, 203.0.113.70 bloqueada después: {still_processing}",
        )

        # e. Rollback por expiración (solo tiene sentido si antes hubo bloqueo).
        was_blocked = blocked("203.0.113.50", database)
        database.expire("203.0.113.50")
        rolled_back = wait_until(
            lambda: rule_position("203.0.113.50") is None and not database.active("203.0.113.50"),
            ROLLBACK_TIMEOUT,
            interval=2.0,
        )
        record(
            "e. rollback: la regla desaparece y activo=0",
            was_blocked and rolled_back,
            f"regla: {rule_position('203.0.113.50')}, BD: {database.rows('203.0.113.50')}",
        )
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
            try:
                code = process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                code = process.wait()
            record("SIGTERM: el proceso sale con código 0", code == 0, f"código {code}")
        else:
            record("SIGTERM: el proceso sale con código 0", False, "el proceso ya había terminado")
        cli_output.close()
        for ip in TEST_IPS:
            remove_rule(ip)

    failed = [name for name, ok, _ in results if not ok]
    print("\n===== Resumen E2E =====", flush=True)
    for name, ok, _ in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    if failed:
        print(f"\nSalida de la CLI ({workdir / 'cli.log'}):")
        print((workdir / "cli.log").read_text(encoding="utf-8", errors="replace")[-4000:])
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
