"""Correlación a largo plazo: ataques lentos por IP y campañas distribuidas.

La ventana deslizante solo ve unos segundos: una IP que prueba una contraseña cada pocos
minutos, o cuarenta IPs que prueban una o dos cada una, nunca llegan al umbral. Este
servicio observa todas las líneas durante una ventana larga y propone esas IPs al
analizador, con una nota de contexto hecha solo de recuentos (nada que controle el
atacante, como el nombre de usuario).

Todo se guarda en memoria con límites de tamaño: si HawkSift se reinicia, las cuentas
empiezan de cero (decisión de la v0.4, ver ``docs/decisions.md``).
"""

import logging
import re
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import TypeVar

from hawksift.services.collector import extract_source_ip

LOGGER = logging.getLogger(__name__)

_T = TypeVar("_T")

_SSH_FAILURE = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive\S*) for (?:invalid user )?"
    r"(?P<user>\S+) from "
    r"|Invalid user (?P<invalid>\S+) from ",
)
_SSH_SUCCESS = re.compile(r"Accepted \S+ for \S+ from ")

# Límites de memoria: un servidor expuesto ve miles de IPs al día.
MAX_TRACKED_IPS = 50_000
MAX_SAMPLES_PER_IP = 20
MAX_USERS_PER_IP = 32
MAX_FAILURES_PER_IP = 1_000


@dataclass(frozen=True)
class LongTermFinding:
    """IP propuesta por la correlación larga, con muestras y una nota de contexto."""

    lines: list[str]
    note: str


@dataclass
class _IpState:
    failures: deque[float] = field(default_factory=lambda: deque(maxlen=MAX_FAILURES_PER_IP))
    samples: deque[str] = field(default_factory=lambda: deque(maxlen=MAX_SAMPLES_PER_IP))
    users: dict[str, float] = field(default_factory=dict)


def _parse_failure(line: str) -> str | None:
    """Usuario de un fallo de autenticación SSH, o ``None`` si la línea no lo es."""
    match = _SSH_FAILURE.search(line)
    if match is None:
        return None
    return match.group("user") or match.group("invalid")


def _hours(seconds: float) -> str:
    return f"{seconds / 3600:.1f}".replace(".", ",")


class LongTermCorrelator:
    """Cuenta fallos SSH por IP y por usuario objetivo durante ``long_window_seconds``.

    - **Ataque lento:** una IP con ``slow_threshold`` fallos o más dentro de la ventana.
    - **Campaña distribuida:** un usuario contra el que fallan ``campaign_min_ips`` IPs
      distintas o más; todas esas IPs son candidatas. Se excluyen las que han entrado
      con éxito en la ventana (un administrador que se equivoca una vez) y las que
      empezaron a fallar hace menos de ``grace_seconds``, para dar tiempo a que llegue
      su login correcto.

    Una IP propuesta no se vuelve a proponer hasta pasada la ventana larga.
    """

    def __init__(
        self,
        long_window_seconds: float,
        slow_threshold: int,
        campaign_min_ips: int,
        grace_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        max_ips: int = MAX_TRACKED_IPS,
    ) -> None:
        if long_window_seconds <= 0:
            raise ValueError("long_window_seconds debe ser positivo")
        if slow_threshold <= 0 or campaign_min_ips <= 0 or max_ips <= 0:
            raise ValueError("slow_threshold, campaign_min_ips y max_ips deben ser positivos")
        if grace_seconds < 0:
            raise ValueError("grace_seconds no puede ser negativo")
        self.long_window_seconds = long_window_seconds
        self.slow_threshold = slow_threshold
        self.campaign_min_ips = campaign_min_ips
        self.grace_seconds = grace_seconds
        self.max_ips = max_ips
        self._clock = clock
        self._states: OrderedDict[str, _IpState] = OrderedDict()
        self._successes: OrderedDict[str, float] = OrderedDict()
        self._reported: dict[str, float] = {}

    def observe(self, line: str) -> None:
        """Registra una línea del log (todas, no solo las sospechosas)."""
        if _SSH_SUCCESS.search(line):
            ip = extract_source_ip(line)
            if ip is not None:
                self._successes[ip] = self._clock()
                self._successes.move_to_end(ip)
                self._evict(self._successes)
            return
        user = _parse_failure(line)
        if user is None:
            return
        ip = extract_source_ip(line)
        if ip is None:
            return
        now = self._clock()
        state = self._states.get(ip)
        if state is None:
            state = self._states[ip] = _IpState()
        self._states.move_to_end(ip)
        state.failures.append(now)
        state.samples.append(line.strip())
        if user in state.users or len(state.users) < MAX_USERS_PER_IP:
            state.users[user] = now
        self._evict(self._states)

    def _evict(self, entries: "OrderedDict[str, _T]") -> None:
        while len(entries) > self.max_ips:
            entries.popitem(last=False)

    def _prune(self, now: float) -> None:
        horizon = now - self.long_window_seconds
        for ip in list(self._states):
            state = self._states[ip]
            while state.failures and state.failures[0] < horizon:
                state.failures.popleft()
            state.users = {user: seen for user, seen in state.users.items() if seen >= horizon}
            if not state.failures:
                del self._states[ip]
        for ip in [ip for ip, seen in self._successes.items() if seen < horizon]:
            del self._successes[ip]
        for ip in [ip for ip, seen in self._reported.items() if seen <= horizon]:
            del self._reported[ip]

    def _campaign_users(self) -> dict[str, int]:
        """Usuarios atacados por al menos ``campaign_min_ips`` IPs sin login correcto."""
        ips_by_user: dict[str, set[str]] = {}
        for ip, state in self._states.items():
            if ip in self._successes:
                continue
            for user in state.users:
                ips_by_user.setdefault(user, set()).add(ip)
        return {
            user: len(ips) for user, ips in ips_by_user.items() if len(ips) >= self.campaign_min_ips
        }

    def findings(self) -> dict[str, LongTermFinding]:
        """IPs que la ventana corta no ve, aún no propuestas en esta ventana larga."""
        now = self._clock()
        self._prune(now)
        campaign = self._campaign_users()
        campaign_ips = {
            ip
            for ip, state in self._states.items()
            if ip not in self._successes and campaign.keys() & state.users.keys()
        }
        window = _hours(self.long_window_seconds)
        found: dict[str, LongTermFinding] = {}
        for ip, state in self._states.items():
            if ip in self._reported:
                continue
            notes = []
            count = len(state.failures)
            if count >= self.slow_threshold:
                span = state.failures[-1] - state.failures[0]
                every = span / max(count - 1, 1) / 60
                notes.append(
                    f"Patrón lento: {count} fallos de autenticación SSH de esta IP en "
                    f"{_hours(span)} h (uno cada {every:.0f} min de media)."
                )
            if ip in campaign_ips and now - state.failures[0] >= self.grace_seconds:
                size = max(campaign[user] for user in campaign.keys() & state.users.keys())
                notes.append(
                    f"Campaña distribuida: {size} IPs distintas fallan contra los mismos "
                    f"usuarios SSH en las últimas {window} h; esta IP es una de ellas "
                    f"({count} intentos)."
                )
            if notes:
                found[ip] = LongTermFinding(list(state.samples), " ".join(notes))
        return found

    def mark_reported(self, ips: Iterable[str]) -> None:
        """No vuelve a proponer estas IPs hasta pasada la ventana larga."""
        now = self._clock()
        for ip in ips:
            self._reported[ip] = now
