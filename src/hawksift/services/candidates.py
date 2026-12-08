"""Selección de IPs candidatas a análisis en cada ciclo de la ventana deslizante."""

import logging
import time
from collections.abc import Callable, Iterable, Mapping, Sequence

from hawksift.adapters.database import DatabaseManager
from hawksift.services.whitelist import Whitelist

LOGGER = logging.getLogger(__name__)


class CandidateSelector:
    """Filtra la ventana para no reenviar al analizador IPs ya tratadas.

    Excluye las IPs de la whitelist (para no gastar cuota del LLM en ellas; el
    analizador las vuelve a comprobar como defensa en profundidad), las que tienen
    un bloqueo vigente en la base de datos y las enviadas hace
    menos de ``cooldown_seconds`` (lo que cubre los modos simulado y dry-run, en los
    que no queda rastro en la base de datos).
    """

    def __init__(
        self,
        database: DatabaseManager,
        threshold: int,
        cooldown_seconds: float,
        clock: Callable[[], float] = time.monotonic,
        whitelist: Whitelist | None = None,
    ) -> None:
        if threshold <= 0:
            raise ValueError("threshold debe ser positivo")
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds no puede ser negativo")
        self.database = database
        self.threshold = threshold
        self.cooldown_seconds = cooldown_seconds
        self._clock = clock
        self.whitelist = whitelist if whitelist is not None else Whitelist()
        self._last_sent: dict[str, float] = {}

    def _in_cooldown(self, ip: str, now: float) -> bool:
        sent_at = self._last_sent.get(ip)
        return sent_at is not None and now - sent_at < self.cooldown_seconds

    def _purge_expired(self, now: float) -> None:
        expired = [
            ip for ip, sent_at in self._last_sent.items() if now - sent_at >= self.cooldown_seconds
        ]
        for ip in expired:
            del self._last_sent[ip]

    def select(
        self, grouped: Mapping[str, Sequence[str]], min_lines: int | None = None
    ) -> dict[str, list[str]]:
        """Devuelve las IPs que superan el umbral y no están bloqueadas ni en cooldown.

        ``min_lines`` sustituye al umbral: la correlación larga ya ha decidido qué IPs
        proponer y solo necesita los demás filtros.
        """
        now = self._clock()
        self._purge_expired(now)
        minimum = self.threshold if min_lines is None else min_lines
        selected: dict[str, list[str]] = {}
        for ip, logs in grouped.items():
            if len(logs) < minimum:
                continue
            if ip in self.whitelist:
                LOGGER.debug("IP en whitelist, no se envía al analizador", extra={"ip": ip})
                continue
            if self._in_cooldown(ip, now):
                LOGGER.debug("IP en cooldown, no se reenvía", extra={"ip": ip})
                continue
            if self.database.ip_bloqueada_activa(ip):
                LOGGER.debug("IP con bloqueo vigente, no se reenvía", extra={"ip": ip})
                continue
            selected[ip] = list(logs)
        return selected

    def mark_sent(self, ips: Iterable[str]) -> None:
        """Inicia el cooldown de las IPs enviadas al analizador."""
        now = self._clock()
        for ip in ips:
            self._last_sent[ip] = now
