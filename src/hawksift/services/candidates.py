"""Selection of the IPs to analyze in each cycle of the sliding window."""

import logging
import time
from collections.abc import Callable, Iterable, Mapping, Sequence

from hawksift.adapters.database import DatabaseManager
from hawksift.services.whitelist import Whitelist

LOGGER = logging.getLogger(__name__)


class CandidateSelector:
    """Filters the window so IPs already handled are not resent to the analyzer.

    Excludes whitelisted IPs (so no LLM quota is spent on them; the analyzer checks
    them again as defense in depth), those with an active block in the database and
    those sent less than ``cooldown_seconds`` ago (which covers simulation and dry-run
    modes, where nothing is left in the database).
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
            raise ValueError("threshold must be positive")
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds cannot be negative")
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
        """Returns the IPs that pass the threshold and are neither blocked nor in cooldown.

        ``min_lines`` replaces the threshold: the long correlation has already decided
        which IPs to propose and only needs the other filters.
        """
        now = self._clock()
        self._purge_expired(now)
        minimum = self.threshold if min_lines is None else min_lines
        selected: dict[str, list[str]] = {}
        for ip, logs in grouped.items():
            if len(logs) < minimum:
                continue
            if ip in self.whitelist:
                LOGGER.debug("Whitelisted IP, not sent to the analyzer", extra={"ip": ip})
                continue
            if self._in_cooldown(ip, now):
                LOGGER.debug("IP in cooldown, not resent", extra={"ip": ip})
                continue
            if self.database.ip_bloqueada_activa(ip):
                LOGGER.debug("IP with an active block, not resent", extra={"ip": ip})
                continue
            selected[ip] = list(logs)
        return selected

    def mark_sent(self, ips: Iterable[str]) -> None:
        """Starts the cooldown of the IPs sent to the analyzer."""
        now = self._clock()
        for ip in ips:
            self._last_sent[ip] = now
