"""Ventana deslizante de líneas y disparo periódico del análisis."""

import logging
import time
from collections import deque
from collections.abc import Callable, Iterable

LOGGER = logging.getLogger(__name__)

DEFAULT_INTERVAL = 10.0


class WindowMonitor:
    """Mantiene las líneas de los últimos ``window_seconds`` y las analiza cada ``interval``.

    Por defecto ``interval`` es 10 s o la mitad de la ventana si es más corta.

    ``tick()`` debe llamarse también cuando no llegan líneas (el ``LogTailer`` lo hace
    al quedar inactivo): si no, un ataque que llega de golpe y va seguido de silencio
    no se analizaría nunca.

    Un ciclo que falla se registra y no detiene la vigilancia: se reintenta pasado
    ``interval`` con las líneas que sigan en la ventana.
    """

    def __init__(
        self,
        cycle: Callable[[Iterable[str]], object],
        window_seconds: float,
        interval: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if interval is None:
            # Cada línea debe analizarse antes de salir de la ventana: con un intervalo
            # fijo de 10 s, una ventana más corta no llegaba a analizar nada.
            interval = min(DEFAULT_INTERVAL, window_seconds / 2)
        if window_seconds <= 0 or interval <= 0:
            raise ValueError("window_seconds e interval deben ser positivos")
        if interval > window_seconds:
            raise ValueError("interval no puede superar window_seconds")
        self._cycle = cycle
        self.window_seconds = window_seconds
        self.interval = interval
        self._clock = clock
        self._recent: deque[tuple[float, str]] = deque()
        self._last_check = clock()

    def add_line(self, line: str) -> None:
        """Añade una línea a la ventana y comprueba si toca analizar."""
        self._recent.append((self._clock(), line))
        self.tick()

    def tick(self) -> None:
        """Descarta líneas fuera de la ventana y lanza el análisis si toca."""
        now = self._clock()
        while self._recent and now - self._recent[0][0] > self.window_seconds:
            self._recent.popleft()
        if now - self._last_check < self.interval:
            return
        self._last_check = now
        if not self._recent:
            return
        try:
            self._cycle([line for _, line in self._recent])
        except Exception:
            LOGGER.exception("Fallo en el ciclo de análisis; la vigilancia continúa")
            # Se cuenta desde el final: un ciclo lento que falla se repetiría sin pausa.
            self._last_check = self._clock()
