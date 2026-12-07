"""Lector de logs con sondeo y detección de rotación y truncado."""

import logging
import os
import time
from collections.abc import Callable, Generator
from pathlib import Path
from typing import TextIO

LOGGER = logging.getLogger(__name__)


class LogTailer:
    """Sigue un archivo desde su final y reabre archivos rotados o truncados.

    - Solo la primera apertura se sitúa al final (y solo si el archivo ya existía al
      arrancar); un archivo nuevo tras una rotación se lee desde el principio.
    - Si el archivo se trunca (``copytruncate``), se vuelve a leer desde el inicio.
    - Los bytes que no sean UTF-8 válido se sustituyen por U+FFFD en lugar de
      detener el proceso.
    """

    def __init__(self, path: str | Path, poll_interval: float = 0.5) -> None:
        if poll_interval <= 0:
            raise ValueError("poll_interval debe ser positivo")
        self.path = Path(path)
        self.poll_interval = poll_interval

    def _open(self) -> TextIO:
        return self.path.open(encoding="utf-8", errors="replace")

    @staticmethod
    def _byte_position(file_handle: TextIO) -> int:
        # ``tell()`` en modo texto devuelve una cookie opaca; la posición del buffer
        # binario nunca supera el tamaño que tenía el archivo cuando se leyó.
        return file_handle.buffer.tell()

    def follow(self, on_idle: Callable[[], None] | None = None) -> Generator[str, None, None]:
        """Cede líneas nuevas sin bloquear indefinidamente el proceso.

        ``on_idle`` se invoca antes de cada espera sin datos, para que el consumidor
        pueda hacer trabajo periódico aunque no lleguen líneas.
        """
        file_handle: TextIO | None = None
        identity: tuple[int, int] | None = None
        start_at_end = self.path.exists()
        try:
            while True:
                try:
                    stat = self.path.stat()
                except FileNotFoundError:
                    if on_idle is not None:
                        on_idle()
                    time.sleep(self.poll_interval)
                    continue

                current_identity = (stat.st_dev, stat.st_ino)
                if file_handle is None or current_identity != identity:
                    if file_handle is not None:
                        # Rotación: se agota lo que quede en el archivo anterior.
                        while remaining := file_handle.readline():
                            yield remaining
                        file_handle.close()
                        LOGGER.info("Rotación de logs detectada", extra={"path": str(self.path)})
                    file_handle = self._open()
                    if start_at_end:
                        file_handle.seek(0, os.SEEK_END)
                    start_at_end = False
                    identity = current_identity
                    LOGGER.info("Siguiendo archivo de logs", extra={"path": str(self.path)})
                elif stat.st_size < self._byte_position(file_handle):
                    LOGGER.warning(
                        "Archivo de logs truncado; se relee desde el principio",
                        extra={"path": str(self.path)},
                    )
                    file_handle.seek(0)

                line = file_handle.readline()
                if line:
                    yield line
                    continue

                if on_idle is not None:
                    on_idle()
                time.sleep(self.poll_interval)
        finally:
            if file_handle is not None:
                file_handle.close()
