"""Punto de entrada CLI del analizador modular."""

import argparse
import logging
import os
import signal
from collections.abc import Iterable, Mapping
from types import FrameType
from typing import NoReturn, cast

from ai_soc.adapters.database import DatabaseManager
from ai_soc.adapters.firewall import NetshAdapter, UfwAdapter
from ai_soc.adapters.geo import HTTPXGeoIPAdapter
from ai_soc.adapters.llm import GroqThreatDetector
from ai_soc.common.logging import setup_logging
from ai_soc.domain.models import SeverityEnum
from ai_soc.services.analyzer import SOCAnalyzer
from ai_soc.services.candidates import CandidateSelector
from ai_soc.services.collector import collect_suspicious_logs
from ai_soc.services.heuristic import HeuristicFallbackAnalyzer
from ai_soc.services.monitor import WindowMonitor
from ai_soc.services.rollback import RollbackWorker
from ai_soc.services.sanitizer import LogSanitizer
from ai_soc.services.tailer import LogTailer
from ai_soc.services.whitelist import Whitelist

LOGGER = logging.getLogger(__name__)


class GracefulShutdown(BaseException):
    """Señal interna para salir del bucle principal con código cero.

    Hereda de ``BaseException``, como ``KeyboardInterrupt``, para que los
    ``except Exception`` de los servicios (p. ej. el fallback del LLM) no la
    traguen si SIGTERM llega mientras se procesa un ciclo.
    """


def _positive_integer(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("debe ser un entero positivo")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SOC Log Analyzer modular")
    parser.add_argument("--log", required=True)
    parser.add_argument("--groq-key", default=os.getenv("GROQ_API_KEY"))
    parser.add_argument("--whitelist", default="whitelist.txt")
    parser.add_argument(
        "--db",
        default="threat_intel.db",
        help="ruta de la base de datos SQLite (por defecto: threat_intel.db)",
    )
    parser.add_argument("--ban-time", type=_positive_integer, default=24)
    parser.add_argument("--threshold", type=_positive_integer, default=3)
    parser.add_argument("--window-seconds", type=_positive_integer, default=60)
    parser.add_argument(
        "--cooldown-seconds",
        type=_positive_integer,
        default=None,
        help="segundos antes de reenviar una IP ya analizada (por defecto: --window-seconds)",
    )
    parser.add_argument(
        "--min-severity",
        choices=[severity.value for severity in SeverityEnum],
        default=SeverityEnum.MEDIA.value,
        help="severidad mínima para bloquear (por defecto: Media)",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--auto-block", action="store_true")
    mode.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json-logs", action="store_true")
    return parser


def resolve_cooldown(args: argparse.Namespace) -> int:
    """Cooldown efectivo: el indicado o, por defecto, la ventana de análisis."""
    return int(args.cooldown_seconds or args.window_seconds)


def run_analysis_cycle(
    lines: Iterable[str],
    selector: CandidateSelector,
    analyzer: SOCAnalyzer,
) -> Mapping[str, list[str]] | None:
    """Agrupa la ventana, filtra candidatas y las envía una sola vez al analizador."""
    candidates = selector.select(collect_suspicious_logs(lines))
    if not candidates:
        return None
    result = analyzer.process(candidates)
    selector.mark_sent(candidates)
    return result


def _shutdown_handler(
    signum: int,
    _frame: FrameType | None,
    worker: RollbackWorker,
) -> NoReturn:
    LOGGER.info(
        "Apagado en progreso",
        extra={"signal": signal.Signals(signum).name},
    )
    worker.stop()
    raise GracefulShutdown


def install_signal_handlers(worker: RollbackWorker) -> dict[signal.Signals, signal.Handlers]:
    """Registra SIGINT/SIGTERM y devuelve los handlers anteriores."""
    previous: dict[signal.Signals, signal.Handlers] = {}

    def handler(signum: int, frame: FrameType | None) -> None:
        _shutdown_handler(signum, frame, worker)

    for signum in (signal.SIGINT, signal.SIGTERM):
        previous[signum] = cast(signal.Handlers, signal.signal(signum, handler))
    return previous


def restore_signal_handlers(previous: dict[signal.Signals, signal.Handlers]) -> None:
    """Restaura handlers previos al finalizar la CLI."""
    for signum, handler in previous.items():
        signal.signal(signum, handler)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(json_format=args.json_logs)
    if not args.groq_key:
        raise SystemExit("Falta GROQ_API_KEY. Configura la variable de entorno.")

    database = DatabaseManager(args.db)
    firewall = NetshAdapter() if os.name == "nt" else UfwAdapter()
    geoip = HTTPXGeoIPAdapter()
    detector = GroqThreatDetector(args.groq_key)
    whitelist = Whitelist.from_file(args.whitelist)

    analyzer = SOCAnalyzer(
        detector,
        HeuristicFallbackAnalyzer(args.threshold),
        LogSanitizer(),
        database,
        firewall,
        geoip,
        whitelist,
        args.ban_time,
        auto_block=args.auto_block,
        dry_run=args.dry_run,
        min_severity=SeverityEnum(args.min_severity),
    )
    selector = CandidateSelector(
        database, args.threshold, resolve_cooldown(args), whitelist=whitelist
    )
    rollback = RollbackWorker(database, firewall)
    tailer = LogTailer(args.log)
    monitor = WindowMonitor(
        lambda lines: run_analysis_cycle(lines, selector, analyzer),
        window_seconds=args.window_seconds,
    )
    rollback.start()
    previous_handlers = install_signal_handlers(rollback)
    LOGGER.info("Vigilando archivo de logs", extra={"path": args.log})
    try:
        for line in tailer.follow(on_idle=monitor.tick):
            monitor.add_line(line)
    except (GracefulShutdown, KeyboardInterrupt):
        LOGGER.info("SOC desconectado")
    finally:
        rollback.stop()
        restore_signal_handlers(previous_handlers)
        geoip.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
