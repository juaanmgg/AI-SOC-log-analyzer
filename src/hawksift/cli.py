"""Punto de entrada CLI del analizador modular."""

import argparse
import json
import logging
import os
import signal
import sys
from types import FrameType
from typing import NoReturn, cast

from hawksift.adapters.database import DatabaseManager
from hawksift.adapters.firewall import NetshAdapter, UfwAdapter
from hawksift.adapters.geo import HTTPXGeoIPAdapter
from hawksift.bench import generate_dataset, write_dataset
from hawksift.bench.evaluation import (
    ReplaySettings,
    compare_with_baseline,
    evaluate,
    format_comparison,
    format_report,
    load_dataset,
)
from hawksift.common.logging import setup_logging
from hawksift.domain.models import SeverityEnum
from hawksift.providers import (
    Credentials,
    LLMSpec,
    build_detector,
    close_detector,
    parse_llm_spec,
)
from hawksift.services.analyzer import SOCAnalyzer
from hawksift.services.candidates import CandidateSelector
from hawksift.services.correlation import LongTermCorrelator
from hawksift.services.cycle import run_analysis_cycle
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.monitor import WindowMonitor
from hawksift.services.rollback import RollbackWorker
from hawksift.services.sanitizer import LogSanitizer
from hawksift.services.tailer import LogTailer
from hawksift.services.whitelist import Whitelist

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


def _positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("debe ser un número positivo")
    return number


LLM_HELP = (
    "proveedor[:modelo]: heuristic (sin LLM), groq, ollama, lmstudio, openrouter o "
    "custom (con --llm-url). Ej.: ollama:qwen3.5:9b, groq:openai/gpt-oss-120b"
)


def _add_llm_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--groq-key", default=os.getenv("GROQ_API_KEY"))
    parser.add_argument(
        "--llm-url", help="URL base compatible con OpenAI; sustituye la del proveedor"
    )
    parser.add_argument(
        "--llm-key",
        default=os.getenv("LLM_API_KEY"),
        help="clave para proveedores distintos de Groq (o la variable LLM_API_KEY)",
    )
    parser.add_argument(
        "--llm-timeout",
        type=_positive_float,
        default=60.0,
        help="segundos de espera por respuesta del LLM (por defecto: 60)",
    )


def _credentials(args: argparse.Namespace) -> Credentials:
    return Credentials(
        groq_key=args.groq_key,
        llm_key=args.llm_key,
        llm_url=args.llm_url,
        timeout=args.llm_timeout,
    )


def _add_long_term_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--long-window-hours",
        type=_positive_float,
        default=6.0,
        help="horas que recuerda la correlación de ataques lentos y distribuidos (por defecto: 6)",
    )
    parser.add_argument(
        "--slow-threshold",
        type=_positive_integer,
        default=10,
        help="fallos SSH de una IP en la ventana larga para tratarla como ataque lento "
        "(por defecto: 10)",
    )
    parser.add_argument(
        "--campaign-min-ips",
        type=_positive_integer,
        default=10,
        help="IPs distintas que fallan contra el mismo usuario SSH para tratarlas como "
        "campaña distribuida (por defecto: 10)",
    )


def build_correlator(args: argparse.Namespace) -> LongTermCorrelator:
    """Correlación larga con los flags de la CLI; la gracia es la ventana corta."""
    return LongTermCorrelator(
        long_window_seconds=args.long_window_hours * 3600,
        slow_threshold=args.slow_threshold,
        campaign_min_ips=args.campaign_min_ips,
        grace_seconds=args.window_seconds,
    )


SUBCOMMANDS_EPILOG = (
    "Otros subcomandos: 'generate' crea escenarios sintéticos etiquetados para el banco "
    "de pruebas y 'evaluate' mide la detección sobre ellos (python -m hawksift.cli "
    "<subcomando> --help). Sin subcomando, o con 'watch', se vigila el log indicado con --log."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m hawksift.cli",
        description="SOC Log Analyzer modular",
        epilog=SUBCOMMANDS_EPILOG,
    )
    parser.add_argument("--log", required=True)
    parser.add_argument(
        "--llm",
        type=parse_llm_spec,
        default=LLMSpec("groq"),
        help=f"{LLM_HELP} (por defecto: groq)",
    )
    _add_llm_options(parser)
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
    _add_long_term_options(parser)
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


def build_generate_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m hawksift.cli generate",
        description=(
            "Genera auth.log, access.log y sus etiquetas (labels.jsonl) con escenarios "
            "sintéticos reproducibles: misma semilla, mismos ficheros."
        ),
    )
    parser.add_argument("--out", required=True, help="directorio de salida")
    parser.add_argument("--seed", type=int, default=42, help="semilla (por defecto: 42)")
    parser.add_argument(
        "--hours",
        type=_positive_float,
        default=6.0,
        help="duración simulada en horas (por defecto: 6)",
    )
    return parser


def generate_main(argv: list[str]) -> int:
    """Subcomando ``generate``: escribe un conjunto sintético etiquetado."""
    args = build_generate_parser().parse_args(argv)
    dataset = generate_dataset(seed=args.seed, hours=args.hours)
    paths = write_dataset(dataset, args.out)
    malicious = sum(label.malicious for label in dataset.labels)
    print(
        f"Generadas {len(dataset.events)} líneas y {len(dataset.labels)} IPs etiquetadas "
        f"({malicious} maliciosas) en {paths['meta'].parent}"
    )
    return 0


def build_evaluate_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m hawksift.cli evaluate",
        description=(
            "Reproduce un conjunto etiquetado por el mismo pipeline que la vigilancia, sin "
            "firewall ni red, y calcula precisión, recall y falsos positivos por IP."
        ),
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--dataset", help="directorio escrito con 'generate'")
    source.add_argument(
        "--seed", type=int, default=42, help="sin --dataset, genera uno con esta semilla"
    )
    parser.add_argument("--hours", type=_positive_float, default=6.0)
    parser.add_argument(
        "--llm",
        type=parse_llm_spec,
        action="append",
        help=f"{LLM_HELP}. Repítelo para comparar varios (por defecto: heuristic, sin red)",
    )
    _add_llm_options(parser)
    parser.add_argument("--threshold", type=_positive_integer, default=3)
    parser.add_argument("--window-seconds", type=_positive_integer, default=60)
    parser.add_argument("--cooldown-seconds", type=_positive_integer, default=None)
    _add_long_term_options(parser)
    parser.add_argument(
        "--min-severity",
        choices=[severity.value for severity in SeverityEnum],
        default=SeverityEnum.MEDIA.value,
    )
    parser.add_argument("--json", action="store_true", help="salida en JSON")
    parser.add_argument(
        "--baseline", help="falla (código 1) si alguna cifra empeora respecto a este JSON"
    )
    parser.add_argument("--write-baseline", help="guarda el resultado como nuevo baseline")
    return parser


def evaluate_main(argv: list[str]) -> int:
    """Subcomando ``evaluate``: mide uno o varios analizadores y compara con un baseline."""
    args = build_evaluate_parser().parse_args(argv)
    specs: list[LLMSpec] = args.llm or [LLMSpec("heuristic")]
    if len(specs) > 1 and (args.baseline or args.write_baseline):
        raise SystemExit("--baseline y --write-baseline admiten un solo --llm")
    dataset = (
        load_dataset(args.dataset)
        if args.dataset
        else generate_dataset(seed=args.seed, hours=args.hours)
    )
    settings = ReplaySettings(
        threshold=args.threshold,
        window_seconds=args.window_seconds,
        cooldown_seconds=args.cooldown_seconds,
        long_window_seconds=args.long_window_hours * 3600,
        slow_threshold=args.slow_threshold,
        campaign_min_ips=args.campaign_min_ips,
        min_severity=SeverityEnum(args.min_severity),
    )
    results = []
    for spec in specs:
        detector = build_detector(spec, _credentials(args))
        try:
            results.append(evaluate(dataset, detector, str(spec), settings))
        finally:
            close_detector(detector)
    summaries = [result.to_dict() for result in results]
    if args.json:
        payload: object = summaries[0] if len(summaries) == 1 else summaries
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print("\n\n".join(format_report(result) for result in results))
        if len(results) > 1:
            print("\n" + format_comparison(results))
    summary = summaries[0]
    if args.write_baseline:
        with open(args.write_baseline, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    if args.baseline:
        with open(args.baseline, encoding="utf-8") as handle:
            regressions = compare_with_baseline(summary, json.load(handle))
        if regressions:
            print("\nRegresión respecto al baseline:", file=sys.stderr)
            for regression in regressions:
                print(f"  - {regression}", file=sys.stderr)
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    """Despacha subcomandos; sin subcomando se mantiene la vigilancia de siempre."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments[:1] == ["generate"]:
        return generate_main(arguments[1:])
    if arguments[:1] == ["evaluate"]:
        return evaluate_main(arguments[1:])
    if arguments[:1] == ["watch"]:
        arguments = arguments[1:]
    return watch_main(arguments)


def watch_main(argv: list[str]) -> int:
    """Vigila un log, analiza la ventana y aplica la respuesta configurada."""
    args = build_parser().parse_args(argv)
    setup_logging(json_format=args.json_logs)
    detector = build_detector(args.llm, _credentials(args))

    database = DatabaseManager(args.db)
    firewall = NetshAdapter() if os.name == "nt" else UfwAdapter()
    geoip = HTTPXGeoIPAdapter()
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
    correlator = build_correlator(args)
    monitor = WindowMonitor(
        lambda lines: run_analysis_cycle(lines, selector, analyzer, correlator),
        window_seconds=args.window_seconds,
    )
    rollback.start()
    previous_handlers = install_signal_handlers(rollback)
    LOGGER.info("Vigilando archivo de logs", extra={"path": args.log})
    try:
        for line in tailer.follow(on_idle=monitor.tick):
            correlator.observe(line)
            monitor.add_line(line)
    except (GracefulShutdown, KeyboardInterrupt):
        LOGGER.info("SOC desconectado")
    finally:
        rollback.stop()
        restore_signal_handlers(previous_handlers)
        geoip.close()
        close_detector(detector)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
