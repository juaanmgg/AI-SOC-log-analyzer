"""Ventana deslizante: el análisis periódico ocurre aunque no lleguen líneas nuevas."""

from unittest.mock import MagicMock, patch

from ai_soc import cli
from ai_soc.services.monitor import WindowMonitor

ATTACK = [f"Failed password for root from 203.0.113.50 port {port} ssh2" for port in range(5)]


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_burst_followed_by_silence_is_analyzed_on_idle_tick() -> None:
    """Regresión E2E: 5 líneas de golpe y luego silencio no se analizaban nunca."""
    clock = FakeClock()
    cycle = MagicMock()
    monitor = WindowMonitor(cycle, window_seconds=60, interval=10, clock=clock)

    clock.now = 3
    for line in ATTACK:
        monitor.add_line(line)
    cycle.assert_not_called()  # aún no han pasado 10 s desde el arranque

    clock.now = 13
    monitor.tick()  # sin líneas nuevas: lo llama el tailer al quedar inactivo

    cycle.assert_called_once()
    assert list(cycle.call_args.args[0]) == ATTACK


def test_tick_respects_interval_and_skips_empty_window() -> None:
    clock = FakeClock()
    cycle = MagicMock()
    monitor = WindowMonitor(cycle, window_seconds=60, interval=10, clock=clock)

    clock.now = 10
    monitor.tick()
    cycle.assert_not_called()  # ventana vacía

    monitor.add_line(ATTACK[0])
    clock.now = 15
    monitor.tick()
    cycle.assert_not_called()  # el intervalo cuenta desde la última comprobación
    clock.now = 20
    monitor.tick()
    cycle.assert_called_once()


def test_lines_older_than_window_are_dropped_even_without_new_lines() -> None:
    clock = FakeClock()
    cycle = MagicMock()
    monitor = WindowMonitor(cycle, window_seconds=60, interval=10, clock=clock)

    clock.now = 1
    monitor.add_line(ATTACK[0])
    clock.now = 100
    monitor.tick()

    cycle.assert_not_called()


def test_cli_wires_idle_ticks_from_tailer_to_monitor() -> None:
    tailer = MagicMock()
    tailer.follow.side_effect = cli.GracefulShutdown
    with (
        patch("ai_soc.cli.setup_logging"),
        patch("ai_soc.cli.DatabaseManager"),
        patch("ai_soc.cli.UfwAdapter"),
        patch("ai_soc.cli.HTTPXGeoIPAdapter"),
        patch("ai_soc.cli.GroqThreatDetector"),
        patch("ai_soc.cli.SOCAnalyzer"),
        patch("ai_soc.cli.RollbackWorker"),
        patch("ai_soc.cli.LogTailer", return_value=tailer),
        patch("ai_soc.cli.install_signal_handlers", return_value={}),
        patch("ai_soc.cli.restore_signal_handlers"),
        patch("ai_soc.cli.WindowMonitor") as monitor_class,
    ):
        cli.main(["--log", "a", "--groq-key", "k"])

    assert tailer.follow.call_args.kwargs["on_idle"] == monitor_class.return_value.tick
