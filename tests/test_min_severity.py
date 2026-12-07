"""Umbral mínimo de severidad para bloquear (--min-severity)."""

import itertools
from unittest.mock import MagicMock, patch

import pytest

from hawksift import cli
from hawksift.adapters.firewall.base import FirewallAdapter
from hawksift.adapters.geo import GeoIPProvider
from hawksift.domain.models import SeverityEnum, ThreatItem, ThreatReport
from hawksift.services.analyzer import SOCAnalyzer
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.sanitizer import LogSanitizer

IP = "203.0.113.30"
ORDER = [SeverityEnum.BAJA, SeverityEnum.MEDIA, SeverityEnum.ALTA, SeverityEnum.CRITICA]


def _process(severity: SeverityEnum, **kwargs: object) -> tuple[dict[str, list[str]], MagicMock]:
    detector = MagicMock()
    detector.analyze.return_value = ThreatReport(
        amenazas=[ThreatItem(ip=IP, tipo="Fuerza Bruta", severidad=severity)]
    )
    firewall = MagicMock(spec=FirewallAdapter)
    firewall.block_ip.return_value = True
    geoip = MagicMock(spec=GeoIPProvider)
    geoip.get_country.return_value = "ES"
    analyzer = SOCAnalyzer(
        detector=detector,
        fallback=HeuristicFallbackAnalyzer(),
        sanitizer=LogSanitizer(),
        database=MagicMock(),
        firewall=firewall,
        geoip=geoip,
        whitelist=set(),
        ban_time_hours=1,
        auto_block=True,
        **kwargs,  # type: ignore[arg-type]
    )
    return analyzer.process({IP: ["Failed password from " + IP]}), firewall


def test_severity_rank_follows_enum_order_not_alphabetical() -> None:
    assert [severity.rank for severity in ORDER] == [0, 1, 2, 3]
    # Comparar los valores como texto daría "Alta" < "Baja": no debe usarse.
    assert SeverityEnum.ALTA.rank > SeverityEnum.BAJA.rank


@pytest.mark.parametrize(("minimum", "severity"), list(itertools.product(ORDER, ORDER)))
def test_blocks_only_at_or_above_minimum(minimum: SeverityEnum, severity: SeverityEnum) -> None:
    result, firewall = _process(severity, min_severity=minimum)

    if ORDER.index(severity) >= ORDER.index(minimum):
        firewall.block_ip.assert_called_once_with(IP)
    else:
        firewall.block_ip.assert_not_called()
        assert result["acciones_ejecutadas"] == [
            f"Ignorada (severidad {severity.value} < mínimo {minimum.value}): {IP}"
        ]


def test_default_minimum_is_media() -> None:
    low, low_firewall = _process(SeverityEnum.BAJA)
    _, medium_firewall = _process(SeverityEnum.MEDIA)

    low_firewall.block_ip.assert_not_called()
    assert low["acciones_ejecutadas"] == [f"Ignorada (severidad Baja < mínimo Media): {IP}"]
    medium_firewall.block_ip.assert_called_once_with(IP)


def test_below_minimum_is_not_reported_as_simulated() -> None:
    result, _ = _process(SeverityEnum.BAJA, dry_run=True)

    assert result["acciones_ejecutadas"] == [f"Ignorada (severidad Baja < mínimo Media): {IP}"]


def test_cli_min_severity_choices_and_default() -> None:
    parser = cli.build_parser()

    assert parser.parse_args(["--log", "a"]).min_severity == "Media"
    assert parser.parse_args(["--log", "a", "--min-severity", "Crítica"]).min_severity == "Crítica"
    with pytest.raises(SystemExit):
        parser.parse_args(["--log", "a", "--min-severity", "High"])


def test_cli_passes_min_severity_to_analyzer() -> None:
    tailer = MagicMock()
    tailer.follow.side_effect = cli.GracefulShutdown
    with (
        patch("hawksift.cli.setup_logging"),
        patch("hawksift.cli.DatabaseManager"),
        patch("hawksift.cli.UfwAdapter"),
        patch("hawksift.cli.HTTPXGeoIPAdapter"),
        patch("hawksift.providers.GroqThreatDetector"),
        patch("hawksift.cli.SOCAnalyzer") as analyzer_class,
        patch("hawksift.cli.RollbackWorker"),
        patch("hawksift.cli.LogTailer", return_value=tailer),
        patch("hawksift.cli.install_signal_handlers", return_value={}),
        patch("hawksift.cli.restore_signal_handlers"),
    ):
        cli.main(["--log", "a", "--groq-key", "k", "--min-severity", "Alta"])

    assert analyzer_class.call_args.kwargs["min_severity"] is SeverityEnum.ALTA
