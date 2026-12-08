"""Orquestación del análisis LLM y su fallback heurístico."""

import logging
from collections.abc import Iterable, Mapping, Sequence

from hawksift.adapters.database import DatabaseManager
from hawksift.adapters.firewall.base import FirewallAdapter
from hawksift.adapters.geo import GeoIPProvider
from hawksift.domain.models import SeverityEnum, ThreatReport
from hawksift.domain.ports import ThreatDetector
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.sanitizer import LogSanitizer
from hawksift.services.whitelist import IPAddress, Whitelist, normalize_ip

LOGGER = logging.getLogger(__name__)


class SOCAnalyzer:
    """Analiza evidencia con LLM y activa fallback ante fallos de inferencia.

    Con ``detector=None`` no hay LLM: se usa directamente el motor heurístico.
    """

    def __init__(
        self,
        detector: ThreatDetector | None,
        fallback: HeuristicFallbackAnalyzer,
        sanitizer: LogSanitizer,
        database: DatabaseManager,
        firewall: FirewallAdapter,
        geoip: GeoIPProvider,
        whitelist: Whitelist | Iterable[str],
        ban_time_hours: int,
        auto_block: bool = False,
        dry_run: bool = False,
        min_severity: SeverityEnum = SeverityEnum.MEDIA,
    ) -> None:
        self.detector = detector
        self.fallback = fallback
        self.sanitizer = sanitizer
        self.database = database
        self.firewall = firewall
        self.geoip = geoip
        self.whitelist = whitelist if isinstance(whitelist, Whitelist) else Whitelist(whitelist)
        self.ban_time_hours = ban_time_hours
        self.auto_block = auto_block
        self.dry_run = dry_run
        self.min_severity = min_severity

    def analyze(
        self,
        raw_logs: Mapping[str, Sequence[str]],
        context: Mapping[str, str] | None = None,
    ) -> ThreatReport:
        """Sanitiza, agrega y clasifica logs con fallback resiliente.

        ``context`` son notas de HawkSift por IP (ver ``LogSanitizer``); el motor
        heurístico no las usa.
        """
        if self.detector is None:
            return self.fallback.analyze(raw_logs)
        safe_logs = {ip: list(lines) for ip, lines in raw_logs.items()}
        evidence = self.sanitizer.wrap_untrusted_content(safe_logs, context)
        try:
            return self.detector.analyze(evidence)
        except Exception as error:
            LOGGER.warning(
                "LLM inaccesible o cuota excedida. Activando motor heurístico de contingencia.",
                extra={"error": str(error)},
            )
        # Fuera del ``except``: si el fallback falla, su traceback no debe arrastrar el
        # error del LLM, que puede contener la clave API.
        return self.fallback.analyze(raw_logs)

    @staticmethod
    def _evidence_ips(raw_logs: Mapping[str, Sequence[str]]) -> set[IPAddress]:
        """IPs normalizadas presentes como claves de la evidencia."""
        return {address for key in raw_logs if (address := normalize_ip(key)) is not None}

    def process(
        self,
        raw_logs: Mapping[str, Sequence[str]],
        context: Mapping[str, str] | None = None,
    ) -> dict[str, list[str]]:
        """Procesa amenazas validadas y aplica la respuesta configurada.

        Solo se actúa sobre IPs que aparecen como claves de ``raw_logs``: una IP
        propuesta por el LLM (o por el fallback) que no esté en la evidencia se
        descarta, para que una prompt injection no pueda provocar bloqueos arbitrarios.
        """
        actions: list[str] = []
        evidence_ips = self._evidence_ips(raw_logs)
        for threat in self.analyze(raw_logs, context).amenazas:
            address = normalize_ip(threat.ip)
            if address is None or address not in evidence_ips:
                actions.append(f"Descartada (no está en la evidencia): {threat.ip}")
                LOGGER.warning(
                    "IP propuesta por el analizador descartada: no está en la evidencia",
                    extra={"ip": str(threat.ip), "tipo": threat.tipo},
                )
                continue
            ip = str(address)
            if ip in self.whitelist:
                actions.append(f"Ignorada (Whitelist): {ip}")
                continue
            if threat.severidad.rank < self.min_severity.rank:
                actions.append(
                    f"Ignorada (severidad {threat.severidad.value} < mínimo "
                    f"{self.min_severity.value}): {ip}"
                )
                LOGGER.info(
                    "Amenaza por debajo de la severidad mínima",
                    extra={
                        "ip": ip,
                        "severity": threat.severidad.value,
                        "min_severity": self.min_severity.value,
                    },
                )
                continue
            if self.dry_run or not self.auto_block:
                actions.append(f"Simulada: {ip} - {threat.tipo}")
                LOGGER.info("Acción simulada", extra={"ip": ip, "tipo": threat.tipo})
                continue

            country = self.geoip.get_country(ip)
            if not self.firewall.block_ip(ip):
                actions.append(f"Error de firewall: {ip}")
                continue
            self.database.registrar_amenaza(
                ip,
                country,
                threat.tipo,
                threat.severidad.value,
                self.ban_time_hours,
            )
            actions.append(f"Bloqueada: {ip} ({country}) - {threat.tipo}")
            LOGGER.info(
                "IP bloqueada",
                extra={"ip": ip, "country": country, "severity": threat.severidad.value},
            )
        return {"acciones_ejecutadas": actions}


AnalyzerService = SOCAnalyzer
