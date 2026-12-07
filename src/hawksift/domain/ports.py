"""Puertos del dominio: lo que los servicios esperan de la infraestructura."""

from typing import Protocol

from hawksift.domain.models import ThreatReport


class ThreatDetector(Protocol):
    """Clasifica evidencia ya saneada y devuelve un informe validado."""

    def analyze(self, evidence: str) -> ThreatReport: ...
