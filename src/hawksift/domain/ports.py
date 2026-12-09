"""Domain ports: what the services expect from the infrastructure."""

from typing import Protocol

from hawksift.domain.models import ThreatReport


class ThreatDetector(Protocol):
    """Classifies already sanitized evidence and returns a validated report."""

    def analyze(self, evidence: str) -> ThreatReport: ...
