"""Data contracts of the SOC domain."""

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field
from pydantic.networks import IPvAnyAddress

# Spanish values used up to 0.3.0. ``SeverityEnum.parse`` still accepts them so existing
# scripts (``--min-severity Media``) and databases keep working; remove them in 0.5.
LEGACY_SEVERITY_ALIASES = {
    "Baja": "Low",
    "Media": "Medium",
    "Alta": "High",
    "Crítica": "Critical",
}


class SeverityEnum(str, Enum):
    """Normalized severity of a threat."""

    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    @property
    def rank(self) -> int:
        """Position in the order of seriousness (Low=0 … Critical=3).

        Use this property to compare: since it inherits from ``str``, ``<`` compares the
        text alphabetically ("Critical" < "High").
        """
        return list(type(self)).index(self)

    @classmethod
    def parse(cls, value: str) -> "SeverityEnum":
        """Reads a severity, case-insensitively, accepting the legacy Spanish values."""
        text = value.strip()
        text = next(
            (new for old, new in LEGACY_SEVERITY_ALIASES.items() if old.lower() == text.lower()),
            text,
        )
        for severity in cls:
            if severity.value.lower() == text.lower():
                return severity
        raise ValueError(f"unknown severity: {value!r}")

    @staticmethod
    def is_legacy(value: str) -> bool:
        """Tells whether ``value`` is one of the Spanish values used up to 0.3.0."""
        return value.strip().lower() in {old.lower() for old in LEGACY_SEVERITY_ALIASES}


class ThreatItem(BaseModel):
    """Detected and validated threat."""

    model_config = ConfigDict(extra="forbid")

    ip: IPvAnyAddress
    type: str = Field(min_length=1)
    severity: SeverityEnum


class ThreatReport(BaseModel):
    """Structured threat report."""

    model_config = ConfigDict(extra="forbid")

    threats: list[ThreatItem]


class DatabaseRecord(BaseModel):
    """Persisted record of a threat."""

    model_config = ConfigDict(extra="forbid")

    id: int | None = None
    ip: IPvAnyAddress
    country: str = Field(min_length=1)
    type: str = Field(min_length=1)
    severity: SeverityEnum
    expires_at: datetime
    active: bool
