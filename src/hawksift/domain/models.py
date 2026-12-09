"""Data contracts of the SOC domain."""

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field
from pydantic.networks import IPvAnyAddress


class SeverityEnum(str, Enum):
    """Normalized severity of a threat (values stay in Spanish: they are the data contract)."""

    BAJA = "Baja"
    MEDIA = "Media"
    ALTA = "Alta"
    CRITICA = "Crítica"

    @property
    def rank(self) -> int:
        """Position in the order of seriousness (Baja=0 … Crítica=3).

        Use this property to compare: since it inherits from ``str``, ``<`` compares the
        text alphabetically ("Alta" < "Baja").
        """
        return list(type(self)).index(self)


class ThreatItem(BaseModel):
    """Detected and validated threat."""

    model_config = ConfigDict(extra="forbid")

    ip: IPvAnyAddress
    tipo: str = Field(min_length=1)
    severidad: SeverityEnum


class ThreatReport(BaseModel):
    """Structured threat report."""

    model_config = ConfigDict(extra="forbid")

    amenazas: list[ThreatItem]


class DatabaseRecord(BaseModel):
    """Persisted record of a threat."""

    model_config = ConfigDict(extra="forbid")

    id: int | None = None
    ip: IPvAnyAddress
    pais: str = Field(min_length=1)
    tipo: str = Field(min_length=1)
    severidad: SeverityEnum
    expira_en: datetime
    activo: bool
