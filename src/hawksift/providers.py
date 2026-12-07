"""Elección del analizador a partir de ``--llm proveedor[:modelo]``.

``heuristic`` no usa LLM. ``groq`` usa el ``GroqThreatDetector`` de siempre (con su
modelo por defecto si no se indica otro). El resto de proveedores comparten el
adaptador compatible con la API de OpenAI.
"""

from __future__ import annotations

import argparse
import logging
import os
from dataclasses import dataclass

from hawksift.adapters.llm import GroqThreatDetector
from hawksift.adapters.openai_compat import PROVIDERS, OpenAICompatibleDetector, is_loopback_url
from hawksift.domain.ports import ThreatDetector

LOGGER = logging.getLogger(__name__)

PROVIDER_NAMES = ("heuristic", "groq", *PROVIDERS)


@dataclass(frozen=True)
class LLMSpec:
    provider: str
    model: str | None = None

    def __str__(self) -> str:
        return f"{self.provider}:{self.model}" if self.model else self.provider


def parse_llm_spec(value: str) -> LLMSpec:
    """Interpreta ``proveedor[:modelo]``; el modelo puede contener ``:`` (``qwen3.5:9b``)."""
    provider, _, model = value.partition(":")
    if provider not in PROVIDER_NAMES:
        raise argparse.ArgumentTypeError(
            f"proveedor desconocido '{provider}' (usa: {', '.join(PROVIDER_NAMES)})"
        )
    if provider == "heuristic" and model:
        raise argparse.ArgumentTypeError("heuristic no admite modelo")
    if provider in PROVIDERS and not model:
        raise argparse.ArgumentTypeError(f"indica el modelo: {provider}:<modelo>")
    return LLMSpec(provider, model or None)


@dataclass(frozen=True)
class Credentials:
    groq_key: str | None = None
    llm_key: str | None = None
    llm_url: str | None = None
    timeout: float = 60.0


def build_detector(spec: LLMSpec, credentials: Credentials) -> ThreatDetector | None:
    """Construye el detector o termina con un mensaje claro si falta configuración."""
    if spec.provider == "heuristic":
        return None
    if spec.provider == "groq":
        if not credentials.groq_key:
            raise SystemExit("Falta GROQ_API_KEY. Configura la variable de entorno.")
        if spec.model is None:
            return GroqThreatDetector(credentials.groq_key)
        return GroqThreatDetector(credentials.groq_key, model=spec.model)

    provider = PROVIDERS[spec.provider]
    base_url = credentials.llm_url or provider.base_url
    if base_url is None:
        raise SystemExit(f"--llm {spec.provider} necesita --llm-url")
    api_key = credentials.llm_key or (os.getenv(provider.key_env) if provider.key_env else None)
    if spec.provider == "openrouter" and not api_key:
        raise SystemExit("Falta OPENROUTER_API_KEY (o --llm-key).")
    if not is_loopback_url(base_url):
        LOGGER.warning(
            "El LLM no está en esta máquina: la evidencia saneada saldrá hacia él",
            extra={"llm_url": base_url, "provider": spec.provider},
        )
    # parse_llm_spec exige modelo para estos proveedores; el adaptador rechaza uno vacío.
    return OpenAICompatibleDetector(
        base_url, spec.model or "", api_key=api_key, timeout=credentials.timeout
    )


def close_detector(detector: ThreatDetector | None) -> None:
    """Libera la conexión HTTP del detector, si tiene."""
    close = getattr(detector, "close", None)
    if callable(close):
        close()
