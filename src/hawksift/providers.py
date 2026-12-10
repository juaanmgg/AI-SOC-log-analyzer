"""Choice of analyzer from ``--llm provider[:model]``.

``heuristic`` uses no LLM. ``groq`` uses the usual ``GroqThreatDetector`` (with its
default model unless another one is given). The other providers share the
OpenAI-API-compatible adapter.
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
    """Parses ``provider[:model]``; the model may contain ``:`` (``qwen3.5:9b``)."""
    provider, _, model = value.partition(":")
    if provider not in PROVIDER_NAMES:
        raise argparse.ArgumentTypeError(
            f"unknown provider '{provider}' (use: {', '.join(PROVIDER_NAMES)})"
        )
    if provider == "heuristic" and model:
        raise argparse.ArgumentTypeError("heuristic does not take a model")
    if provider in PROVIDERS and not model:
        raise argparse.ArgumentTypeError(f"give the model: {provider}:<model>")
    return LLMSpec(provider, model or None)


@dataclass(frozen=True)
class Credentials:
    groq_key: str | None = None
    llm_key: str | None = None
    llm_url: str | None = None
    timeout: float = 60.0


def build_detector(spec: LLMSpec, credentials: Credentials) -> ThreatDetector | None:
    """Builds the detector, or exits with a clear message if configuration is missing."""
    if spec.provider == "heuristic":
        return None
    if spec.provider == "groq":
        if not credentials.groq_key:
            raise SystemExit("GROQ_API_KEY is missing. Set the environment variable.")
        if spec.model is None:
            return GroqThreatDetector(credentials.groq_key)
        return GroqThreatDetector(credentials.groq_key, model=spec.model)

    provider = PROVIDERS[spec.provider]
    base_url = credentials.llm_url or provider.base_url
    if base_url is None:
        raise SystemExit(f"--llm {spec.provider} needs --llm-url")
    api_key = credentials.llm_key or (os.getenv(provider.key_env) if provider.key_env else None)
    if spec.provider == "openrouter" and not api_key:
        raise SystemExit("OPENROUTER_API_KEY (or --llm-key) is missing.")
    if not is_loopback_url(base_url):
        LOGGER.warning(
            "The LLM is not on this machine: the sanitized evidence will be sent to it",
            extra={"llm_url": base_url, "provider": spec.provider},
        )
    # parse_llm_spec requires a model for these providers; the adapter rejects an empty one.
    return OpenAICompatibleDetector(
        base_url, spec.model or "", api_key=api_key, timeout=credentials.timeout
    )


def close_detector(detector: ThreatDetector | None) -> None:
    """Releases the detector's HTTP connection, if it has one."""
    close = getattr(detector, "close", None)
    if callable(close):
        close()
