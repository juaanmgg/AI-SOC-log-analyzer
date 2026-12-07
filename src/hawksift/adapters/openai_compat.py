"""Detector para cualquier servidor compatible con la API de chat de OpenAI.

Ollama, LM Studio, vLLM, llama.cpp, OpenRouter y Groq exponen ``/v1/chat/completions``
con ``response_format`` de tipo esquema JSON. Un solo adaptador, escrito con ``httpx``,
sirve para todos: cada proveedor es solo una URL y, si la necesita, una clave.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx
from pydantic import ValidationError
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential

from hawksift.adapters.llm import SYSTEM_PROMPT
from hawksift.domain.models import SeverityEnum, ThreatReport

LOGGER = logging.getLogger(__name__)

# Los modelos pequeños siguen mejor el esquema si además se lo describimos.
SCHEMA_HINT = """Responde solo con JSON de esta forma:
{"amenazas": [{"ip": "<IP de la evidencia>", "tipo": "<tipo de ataque>",
"severidad": "Baja|Media|Alta|Crítica"}]}
Incluye únicamente IPs con actividad maliciosa; si no hay ninguna, devuelve
{"amenazas": []}."""

THREAT_REPORT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "amenazas": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string"},
                    "tipo": {"type": "string"},
                    "severidad": {"type": "string", "enum": [s.value for s in SeverityEnum]},
                },
                "required": ["ip", "tipo", "severidad"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["amenazas"],
    "additionalProperties": False,
}

_CODE_FENCE = re.compile(r"^```(?:json)?\s*(?P<body>.*?)\s*```$", re.DOTALL)
_TRANSIENT_STATUS = {408, 429, 500, 502, 503, 504}


@dataclass(frozen=True)
class Provider:
    """URL por defecto de un proveedor y la variable de entorno de su clave."""

    base_url: str | None
    key_env: str | None


PROVIDERS: dict[str, Provider] = {
    "ollama": Provider("http://localhost:11434/v1", None),
    "lmstudio": Provider("http://localhost:1234/v1", None),
    "openrouter": Provider("https://openrouter.ai/api/v1", "OPENROUTER_API_KEY"),
    "custom": Provider(None, "LLM_API_KEY"),
}


def is_loopback_url(url: str) -> bool:
    """Indica si la URL apunta a esta misma máquina (los logs no salen de ella)."""
    host = urlparse(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_transient(error: BaseException) -> bool:
    if isinstance(error, (httpx.TransportError, TimeoutError)):
        return True
    if isinstance(error, httpx.HTTPStatusError):
        return error.response.status_code in _TRANSIENT_STATUS
    return False


class OpenAICompatibleDetector:
    """Clasifica evidencia con un servidor compatible con OpenAI y valida la respuesta."""

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str | None = None,
        timeout: float = 60.0,
        client: httpx.Client | None = None,
    ) -> None:
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url debe empezar por http:// o https://")
        if not model:
            raise ValueError("model es obligatorio")
        if timeout <= 0:
            raise ValueError("timeout debe ser positivo")
        self.base_url = base_url.rstrip("/")
        self.model = model
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self._client = client or httpx.Client(timeout=timeout)
        self._headers = headers

    def _payload(self, evidence: str) -> dict[str, Any]:
        return {
            "model": self.model,
            "temperature": 0,
            "stream": False,
            "messages": [
                {"role": "system", "content": f"{SYSTEM_PROMPT}\n\n{SCHEMA_HINT}"},
                {"role": "user", "content": evidence},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "ThreatReport", "schema": THREAT_REPORT_SCHEMA},
            },
        }

    @retry(
        retry=retry_if_exception(_is_transient),
        wait=wait_exponential(multiplier=0.5, min=0.5, max=4),
        stop=stop_after_attempt(3),
        reraise=True,
    )
    def analyze(self, evidence: str) -> ThreatReport:
        """Envía la evidencia saneada y devuelve un ``ThreatReport`` validado."""
        response = self._client.post(
            f"{self.base_url}/chat/completions",
            json=self._payload(evidence),
            headers=self._headers,
        )
        response.raise_for_status()
        try:
            content = response.json()["choices"][0]["message"]["content"]
            text = str(content).strip()
            fenced = _CODE_FENCE.match(text)
            return ThreatReport.model_validate_json(fenced["body"] if fenced else text)
        except (KeyError, IndexError, TypeError, ValueError, ValidationError) as error:
            LOGGER.error("El LLM devolvió una estructura inválida", extra={"model": self.model})
            raise RuntimeError("Respuesta estructurada inválida del LLM") from error

    def close(self) -> None:
        self._client.close()
