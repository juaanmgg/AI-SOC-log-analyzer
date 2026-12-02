"""Empaquetado: la imagen Docker instala el paquete y arranca la CLI modular."""

import json
import logging
import re
from pathlib import Path

import pytest

from ai_soc.services.whitelist import Whitelist

ROOT = Path(__file__).resolve().parents[1]


def _dockerfile_instructions() -> list[str]:
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]


def test_dockerfile_installs_package_and_uses_module_entrypoint() -> None:
    instructions = _dockerfile_instructions()

    assert "RUN pip install --no-cache-dir ." in instructions
    entrypoints = [line for line in instructions if line.startswith("ENTRYPOINT")]
    assert len(entrypoints) == 1
    assert json.loads(entrypoints[0].removeprefix("ENTRYPOINT")) == ["python", "-m", "ai_soc.cli"]


def test_dockerfile_copies_sources_before_installing() -> None:
    instructions = _dockerfile_instructions()
    install = instructions.index("RUN pip install --no-cache-dir .")
    copies = [i for i, line in enumerate(instructions) if re.match(r"COPY\s+(src|\.)\s", line)]

    assert copies and min(copies) < install


def test_whitelist_example_loads_without_warnings(caplog: pytest.LogCaptureFixture) -> None:
    path = ROOT / "whitelist.example.txt"
    assert path.is_file()

    with caplog.at_level(logging.WARNING):
        whitelist = Whitelist.from_file(path)

    assert caplog.records == []
    assert "192.168.1.1" in whitelist
