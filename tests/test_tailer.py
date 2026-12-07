"""LogTailer: bytes inválidos, rotación sin pérdida de líneas y truncado."""

from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

from hawksift.services.tailer import LogTailer


class _Stop(Exception):
    """Fin del guion de la prueba."""


def _run(path: Path, actions: list[Callable[[], None]]) -> list[str]:
    """Sigue ``path`` ejecutando una acción en cada espera (sin datos nuevos).

    Las esperas reales se sustituyen por un guion determinista: cada vez que el
    tailer no encuentra datos y va a dormir, se ejecuta la siguiente acción; al
    agotarlas se detiene. Una línea que el tailer no lea nunca aparece en la salida.
    """
    script = iter(actions)

    def fake_sleep(_seconds: float) -> None:
        action = next(script, None)
        if action is None:
            raise _Stop
        action()

    lines: list[str] = []
    with patch("hawksift.services.tailer.time.sleep", side_effect=fake_sleep):
        try:
            for line in LogTailer(path, poll_interval=0.01).follow():
                lines.append(line)
        except _Stop:
            pass
    return lines


def _append(path: Path, data: bytes) -> Callable[[], None]:
    def action() -> None:
        with path.open("ab") as file:
            file.write(data)

    return action


def test_invalid_utf8_bytes_are_replaced_instead_of_crashing(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"
    path.touch()

    lines = _run(path, [_append(path, b"Failed password \xff\xfe from 203.0.113.1\nnext\n")])

    assert lines == ["Failed password �� from 203.0.113.1\n", "next\n"]


def test_first_open_skips_history_but_rotated_file_is_read_from_start(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"
    path.write_text("historic line\n", encoding="utf-8")

    def rotate_with_content() -> None:
        # Línea escrita en el archivo antiguo justo antes de rotarlo.
        _append(path, b"before-rotation\n")()
        path.rename(tmp_path / "auth.log.1")
        # El nuevo archivo ya tiene líneas cuando el tailer detecta la rotación.
        path.write_text("rotated-1\nrotated-2\n", encoding="utf-8")

    lines = _run(path, [_append(path, b"live\n"), rotate_with_content])

    assert lines == ["live\n", "before-rotation\n", "rotated-1\n", "rotated-2\n"]


def test_truncated_file_is_read_again_from_start(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"
    path.touch()

    def truncate_and_write() -> None:
        # copytruncate: mismo inodo, tamaño menor que la posición actual.
        with path.open("w", encoding="utf-8") as file:
            file.write("after-truncate\n")

    lines = _run(path, [_append(path, b"aaaaaaaaaa\nbbbbbbbbbb\n"), truncate_and_write])

    assert lines == ["aaaaaaaaaa\n", "bbbbbbbbbb\n", "after-truncate\n"]


def test_waits_for_missing_file_then_reads_it_from_start(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"

    lines = _run(path, [lambda: path.write_text("first\n", encoding="utf-8")])

    # El archivo no existía al arrancar: todo su contenido es nuevo y no se omite.
    assert lines == ["first\n"]


def test_on_idle_is_called_whenever_there_is_no_new_data(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"
    path.touch()
    idle_calls: list[int] = []
    lines: list[str] = []
    script = iter([_append(path, b"one\n"), lambda: None])

    def fake_sleep(_seconds: float) -> None:
        action = next(script, None)
        if action is None:
            raise _Stop
        action()

    with patch("hawksift.services.tailer.time.sleep", side_effect=fake_sleep):
        try:
            for line in LogTailer(path, poll_interval=0.01).follow(
                on_idle=lambda: idle_calls.append(len(lines))
            ):
                lines.append(line)
        except _Stop:
            pass

    assert lines == ["one\n"]
    assert idle_calls == [0, 1, 1]  # antes de cada espera sin datos
