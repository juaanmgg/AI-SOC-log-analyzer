"""Persistencia SQLite (migrado desde los tests de la fachada legacy)."""

import sqlite3

from hawksift.adapters.database import DatabaseManager


def test_database_manager_ciclo_completo(tmp_path) -> None:
    db = DatabaseManager(str(tmp_path / "threats.db"))
    db.registrar_amenaza("1.1.1.1", "ES", "Fuerza Bruta", "Alta", ban_time_hours=1)
    db.registrar_amenaza("2.2.2.2", "US", "DDoS", "Media", ban_time_hours=-1)
    db.registrar_amenaza("3.3.3.3", "RU", "Scanner", "Baja", ban_time_hours=-5)

    expiradas = db.obtener_ips_expiradas()
    assert "1.1.1.1" not in expiradas
    assert {"2.2.2.2", "3.3.3.3"} <= set(expiradas)

    db.marcar_desbloqueada("2.2.2.2")
    expiradas = db.obtener_ips_expiradas()
    assert "2.2.2.2" not in expiradas
    assert "3.3.3.3" in expiradas


def test_rollback_no_expira_ip_con_bloqueo_vigente(tmp_path) -> None:
    db = DatabaseManager(str(tmp_path / "threats.db"))
    db.registrar_amenaza("1.1.1.1", "US", "Scanner", "Media", ban_time_hours=-1)
    db.registrar_amenaza("1.1.1.1", "US", "Scanner", "Alta", ban_time_hours=1)

    assert db.obtener_ips_expiradas() == []


def test_registrar_amenaza_renueva_bloqueo_activo(tmp_path) -> None:
    db = DatabaseManager(str(tmp_path / "threats.db"))
    db.registrar_amenaza("8.8.8.8", "US", "Scanner", "Media", 1)
    db.registrar_amenaza("8.8.8.8", "US", "Scanner", "Alta", 2)

    with sqlite3.connect(tmp_path / "threats.db") as conn:
        total, severidad = conn.execute(
            "SELECT COUNT(*), MAX(severidad) FROM amenazas WHERE ip = ? AND activo = 1",
            ("8.8.8.8",),
        ).fetchone()

    assert total == 1
    assert severidad == "Alta"
