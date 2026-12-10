import logging
import sqlite3
import time
from threading import Event
from unittest.mock import MagicMock

import pytest

from hawksift.services.rollback import RollbackWorker


def test_rollback_processes_success_and_logs_failed_unblock() -> None:
    database = MagicMock()
    database.obtener_ips_expiradas.return_value = ["203.0.113.1", "203.0.113.2"]
    firewall = MagicMock()
    firewall.unblock_ip.side_effect = [True, False]
    worker = RollbackWorker(database, firewall)

    worker._process_expired()

    database.marcar_desbloqueada.assert_called_once_with("203.0.113.1")
    assert firewall.unblock_ip.call_count == 2


def test_rollback_worker_starts_and_stops_daemon() -> None:
    database = MagicMock()
    database.obtener_ips_expiradas.return_value = []
    worker = RollbackWorker(database, MagicMock(), interval=0.01)

    worker.start()
    time.sleep(0.02)
    worker.start()
    worker.stop()
    worker.stop()

    assert database.obtener_ips_expiradas.call_count >= 1


def test_rollback_rejects_non_positive_interval() -> None:
    with pytest.raises(ValueError, match="positive"):
        RollbackWorker(MagicMock(), MagicMock(), interval=0)


def test_rollback_thread_survives_database_error(caplog: pytest.LogCaptureFixture) -> None:
    unblocked = Event()
    database = MagicMock()
    database.obtener_ips_expiradas.side_effect = [
        sqlite3.OperationalError("database is locked"),
        ["203.0.113.1"],
    ]
    database.marcar_desbloqueada.side_effect = lambda _ip: unblocked.set()
    # After the second pass the double runs out (StopIteration): it must survive that too.
    worker = RollbackWorker(database, MagicMock(), interval=0.01)

    with caplog.at_level(logging.ERROR, logger="hawksift.services.rollback"):
        worker.start()
        retried = unblocked.wait(timeout=5)
        worker.stop()

    assert retried
    database.marcar_desbloqueada.assert_called_once_with("203.0.113.1")
    assert caplog.records[0].exc_info is not None
