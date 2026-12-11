"""Startup recovery: scans left pending/running by a dead process are failed."""

from collections.abc import Callable
from datetime import UTC, datetime

from fastapi.testclient import TestClient

from netpqc.db import session as db_session
from netpqc.db.models import Host, Scan, ScanHost, ScanStatus
from netpqc.db.session import INTERRUPTED_NOTE, fail_interrupted_scans

ClientFactory = Callable[..., TestClient]


def _add_scan(status: ScanStatus, *, evaluated: bool, first_octet: int = 11) -> int:
    """A scan as a crashed process would leave it: one host done, one not reached."""
    with db_session.new_session() as db:
        scan = Scan(targets=["198.51.100.0/30"], status=status)
        done = ScanHost(host=Host(address=f"198.51.100.{first_octet}"))
        if evaluated:
            done.evaluated_at = datetime.now(UTC)
        scan.scan_hosts = [done, ScanHost(host=Host(address=f"198.51.100.{first_octet + 1}"))]
        db.add(scan)
        db.commit()
        return scan.id


def test_restart_fails_pending_and_running_scans(make_client: ClientFactory) -> None:
    first = make_client()
    completed = first.post("/scan", json={"targets": ["192.0.2.10"]}).json()["scan_id"]
    running = _add_scan(ScanStatus.RUNNING, evaluated=True)
    pending = _add_scan(ScanStatus.PENDING, evaluated=False, first_octet=21)

    restarted = make_client()  # lifespan runs init_db again, like a process restart

    for scan_id in (running, pending):
        scan = restarted.get(f"/scans/{scan_id}").json()
        assert scan["status"] == "failed"
        assert scan["error"] == INTERRUPTED_NOTE
        assert scan["finished_at"] is not None
    hosts = restarted.get(f"/scans/{running}").json()["hosts"]
    # The host that finished keeps its result; the one never reached is marked.
    assert [h["error"] for h in hosts] == [None, INTERRUPTED_NOTE]

    untouched = restarted.get(f"/scans/{completed}").json()
    assert (untouched["status"], untouched["error"]) == ("completed", None)


def test_recovery_is_idempotent(client: TestClient) -> None:
    _add_scan(ScanStatus.RUNNING, evaluated=False)
    with db_session.get_engine().begin() as connection:
        assert fail_interrupted_scans(connection) == 1
        assert fail_interrupted_scans(connection) == 0
