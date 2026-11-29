"""
Dedicated PostgreSQL-backed background worker process (`python -m app.worker`).

Supports:
- Independent heartbeat thread (keeps heartbeat fresh while idle or executing jobs)
- `FOR UPDATE SKIP LOCKED` job claiming with stale-lease recovery
- Graceful SIGTERM / SIGINT shutdown without marking unfinished jobs as succeeded
- `--healthcheck` CLI mode for Docker health checks
"""
from __future__ import annotations

import argparse
import logging
import os
import signal
import socket
import sys
import threading
from typing import Callable

from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import SessionLocal
from app.services.worker_jobs import (
    JOB_HANDLERS,
    abort_job_on_shutdown,
    claim_next_due_job,
    complete_job_failure,
    complete_job_success,
    ensure_scheduled_jobs,
    is_worker_healthy,
    upsert_worker_heartbeat,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger(__name__)


def build_worker_id() -> str:
    return f"{socket.gethostname()}:{os.getpid()}"


class _HeartbeatTracker:
    """Thread-safe container for the worker's current job key and heartbeat loop."""

    def __init__(
        self,
        *,
        worker_id: str,
        session_factory: Callable[[], Session],
        interval_seconds: int,
        stop_event: threading.Event,
    ) -> None:
        self.worker_id = worker_id
        self.session_factory = session_factory
        self.interval_seconds = max(1, interval_seconds)
        self.stop_event = stop_event
        self._lock = threading.Lock()
        self._current_job_key: str | None = None
        self._thread: threading.Thread | None = None

    def set_current_job(self, job_key: str | None) -> None:
        with self._lock:
            self._current_job_key = job_key

    def get_current_job(self) -> str | None:
        with self._lock:
            return self._current_job_key

    def beat_once(self, *, status: str = "running") -> None:
        db = self.session_factory()
        try:
            upsert_worker_heartbeat(
                db,
                worker_id=self.worker_id,
                status=status,
                current_job_key=self.get_current_job(),
            )
        except Exception:
            logger.exception("worker_heartbeat_error worker_id=%s", self.worker_id)
            db.rollback()
        finally:
            db.close()

    def _loop(self) -> None:
        while not self.stop_event.wait(self.interval_seconds):
            self.beat_once(status="running")

    def start(self) -> None:
        self.beat_once(status="running")
        self._thread = threading.Thread(target=self._loop, name="worker-heartbeat", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._thread is not None:
            self._thread.join(timeout=5)
        self.set_current_job(None)
        self.beat_once(status="stopped")


def run_next_due_job(
    session_factory: Callable[[], Session],
    *,
    worker_id: str,
    stop_event: threading.Event,
    heartbeat: _HeartbeatTracker | None = None,
) -> bool:
    """
    Claim and execute at most one due scheduled job.
    Returns True if a job was claimed and processed, False otherwise.
    """
    settings = get_settings()
    db = session_factory()
    claimed: tuple[str, str] | None = None
    try:
        claimed = claim_next_due_job(
            db,
            worker_id=worker_id,
            lease_seconds=settings.WORKER_LEASE_SECONDS,
        )
        if claimed is None:
            return False

        job_key, execution_id = claimed
        if stop_event.is_set():
            abort_job_on_shutdown(db, job_key=job_key, execution_id=execution_id)
            return False

        if heartbeat is not None:
            heartbeat.set_current_job(job_key)

        handler = JOB_HANDLERS.get(job_key)
        if handler is None:
            complete_job_failure(
                db,
                job_key=job_key,
                execution_id=execution_id,
                error=f"No handler registered for job_key={job_key}",
            )
            return True

        try:
            records_processed = handler(db)
            complete_job_success(
                db,
                job_key=job_key,
                execution_id=execution_id,
                records_processed=records_processed,
            )
            logger.info(
                "worker_job_succeeded job_key=%s records_processed=%d",
                job_key,
                records_processed,
            )
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)) or stop_event.is_set():
                abort_job_on_shutdown(db, job_key=job_key, execution_id=execution_id)
                logger.warning("worker_job_aborted_on_shutdown job_key=%s", job_key)
                if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                    raise
            else:
                db.rollback()
                complete_job_failure(
                    db,
                    job_key=job_key,
                    execution_id=execution_id,
                    error=exc,
                )
                logger.warning("worker_job_failed job_key=%s", job_key)
        return True
    finally:
        if heartbeat is not None:
            heartbeat.set_current_job(None)
        db.close()


def run_worker(
    *,
    session_factory: Callable[[], Session] = SessionLocal,
    stop_event: threading.Event | None = None,
    install_signal_handlers: bool = True,
) -> None:
    settings = get_settings()
    if not settings.WORKER_ENABLED:
        logger.info("WORKER_ENABLED is false; exiting cleanly.")
        return

    shutdown_event = stop_event or threading.Event()
    worker_id = build_worker_id()

    if install_signal_handlers:
        def _handle_signal(signum, _frame):
            logger.info("worker_shutdown_signal_received signal=%s worker_id=%s", signum, worker_id)
            shutdown_event.set()

        signal.signal(signal.SIGTERM, _handle_signal)
        signal.signal(signal.SIGINT, _handle_signal)

    db = session_factory()
    try:
        ensure_scheduled_jobs(db)
    finally:
        db.close()

    heartbeat = _HeartbeatTracker(
        worker_id=worker_id,
        session_factory=session_factory,
        interval_seconds=settings.WORKER_HEARTBEAT_INTERVAL_SECONDS,
        stop_event=shutdown_event,
    )
    heartbeat.start()
    logger.info("worker_started worker_id=%s", worker_id)

    try:
        while not shutdown_event.is_set():
            did_work = run_next_due_job(
                session_factory,
                worker_id=worker_id,
                stop_event=shutdown_event,
                heartbeat=heartbeat,
            )
            if not did_work:
                shutdown_event.wait(settings.WORKER_POLL_INTERVAL_SECONDS)
    finally:
        heartbeat.stop()
        logger.info("worker_stopped worker_id=%s", worker_id)


def run_healthcheck(session_factory: Callable[[], Session] = SessionLocal) -> int:
    db = session_factory()
    try:
        return 0 if is_worker_healthy(db) else 1
    except Exception:
        logger.exception("worker_healthcheck_error")
        return 1
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Infora Digital Shield background worker")
    parser.add_argument(
        "--healthcheck",
        action="store_true",
        help="Verify worker heartbeat liveness in PostgreSQL and exit 0/1.",
    )
    args = parser.parse_args(argv)
    if args.healthcheck:
        return run_healthcheck()
    run_worker()
    return 0


if __name__ == "__main__":
    sys.exit(main())
