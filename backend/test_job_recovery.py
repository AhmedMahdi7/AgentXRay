from datetime import datetime, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

import crud
from database import Base, get_test_engine
from main import create_app
from models import AnalysisJob, Report


@pytest.fixture
def session_factory():
    engine = get_test_engine()

    try:
        Base.metadata.create_all(bind=engine)
        yield sessionmaker(bind=engine)
    finally:
        engine.dispose()


def test_job_recovery(session_factory):
    now = datetime.now(timezone.utc)
    ids = {
        status: str(uuid4())
        for status in (
            "PENDING", "RUNNING", "COMPLETED", "FAILED"
        )
    }

    report_id = None

    try:
        with session_factory() as db:
            report = Report(
                report_version="test",
                analysis_complete=False,
                coverage_status="NOT_MEASURED",
                findings_count=0,
                raw_report={}
            )
            db.add(report)
            db.flush()
            report_id = report.id

            for status, job_id in ids.items():
                db.add(AnalysisJob(
                    id=job_id,
                    status=status,
                    started_at=(
                        None if status == "PENDING" else now
                    ),
                    completed_at=(
                        now if status in (
                            "COMPLETED", "FAILED"
                        ) else None
                    ),
                    report_id=(
                        report_id if status == "COMPLETED"
                        else None
                    ),
                    error_message=(
                        "Original failure"
                        if status == "FAILED" else None
                    )
                ))

            db.commit()

        app = create_app(
            recovery_session_factory=session_factory,
            recover_jobs=True
        )

        with TestClient(app) as client:
            assert client.get("/health").status_code == 200

        with session_factory() as db:
            recovered_times = {}

            for status in ("PENDING", "RUNNING"):
                job = crud.get_analysis_job(db, ids[status])

                assert job.status == "FAILED"
                assert job.completed_at is not None
                assert job.report_id is None
                assert "server restart" in job.error_message
                assert job.started_at == (
                    None if status == "PENDING" else now
                )

                recovered_times[status] = job.completed_at

            completed = crud.get_analysis_job(
                db, ids["COMPLETED"]
            )
            assert completed.status == "COMPLETED"
            assert completed.report_id == report_id
            assert completed.completed_at == now
            assert completed.error_message is None

            failed = crud.get_analysis_job(db, ids["FAILED"])
            assert failed.status == "FAILED"
            assert failed.error_message == "Original failure"
            assert failed.completed_at == now

            assert crud.get_report(db, report_id) is not None
            assert crud.recover_interrupted_jobs(db) == 0

        with session_factory() as db:
            for status in ("PENDING", "RUNNING"):
                job = crud.get_analysis_job(db, ids[status])
                assert job.completed_at == recovered_times[status]

    finally:
        with session_factory() as db:
            db.query(AnalysisJob).filter(
                AnalysisJob.id.in_(list(ids.values()))
            ).delete(synchronize_session=False)

            if report_id is not None:
                report = db.get(Report, report_id)
                if report is not None:
                    db.delete(report)

            db.commit()


def test_recovery_rollback():
    from unittest.mock import Mock

    db = Mock()
    db.commit.side_effect = RuntimeError("Database failure")

    with pytest.raises(RuntimeError, match="Database failure"):
        crud.recover_interrupted_jobs(db)

    db.rollback.assert_called_once()
