import logging

from database import SessionLocal
from pipeline import AnalysisPipeline, PipelineError
import crud


logger = logging.getLogger(__name__)


def run_analysis_task(
    job_id: str,
    source_code: str,
    pipeline: AnalysisPipeline,
    session_factory=SessionLocal
):
    db = session_factory()

    try:
        crud.update_analysis_job(
            db,
            job_id,
            status="RUNNING"
        )

        report = pipeline.run(source_code)

        saved_report = crud.create_report(
            db,
            report,
            commit=False
        )

        crud.update_analysis_job(
            db,
            job_id,
            status="COMPLETED",
            report_id=saved_report.id
        )

    except PipelineError as exc:
        db.rollback()

        crud.update_analysis_job(
            db,
            job_id,
            status="FAILED",
            error_message=f"Analysis failed at stage: {exc.stage}"
        )

    except Exception:
        db.rollback()

        logger.error(
            "Unexpected analysis failure for job %s",
            job_id
        )

        crud.update_analysis_job(
            db,
            job_id,
            status="FAILED",
            error_message="Internal analysis error"
        )

    finally:
        db.close()
