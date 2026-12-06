import logging

from database import SessionLocal
from pipeline import AnalysisPipeline, PipelineError
from analysis_limiter import AnalysisLimiter
import crud


logger = logging.getLogger(__name__)


def run_analysis_task(
    job_id: str,
    source_code: str,
    pipeline: AnalysisPipeline,
    session_factory=SessionLocal,
    limiter: AnalysisLimiter | None = None,
    external_context=None
):
    db = None

    try:
        db = session_factory()

        crud.update_analysis_job(
            db,
            job_id,
            status="RUNNING"
        )

        report = pipeline.run(
            source_code,
            external_context=external_context
        )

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
        if db is not None:
            db.rollback()

            crud.update_analysis_job(
                db,
                job_id,
                status="FAILED",
                error_message=f"Analysis failed at stage: {exc.stage}"
            )

    except Exception:
        logger.exception(
            "Unexpected analysis failure for job %s",
            job_id
        )

        if db is not None:
            db.rollback()

            crud.update_analysis_job(
                db,
                job_id,
                status="FAILED",
                error_message="Internal analysis error"
            )

    finally:
        try:
            if db is not None:
                db.close()
        finally:
            if limiter is not None:
                limiter.release()
