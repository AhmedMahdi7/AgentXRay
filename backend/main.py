from contextlib import asynccontextmanager

import os

from fastapi import (
    FastAPI,
    APIRouter,
    Depends,
    HTTPException,
    Query,
    BackgroundTasks,
    Request
)
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from database import SessionLocal
from schemas import (
    ReportSchema,
    AnalysisRequest,
    AnalysisJobCreated,
    AnalysisJobStatus
)
from pipeline import AnalysisPipeline, PipelineError
from analysis_tasks import run_analysis_task
from request_size_middleware import RequestSizeLimitMiddleware
from rate_limit_middleware import RateLimitMiddleware
from analysis_limiter import AnalysisLimiter
import crud


router = APIRouter()


# CORS configuration
allowed_origins = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ORIGINS",
        "http://localhost:3000,http://localhost:5173"
    ).split(",")
    if origin.strip()
]


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_session_factory():
    return SessionLocal


@router.get("/")
def root():
    return {"message": "AgentXRay Backend is running!"}


@router.get("/health")
def health():
    return {"status": "healthy"}


@router.post("/reports", status_code=201)
def create_report(data: ReportSchema, db: Session = Depends(get_db)):
    report = crud.create_report(db, data)

    return {
        "message": "Report saved successfully",
        "report_id": report.id,
        "findings_count": report.findings_count
    }


@router.get("/reports")
def get_reports(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=100),
    db: Session = Depends(get_db)
):
    reports = crud.get_reports(db, skip, limit)

    return [
        {
            "id": report.id,
            "report_version": report.report_version,
            "analysis_complete": report.analysis_complete,
            "coverage_status": report.coverage_status,
            "findings_count": report.findings_count
        }
        for report in reports
    ]


@router.get("/reports/{report_id}")
def get_report(report_id: int, db: Session = Depends(get_db)):
    report = crud.get_report(db, report_id)

    if report is None:
        raise HTTPException(
            status_code=404,
            detail="Report not found"
        )

    return {
        key: value
        for key, value in report.raw_report.items()
        if key != "original_analysis"
    }


@router.get("/reports/{report_id}/graph")
def get_report_graph(report_id: int, db: Session = Depends(get_db)):
    report = crud.get_report(db, report_id)

    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")

    analysis = report.raw_report.get("original_analysis")

    if analysis is None:
        raise HTTPException(
            status_code=409,
            detail="What-if requires a new analysis"
        )

    return {
        "nodes": [
            {
                "id": node["id"],
                "name": node["name"],
                "type": node["type"]
            }
            for node in analysis["nodes"]
        ],
        "relationships": [
            {
                "source": edge["source"],
                "target": edge["target"],
                "type": edge.get("type")
            }
            for edge in analysis["relationships"]
        ]
    }


@router.post("/reports/{report_id}/what-if")
def simulate_what_if(
    report_id: int,
    data: dict,
    request: Request,
    db: Session = Depends(get_db)
):
    from what_if_service import run_what_if, WhatIfChange
    from pydantic import ValidationError

    report = crud.get_report(db, report_id)

    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")

    analysis = report.raw_report.get("original_analysis")

    if analysis is None:
        raise HTTPException(
            status_code=409,
            detail="What-if requires a new analysis"
        )

    allowed_fields = {
        "change_id",
        "description",
        "removed_nodes",
        "removed_relationships"
    }

    if set(data) - allowed_fields:
        raise HTTPException(
            status_code=422,
            detail="Unsupported What-if fields"
        )

    try:
        change = WhatIfChange.model_validate(data)
    except ValidationError:
        raise HTTPException(
            status_code=422,
            detail="Invalid What-if change"
        )

    change_count = (
        len(change.removed_nodes)
        + len(change.removed_relationships)
    )

    if not 1 <= change_count <= 20:
        raise HTTPException(
            status_code=422,
            detail="Provide between 1 and 20 changes"
        )

    limiter = request.app.state.analysis_limiter

    if not limiter.acquire():
        raise HTTPException(
            status_code=503,
            detail="Analysis capacity reached. Try again later.",
            headers={"Retry-After": "5"}
        )

    try:
        return run_what_if(
            analysis,
            change,
            external_context=report.raw_report.get(
                "original_external_context"
            ),
        )
    except ValueError:
        raise HTTPException(
            status_code=422,
            detail="Invalid graph or What-if change"
        )
    finally:
        limiter.release()


@router.get("/reports/{report_id}/findings")
def get_findings(report_id: int, db: Session = Depends(get_db)):
    report = crud.get_report(db, report_id)

    if report is None:
        raise HTTPException(
            status_code=404,
            detail="Report not found"
        )

    findings = crud.get_findings(db, report_id)

    raw_findings = {
        item["finding_id"]: item
        for item in report.raw_report["findings"]
    }

    results = []

    for finding in findings:
        item = {
            column.name: getattr(finding, column.name)
            for column in finding.__table__.columns
        }

        raw_finding = raw_findings.get(
            finding.finding_id, {}
        )

        for field in (
            "ai_explanation",
            "dynamic_validation",
            "risk_assessment",
            "risk_indicators",
        ):
            if field in raw_finding:
                item[field] = raw_finding[field]

        results.append(item)

    return results


def get_pipeline() -> AnalysisPipeline:
    from pipeline_factory import create_analysis_pipeline

    try:
        return create_analysis_pipeline()
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Analysis pipeline initialization failed"
        )

@router.post("/analyze", status_code=201)
def analyze(
    data: AnalysisRequest,
    request: Request,
    db: Session = Depends(get_db),
    pipeline: AnalysisPipeline = Depends(get_pipeline)
):
    limiter = request.app.state.analysis_limiter

    if not limiter.acquire():
        raise HTTPException(
            status_code=503,
            detail="Analysis capacity reached. Try again later.",
            headers={"Retry-After": "5"}
        )

    try:
        report = pipeline.run(data.source_code, external_context=data.external_context)

        saved_report = crud.create_report(db, report)

        return {
            "message": "Analysis completed successfully",
            "report_id": saved_report.id,
            "findings_count": saved_report.findings_count
        }

    except PipelineError as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Analysis failed at stage: {exc.stage}"
        ) from exc

    finally:
        limiter.release()


@router.post(
    "/analysis-jobs",
    status_code=202,
    response_model=AnalysisJobCreated
)
def start_analysis_job(
    data: AnalysisRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    pipeline: AnalysisPipeline = Depends(get_pipeline),
    session_factory=Depends(get_session_factory)
):
    limiter = request.app.state.analysis_limiter

    if not limiter.acquire():
        raise HTTPException(
            status_code=503,
            detail="Analysis capacity reached. Try again later.",
            headers={"Retry-After": "5"}
        )

    try:
        job = crud.create_analysis_job(db)

        result = {
            "job_id": job.id,
            "status": "PENDING"
        }

        background_tasks.add_task(
            run_analysis_task,
            job.id,
            data.source_code,
            pipeline,
            session_factory,
            limiter,
            external_context=data.external_context
        )

        return result

    except BaseException:
        limiter.release()
        raise


@router.get(
    "/analysis-jobs/{job_id}",
    response_model=AnalysisJobStatus
)
def get_analysis_job_status(
    job_id: str,
    db: Session = Depends(get_db)
):
    job = crud.get_analysis_job(db, job_id)

    if job is None:
        raise HTTPException(
            status_code=404,
            detail="Analysis job not found"
        )

    return {
        "job_id": job.id,
        "status": job.status,
        "report_id": job.report_id,
        "error_message": job.error_message,
        "created_at": job.created_at,
        "started_at": job.started_at,
        "completed_at": job.completed_at
    }


# Application Factory
def create_app(
    title: str = "AgentXRay Backend",
    *,
    recovery_session_factory=SessionLocal,
    recover_jobs: bool = False
) -> FastAPI:

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        if recover_jobs:
            with recovery_session_factory() as db:
                crud.recover_interrupted_jobs(db)

        yield

    application = FastAPI(
        title=title,
        lifespan=lifespan
    )

    application.state.analysis_limiter = AnalysisLimiter(
        max_concurrent=2
    )

    application.add_middleware(RequestSizeLimitMiddleware)
    application.add_middleware(RateLimitMiddleware)

    application.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Authorization"]
    )

    application.include_router(router)

    return application


app = create_app(recover_jobs=True) 
