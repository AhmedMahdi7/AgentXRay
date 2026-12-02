from fastapi import FastAPI, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from database import SessionLocal
from schemas import ReportSchema, AnalysisRequest
from pipeline import AnalysisPipeline, PipelineError
import crud

app = FastAPI(title="AgentXRay Backend")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@app.get("/")
def root():
    return {"message": "AgentXRay Backend is running!"}


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.post("/reports", status_code=201)
def create_report(data: ReportSchema, db: Session = Depends(get_db)):
    report = crud.create_report(db, data)

    return {
        "message": "Report saved successfully",
        "report_id": report.id,
        "findings_count": report.findings_count
    }


@app.get("/reports")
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


@app.get("/reports/{report_id}")
def get_report(report_id: int, db: Session = Depends(get_db)):
    report = crud.get_report(db, report_id)

    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")

    return report.raw_report


@app.get("/reports/{report_id}/findings")
def get_findings(report_id: int, db: Session = Depends(get_db)):
    report = crud.get_report(db, report_id)

    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")

    return crud.get_findings(db, report_id) 

def get_pipeline() -> AnalysisPipeline:
    raise HTTPException(
        status_code=503,
        detail="Analysis pipeline is not configured yet"
    )


@app.post("/analyze", status_code=201)
def analyze(
    data: AnalysisRequest,
    db: Session = Depends(get_db),
    pipeline: AnalysisPipeline = Depends(get_pipeline)
):
    try:
        report = pipeline.run(data.source_code)

    except PipelineError as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Analysis failed at stage: {exc.stage}"
        ) from exc

    saved_report = crud.create_report(db, report)

    return {
        "message": "Analysis completed successfully",
        "report_id": saved_report.id,
        "findings_count": saved_report.findings_count
    }