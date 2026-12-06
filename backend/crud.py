from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy.orm import Session

from models import Report, Finding, AnalysisJob
from schemas import ReportSchema


def create_report(
    db: Session,
    data: ReportSchema,
    commit: bool = True
):
    report = Report(
        report_version=data.report_version,
        analysis_complete=data.analysis_complete,
        coverage_status=data.coverage_status,
        findings_count=data.findings_count,
        raw_report=data.model_dump(mode="json")
    )

    for item in data.findings:
        finding = Finding(
            finding_id=item.finding_id,
            type=item.type,
            classification=item.classification,
            severity=item.severity,
            risk_score=item.risk_score,
            reason=item.reason,
            attack_path=item.attack_path,
            risk_assessment_status=item.risk_assessment_status,
            evidence_mapping=item.evidence_mapping,
            evidence_inventory=item.evidence_inventory,
            mitre_mapping=item.mitre_mapping
        )

        report.findings.append(finding)

    try:
        db.add(report)

        if commit:
            db.commit()
        else:
            db.flush()

        db.refresh(report)

    except Exception:
        db.rollback()
        raise

    return report


def get_reports(db: Session, skip: int = 0, limit: int = 100):
    return (
        db.query(Report)
        .order_by(Report.id.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )


def get_report(db: Session, report_id: int):
    return db.query(Report).filter(
        Report.id == report_id
    ).first()


def get_findings(db: Session, report_id: int):
    return db.query(Finding).filter(
        Finding.report_id == report_id
    ).order_by(Finding.id).all()


def create_analysis_job(db: Session):
    job = AnalysisJob(
        id=str(uuid4()),
        status="PENDING"
    )

    try:
        db.add(job)
        db.commit()
    except Exception:
        db.rollback()
        raise

    db.refresh(job)
    return job


def get_analysis_job(db: Session, job_id: str):
    return db.query(AnalysisJob).filter(
        AnalysisJob.id == job_id
    ).first()


def update_analysis_job(
    db: Session,
    job_id: str,
    status: str,
    report_id: int | None = None,
    error_message: str | None = None
):
    job = get_analysis_job(db, job_id)

    if job is None:
        raise ValueError("Analysis job not found")

    job.status = status
    job.report_id = report_id
    job.error_message = error_message

    if status == "RUNNING":
        job.started_at = datetime.now(timezone.utc)

    if status in ("COMPLETED", "FAILED"):
        job.completed_at = datetime.now(timezone.utc)

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise

    db.refresh(job)
    return job


def recover_interrupted_jobs(db: Session) -> int:
    try:
        recovered_count = (
            db.query(AnalysisJob)
            .filter(
                AnalysisJob.status.in_(("PENDING", "RUNNING"))
            )
            .update(
                {
                    AnalysisJob.status: "FAILED",
                    AnalysisJob.error_message: (
                        "Analysis interrupted by server restart. "
                        "Please submit a new analysis."
                    ),
                    AnalysisJob.completed_at: datetime.now(timezone.utc)
                },
                synchronize_session=False
            )
        )

        db.commit()
        return recovered_count

    except Exception:
        db.rollback()
        raise 
