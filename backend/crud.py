from sqlalchemy.orm import Session

from models import Report, Finding
from schemas import ReportSchema


def create_report(db: Session, data: ReportSchema):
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
        db.commit()
    except Exception:
        db.rollback()
        raise

    db.refresh(report)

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