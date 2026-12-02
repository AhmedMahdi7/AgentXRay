from pathlib import Path
from sqlalchemy.orm import sessionmaker

from database import Base, get_test_engine
from schemas import ReportSchema
from crud import create_report, get_report, get_findings


def test_storage():
    test_engine = get_test_engine()

    try:
        Base.metadata.create_all(bind=test_engine)

        TestSessionLocal = sessionmaker(
            autocommit=False,
            autoflush=False,
            bind=test_engine
        )

        file = (
            Path(__file__).parent
            / "samples"
            / "devops_agent_final_report.json"
        )

        data = ReportSchema.model_validate_json(
            file.read_text(encoding="utf-8-sig")
        )

        with TestSessionLocal() as db:
            report = create_report(db, data)
            report_id = report.id

        with TestSessionLocal() as db:
            saved_report = get_report(db, report_id)
            findings = get_findings(db, report_id)

            assert saved_report is not None
            assert len(findings) == data.findings_count
            assert saved_report.raw_report == data.model_dump(mode="json")

    finally:
        test_engine.dispose() 