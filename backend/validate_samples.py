from pathlib import Path
from pydantic import ValidationError
from schemas import ReportSchema

samples_dir = Path(__file__).parent / "samples"

for file in sorted(samples_dir.glob("*.json")):
    print(f"\nTesting: {file.name}")

    try:
        report = ReportSchema.model_validate_json(
            file.read_text(encoding="utf-8-sig")
        )

        print("Validation: PASSED")
        print(f"Report version: {report.report_version}")
        print(f"Findings count: {report.findings_count}")

    except (ValidationError, OSError, UnicodeError) as error:
        print("Validation: FAILED")
        print(error) 