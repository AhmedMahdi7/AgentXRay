from sqlalchemy import (
    Column,
    Integer,
    String,
    Boolean,
    Float,
    Text,
    ForeignKey,
    DateTime,
    UniqueConstraint,
    CheckConstraint,
    func
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship

from database import Base


class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    report_version = Column(String, nullable=False)
    analysis_complete = Column(Boolean, nullable=False)
    coverage_status = Column(String, nullable=False)
    findings_count = Column(Integer, nullable=False)
    raw_report = Column(JSONB, nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

    findings = relationship(
        "Finding",
        back_populates="report",
        cascade="all, delete-orphan"
    )


class Finding(Base):
    __tablename__ = "findings"

    __table_args__ = (
        UniqueConstraint("report_id", "finding_id"),
        CheckConstraint("risk_score >= 0 AND risk_score <= 100"),
    )

    id = Column(Integer, primary_key=True, index=True)

    report_id = Column(
        Integer,
        ForeignKey("reports.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    finding_id = Column(String, nullable=False)
    type = Column(String, nullable=False)
    classification = Column(String, nullable=False)
    severity = Column(String, nullable=True)
    risk_score = Column(Float, nullable=True)
    reason = Column(Text, nullable=False)
    attack_path = Column(JSONB, nullable=False)
    risk_assessment_status = Column(String, nullable=False)
    evidence_mapping = Column(JSONB, nullable=False)
    evidence_inventory = Column(JSONB, nullable=False)
    mitre_mapping = Column(JSONB, nullable=False)

    report = relationship(
        "Report",
        back_populates="findings"
    )

class AnalysisJob(Base):
    __tablename__ = "analysis_jobs"

    __table_args__ = (
        CheckConstraint(
            "status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED')"
        ),
    )

    id = Column(String(36), primary_key=True)

    status = Column(
        String,
        nullable=False,
        default="PENDING"
    )

    report_id = Column(
        Integer,
        ForeignKey("reports.id", ondelete="SET NULL"),
        nullable=True
    )

    error_message = Column(Text, nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

    started_at = Column(
        DateTime(timezone=True),
        nullable=True
    )

    completed_at = Column(
        DateTime(timezone=True),
        nullable=True
    )
