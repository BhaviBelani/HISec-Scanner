from datetime import datetime
from typing import Literal, Optional

from sqlalchemy import String, ForeignKey, JSON, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


ScanStatus = Literal["pending", "running", "completed", "failed"]
SeverityType = Literal["Low", "Medium", "High", "Critical", "Info"]


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    target_url: Mapped[str] = mapped_column(String(2048))
    method: Mapped[str] = mapped_column(String(8))
    headers: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    body: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    status: Mapped[ScanStatus] = mapped_column(String(16), default="pending")
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())

    findings: Mapped[list["Finding"]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    severity: Mapped[SeverityType] = mapped_column(String(16))
    cwe_id: Mapped[str] = mapped_column(String(16))
    evidence: Mapped[Optional[str]] = mapped_column(String(4096))
    request: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    response_snippet: Mapped[Optional[str]] = mapped_column(String(4096))
    meta: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    risk_score: Mapped[int] = mapped_column(default=0)
    fix_suggestion: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="findings")

