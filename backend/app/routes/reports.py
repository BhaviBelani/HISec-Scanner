from typing import List

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.base import get_db
from app.models.scan import Scan, Finding
from app.utils.pdf import build_report_pdf


router = APIRouter()


class FindingOut(BaseModel):
    id: int
    name: str
    severity: str
    cwe_id: str
    evidence: str | None
    request: dict | None
    response_snippet: str | None
    meta: dict | None
    risk_score: int
    fix_suggestion: str | None

    class Config:
        from_attributes = True


class ReportOut(BaseModel):
    scan_id: int
    target_url: str
    method: str
    findings: List[FindingOut]


@router.get("/{scan_id}", response_model=ReportOut)
async def get_report(
    scan_id: int,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    result_f = await db.execute(select(Finding).where(Finding.scan_id == scan.id))
    findings = result_f.scalars().all()
    return ReportOut(
        scan_id=scan.id,
        target_url=scan.target_url,
        method=scan.method,
        findings=findings,
    )


@router.get("/{scan_id}/pdf")
async def get_report_pdf(
    scan_id: int,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    result_f = await db.execute(select(Finding).where(Finding.scan_id == scan.id))
    findings = result_f.scalars().all()

    pdf_bytes = build_report_pdf(scan, findings)
    filename = f"api-scan-report-{scan.id}.pdf"
    return StreamingResponse(
        iter([pdf_bytes]),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )

