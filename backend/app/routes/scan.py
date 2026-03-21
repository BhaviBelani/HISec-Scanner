from typing import Any, Dict, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel, HttpUrl
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.base import get_db
from app.models.scan import Scan, Finding
from app.scanner.engine import run_scan


router = APIRouter()


class ScanRequest(BaseModel):
    target_url: HttpUrl
    method: str
    headers: Optional[Dict[str, str]] = None
    body: Optional[Dict[str, Any]] = None
    auth_token: Optional[str] = None


class ScanResponse(BaseModel):
    id: int
    status: str

    class Config:
        from_attributes = True


async def _execute_scan_background(scan_id: int, auth_token: str | None, db: AsyncSession) -> None:
    # separate session in background
    from app.models.base import AsyncSessionLocal

    async with AsyncSessionLocal() as session:
        result = await session.execute(select(Scan).where(Scan.id == scan_id))
        scan = result.scalar_one_or_none()
        if not scan:
            return
        scan.status = "running"
        await session.commit()
        await session.refresh(scan)

        try:
            findings = await run_scan(scan, auth_token)
            for f in findings:
                f.scan_id = scan.id
                session.add(f)
            scan.status = "completed"
            await session.commit()
        except Exception:  # pragma: no cover
            scan.status = "failed"
            await session.commit()


@router.post("/", response_model=ScanResponse)
async def create_scan(
    payload: ScanRequest,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
):
    scan = Scan(
        owner_id=1,
        target_url=str(payload.target_url),
        method=payload.method.upper(),
        headers=payload.headers,
        body=payload.body,
        status="pending",
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    background_tasks.add_task(_execute_scan_background, scan.id, payload.auth_token, db)
    return scan


class ScanDetail(BaseModel):
    id: int
    status: str
    target_url: str
    method: str

    class Config:
        from_attributes = True


@router.get("/{scan_id}", response_model=ScanDetail)
async def get_scan(
    scan_id: int,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan

