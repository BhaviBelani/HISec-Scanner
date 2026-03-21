from typing import AsyncGenerator

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    create_async_engine,
    async_sessionmaker,
)
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy import select, text

from app.utils.config import settings
import asyncio
from loguru import logger


engine = create_async_engine(settings.DATABASE_URL, future=True, echo=False)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


class Base(DeclarativeBase):
    pass


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        yield session


async def init_db() -> None:
    # Import models so that metadata is populated
    from app.models import user, scan  # noqa: F401
    from app.models.user import User

    # Wait for DB readiness (docker-compose may start backend before DB accepts connections)
    last_exc: Exception | None = None
    for attempt in range(20):
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
                # Lightweight startup migration for additive columns
                # (create_all doesn't ALTER existing tables)
                await conn.execute(
                    text(
                        """
                        ALTER TABLE findings
                        ADD COLUMN IF NOT EXISTS risk_score INTEGER NOT NULL DEFAULT 0
                        """
                    )
                )
                await conn.execute(
                    text(
                        """
                        ALTER TABLE findings
                        ADD COLUMN IF NOT EXISTS fix_suggestion VARCHAR(2048)
                        """
                    )
                )
            last_exc = None
            break
        except Exception as exc:  # pragma: no cover
            last_exc = exc
            logger.warning(f"DB not ready yet (attempt {attempt + 1}/20): {exc!r}")
            await asyncio.sleep(1.0)
    if last_exc is not None:  # pragma: no cover
        raise last_exc

    # Ensure a default internal user exists so scans can be associated
    async with AsyncSessionLocal() as session:
        result = await session.execute(select(User).where(User.id == 1))
        existing = result.scalar_one_or_none()
        if not existing:
            internal = User(
                id=1,
                email="scanner@internal",
                hashed_password="!",
                role="admin",
                is_active=True,
            )
            session.add(internal)
            await session.commit()


