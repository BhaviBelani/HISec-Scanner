from time import time

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from loguru import logger


class LoggingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        start = time()
        logger.info(f"Request {request.method} {request.url}")
        try:
            response = await call_next(request)
        except Exception as exc:  # pragma: no cover
            logger.exception("Unhandled error")
            raise exc
        process_time = (time() - start) * 1000
        logger.info(
            f"Completed {request.method} {request.url.path} "
            f"status={response.status_code} time_ms={process_time:.2f}"
        )
        return response

