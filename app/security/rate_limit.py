import time
from collections import defaultdict, deque
from fastapi import HTTPException, Request
from app.core.config import settings


class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int | None = None, window_seconds: int = 60):
        self.max_requests = max_requests or settings.rate_limit_requests_per_minute
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    async def check(self, request: Request) -> None:
        client_ip = request.client.host if request.client else "unknown"
        now = time.time()
        bucket = self._hits[client_ip]
        while bucket and now - bucket[0] > self.window_seconds:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            raise HTTPException(status_code=429, detail="Rate limit exceeded. Try again shortly.")
        bucket.append(now)


rate_limiter = SlidingWindowRateLimiter()
