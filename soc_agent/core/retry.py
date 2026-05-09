"""Async retry helpers for HTTP and LLM backends."""

from __future__ import annotations

import asyncio
import random
from collections.abc import Awaitable, Callable
from typing import TypeVar

T = TypeVar("T")


async def async_retry(
    func: Callable[[], Awaitable[T]],
    *,
    attempts: int = 3,
    base_delay: float = 0.35,
    max_delay: float = 8.0,
    jitter: float = 0.15,
) -> T:
    """Run async callable with exponential backoff and jitter."""
    last_exc: BaseException | None = None
    for i in range(attempts):
        try:
            return await func()
        except Exception as e:  # noqa: BLE001 — operational retry boundary
            last_exc = e
            if i == attempts - 1:
                break
            delay = min(max_delay, base_delay * (2**i)) * (1 + random.uniform(-jitter, jitter))
            await asyncio.sleep(max(0.05, delay))
    assert last_exc is not None
    raise last_exc
