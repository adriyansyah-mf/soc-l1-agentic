"""CLI package — commands are registered from `soc_agent.main`."""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine


def asyncio_run[T](coro: Coroutine[None, None, T]) -> T:
    return asyncio.run(coro)
