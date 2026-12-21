"""Worker threads, with separate places for separate work.

Nothing that can wait runs on the event loop: no database, file, password hash or lock.
One waiting call there would stop the whole hub. A normal route (``def``) runs in the
default places of the web framework, 40 threads. Work that must not share them has its own
``Workers``. If all places are taken, the next call waits for a free one.
"""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from functools import partial, wraps
from typing import Any, ParamSpec, TypeVar

from anyio import CancelScope, CapacityLimiter, to_thread
from anyio.lowlevel import RunVar

P = ParamSpec("P")
T = TypeVar("T")


class Workers:
    def __init__(self, places: int | None) -> None:
        self._places = places
        self._limiter: RunVar[CapacityLimiter] = RunVar("limiter")  # one for each event loop

    async def run(self, func: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
        limiter = None  # the default places
        if self._places is not None:
            limiter = self._limiter.get(None)
            if limiter is None:
                limiter = CapacityLimiter(self._places)
                self._limiter.set(limiter)
        return await to_thread.run_sync(partial(func, *args, **kwargs), limiter=limiter)

    async def finish(self, func: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
        """Like ``run``, but always to the end. A caller that gives up cannot stop it, so
        the record of an action on another host is never skipped."""
        with CancelScope(shield=True):
            result = await self.run(func, *args, **kwargs)
        return result

    def __call__(self, func: Callable[P, T]) -> Callable[P, Coroutine[Any, Any, T]]:
        """Decorator: an async function that runs ``func`` here."""

        @wraps(func)
        async def call(*args: P.args, **kwargs: P.kwargs) -> T:
            return await self.run(func, *args, **kwargs)

        return call


OWNER = Workers(None)
LOCK = Workers(2)  # only Lock, because strangers can fill all other places
ENTRANCE = Workers(12)  # sign-in and recovery
AGENTS = Workers(20)  # MCP
LINKS = Workers(8)  # one-time links and deposits, which need no token
