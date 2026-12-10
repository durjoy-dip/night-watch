"""Per-session asynchronous sequencing, gap timers, idempotency, and atomic commits."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
import time
from typing import Any

from .compiler import CompilationError, compile_ruleset, fallback_ruleset
from .ledger import Bank, ack
from .policies import gap_policy
from .rules import Ruleset
from .validation import (
    ApiError,
    canonical_json,
    parse_json_object,
    validate_duplicate_envelope,
    validate_event_schema,
    validate_routing_identity,
    validate_session_accounts,
)


@dataclass(frozen=True, slots=True)
class Receipt:
    canonical: str
    status: int
    body: dict[str, Any]


@dataclass(slots=True)
class PendingEntry:
    seq: int
    event: dict[str, Any]
    canonical: str
    arrived_at: float
    future: asyncio.Future[tuple[int, dict[str, Any]]]


class Session:
    """Single-writer ordered processor for one night (session_id)."""

    def __init__(self, session_id: str, config: dict[str, Any], clock: Callable[[], float]):
        self.session_id = session_id
        self.gap_timeout_ms: int = config["gap_timeout_ms"]
        self.account_ids: frozenset[str] = frozenset(row["account_id"] for row in config["accounts"])
        self.bank: Bank | None = Bank(config)
        self.ruleset: Ruleset = fallback_ruleset(config["rules"])
        self.next_seq: int = 1
        self.ended_seq: int | None = None
        self.receipts: dict[int, Receipt] = {}
        self.pending: dict[int, PendingEntry] = {}
        self._clock = clock
        self._wakeup = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    def ensure_processor(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run(), name=f"nightwatch-{self.session_id}")

    def check_existing_or_stale(
        self,
        seq: int,
        canonical: str,
        event: dict[str, Any],
    ) -> tuple[int, dict[str, Any]] | asyncio.Future[tuple[int, dict[str, Any]]] | None:
        receipt = self.receipts.get(seq)
        if receipt is not None:
            if receipt.canonical != canonical:
                raise ApiError(409, "PAYLOAD_MISMATCH")
            validate_duplicate_envelope(event)
            return (receipt.status, receipt.body)

        pending = self.pending.get(seq)
        if pending is not None:
            if pending.canonical != canonical:
                raise ApiError(409, "PAYLOAD_MISMATCH")
            validate_duplicate_envelope(event)
            return pending.future

        if seq < self.next_seq:
            raise ApiError(409, "STALE_SEQ")

        return None

    def admit(self, seq: int, event: dict[str, Any], canonical: str) -> asyncio.Future[tuple[int, dict[str, Any]]]:
        loop = asyncio.get_running_loop()
        entry = PendingEntry(
            seq=seq,
            event=event,
            canonical=canonical,
            arrived_at=self._clock(),
            future=loop.create_future(),
        )
        self.pending[seq] = entry
        self.ensure_processor()
        self._wakeup.set()
        return entry.future

    def _execute_one(self, entry: PendingEntry) -> tuple[int, dict[str, Any], Ruleset | None, bool]:
        """Compute (status, body, new_ruleset, is_end) before mutating receipts or next_seq."""
        event = entry.event
        kind = event["type"]

        if kind == "SESSION_START":
            raw_rules = event["config"]["rules"]
            try:
                compiled = compile_ruleset(raw_rules)
                return 200, ack(), compiled, False
            except CompilationError:
                return 422, {"error": "COMPILATION_FAILED"}, fallback_ruleset(raw_rules), False

        if kind == "RULES_UPDATE":
            raw_rules = event["rules"]
            try:
                compiled = compile_ruleset(raw_rules)
                return 200, ack(), compiled, False
            except CompilationError:
                # Retain the previous ruleset (including its default) untouched.
                return 422, {"error": "COMPILATION_FAILED"}, None, False

        if kind == "SESSION_END":
            return 200, ack(), None, True

        assert self.bank is not None
        body = self.bank.apply(event, self.ruleset)
        return 200, body, None, False

    async def _run(self) -> None:
        processed_in_batch = 0
        while True:
            # 1. Drain all contiguous available sequences starting at next_seq.
            while self.next_seq in self.pending:
                if self.ended_seq is not None and self.next_seq > self.ended_seq:
                    break
                seq = self.next_seq
                entry = self.pending[seq]
                try:
                    status, body, new_ruleset, is_end = self._execute_one(entry)
                except Exception as exc:
                    del self.pending[seq]
                    if not entry.future.done():
                        entry.future.set_exception(exc)
                    raise

                # Atomic synchronous commit of receipt, ruleset, and sequence pointer.
                if new_ruleset is not None:
                    self.ruleset = new_ruleset
                self.receipts[seq] = Receipt(canonical=entry.canonical, status=status, body=body)
                del self.pending[seq]
                self.next_seq = seq + 1
                if not entry.future.done():
                    entry.future.set_result((status, body))

                if is_end:
                    self.ended_seq = seq
                    # Release heavy history/ledger indexes; retain receipts and sequence watermarks.
                    self.bank = None
                    # Reject any stray buffered sequences > ended_seq without recording receipts.
                    for stray_seq in list(self.pending):
                        stray = self.pending.pop(stray_seq)
                        if not stray.future.done():
                            stray.future.set_result((400, {"error": "INVALID_FIELD"}))
                    return

                processed_in_batch += 1
                if processed_in_batch >= 16:
                    processed_in_batch = 0
                    await asyncio.sleep(0)

            if not self.pending:
                # Clear wakeup and double-check pending before parking/exiting.
                self._wakeup.clear()
                if not self.pending:
                    return
                continue

            # 2. Check gap policy against higher pending sequences.
            now = self._clock()
            arrivals = {seq: item.arrived_at for seq, item in self.pending.items()}
            gap = gap_policy(self.next_seq, arrivals, now, self.gap_timeout_ms)

            if gap.skip_to is not None:
                # Re-verify predecessor did not arrive concurrently.
                if self.next_seq not in self.pending:
                    self.next_seq = gap.skip_to
                continue

            self._wakeup.clear()
            if self.next_seq in self.pending:
                continue

            if gap.deadline is not None:
                wait_seconds = max(0.0, gap.deadline - self._clock())
                try:
                    await asyncio.wait_for(self._wakeup.wait(), timeout=wait_seconds)
                except TimeoutError:
                    pass
            else:
                await self._wakeup.wait()


class SessionRegistry:
    """Process-local coordinator across isolated sessions."""

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._sessions: dict[str, Session] = {}

    @property
    def sessions(self) -> dict[str, Session]:
        return self._sessions

    async def handle_raw(self, raw_bytes: bytes) -> tuple[int, dict[str, Any]]:
        event = parse_json_object(raw_bytes)
        session_id, seq = validate_routing_identity(event)
        canonical = canonical_json(event)

        session = self._sessions.get(session_id)
        if session is not None:
            existing = session.check_existing_or_stale(seq, canonical, event)
            if existing is not None:
                if isinstance(existing, tuple):
                    return existing
                return await asyncio.shield(existing)

        # New (unowned, non-stale) sequence: validate full event schema before mutating session state.
        kind = validate_event_schema(event)

        if kind == "SESSION_START":
            if seq != 1 or session is not None:
                raise ApiError(400, "INVALID_FIELD")
            session = Session(session_id, event["config"], self._clock)
            self._sessions[session_id] = session
            fut = session.admit(1, event, canonical)
            return await asyncio.shield(fut)

        if session is None:
            raise ApiError(400, "UNKNOWN_SESSION")
        if seq == 1:
            raise ApiError(400, "INVALID_FIELD")
        if session.ended_seq is not None and seq > session.ended_seq:
            raise ApiError(400, "INVALID_FIELD")

        validate_session_accounts(event, kind, session.account_ids)
        fut = session.admit(seq, event, canonical)
        return await asyncio.shield(fut)
