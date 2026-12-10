# Night Watch — Real-Time Stateful Banking Rule Engine

**BYTE CITY AI Hackathon · RUET CSE Fest 2K27 (Mission 01: Online Preliminary)**

Night Watch is a deterministic, single-instance stateful HTTP rule engine for Byte City Bank. It sequences out-of-order and duplicate event streams per simulated night (`session_id`), maintains exact arbitrary-precision integer Taka ledgers and analyst hold capacities, compiles natural-English risk-desk rulesets into typed ASTs at runtime (`SESSION_START` and `RULES_UPDATE`), and returns synchronous decisions over `GET /health` and `POST /decide`.

---

## Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/health` | Returns HTTP `200` with `{"status":"ok"}` (plus `X-Nightwatch-Revision` when packaged from Git). |
| `POST` | `/decide` | Validates, sequences, evaluates, and commits one banking or control event and returns the synchronous JSON decision or error (`400`, `409`, `422`). |

**Production Base URL:** `https://nightwatch-fest-2k27.azurewebsites.net`

---

## Architecture & Module Map

- **`nightwatch/api.py`** — Starlette ASGI application exposing `GET /health` and `POST /decide`, structured error handling (`{"error":"<CODE>"}`), and slow/error request logging.
- **`nightwatch/validation.py`** — Strict UTF-8 JSON parsing (rejecting `NaN`/`Infinity`, distinguishing booleans from integers, preserving large integer precision and exact Unicode strings) and wire-contract validation across all 15 event types without overvalidating beyond the published specification.
- **`nightwatch/sequencing.py`** — Process-local `SessionRegistry` and single-writer per-session `asyncio` processor:
  - Canonical JSON payload comparison (excluding only top-level `received_at`, while still validating duplicate `received_at >= ts`) for idempotent duplicate replay (`200` and `422`) vs `409 PAYLOAD_MISMATCH`.
  - Out-of-order buffering for `seq > next_seq` and monotonic gap expiry (`config.gap_timeout_ms`) with `409 STALE_SEQ` on late copies of skipped slots.
  - `asyncio.shield` decoupling so client disconnects cannot cancel an admitted commit, gap timer, or sibling duplicate waiter.
  - Post-`SESSION_END` release of heavy history/ledger indexes while preserving committed receipts and sequence watermarks.
- **`nightwatch/ledger.py`** — Exact integer banking mechanics:
  - `posted` and `reserved` balances (`available = posted - reserved`), open holds by `seq`, immediate vs verdict-captured `INTERNAL` destination credits, permanent account freezes, session-wide Dhaka-hour hold capacity (`YYYY-MM-DDTHH`) without refund on resolution, and transfer fraud-payee confirmation across all original transfer decisions.
- **`nightwatch/facts.py`** — Declarative 93-entry catalog (36 `event.*` fields, 8 built-in facts, 49 historical features) and append-only binary-searched `History` series indexed across all valid processed events regardless of active ruleset or decision.
- **`nightwatch/rules.py`** — Strict JSON-typed AST evaluation (`all`, `any`, `not`, and all 10 scalar/list/substring/missing operators with NFC case-folded `contains_any`), `(priority, id)` Unicode code-point ordering, complete `read_set` computation across all enabled rules, and `stop` short-circuiting on matching rules only.
- **`nightwatch/compiler.py` & `nightwatch/wording.py`** — Deterministic English-to-AST compiler:
  - Digit-free string literal protection preserving exact quotes, whitespace, combining marks, and Bangla text.
  - Outcome, reason, freeze, and stop/continue extraction supporting condition-first, outcome-first, and two-sentence layouts.
  - Recursive-descent logical condition parser (`both`, `either`, `it is not the case that`, colon/spoken-count groups, ordinal markers, empty groups/lists, and unprefixed chains) paired with catalog grounding and AST validation.
  - Disabled rules (`enabled: false`) are skipped completely, including compilation and `facts` reporting.
  - Zero external runtime LLM calls during `/decide`, eliminating network tail latency, rate limits, and non-deterministic translation drift.
- **`nightwatch/policies.py`** — Outcome aggregation and gap policy functions:
  1. **Multi-match outcome aggregation (`aggregate_outcomes`, per official 8:31 PM & 9:06 PM organizer clarifications)**: `DECLINE > HOLD > APPROVE` strictest-decision selection across reached matches, retaining all matched rule IDs in evaluation order while collecting distinct `reason_codes` **only from matched rules whose decision equals the winning rule-engine decision**, excluding `NONE` whenever any non-`NONE` winning reason remains and returning `["NONE"]` when no non-`NONE` winning reason remains.
  2. **Multi-hole gap deadline (`gap_policy`)**: earliest higher valid admission timestamp plus `gap_timeout_ms` covers missing slots below the lowest buffered sequence, bounding multi-hole gaps to a single timeout wait.

---

## Local Development & Verification

Requires **Python 3.12+**.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt

# Run the complete verification suite (unit, holdout, blind paraphrases, Night 0 TCP wave, concurrency, 105 differential nights)
.venv/bin/python -m pytest

# Start the local single-worker service
.venv/bin/python -m uvicorn nightwatch.api:app --host 0.0.0.0 --port 8000 --workers 1
```

### Packaging & Azure App Service Deployment

`tools/package_release.py` archives committed application files from Git along with `.nightwatch-revision`:

```bash
python3 tools/package_release.py release.zip --revision HEAD
```

Production configuration on **Azure App Service (Linux, Basic B2, East Asia)**:
- **Runtime:** `PYTHON|3.12`
- **Startup command:** `python -m uvicorn nightwatch.api:app --host 0.0.0.0 --port 8000 --workers 1`
- **Topology:** 1 instance, 1 worker (required for in-memory per-session state consistency), **Always On** enabled, **HTTPS Only** enabled, `/health` monitoring path, `SCM_DO_BUILD_DURING_DEPLOYMENT=true`.

---

## AI Assistance & Tooling Disclosure

This project was engineered with AI coding assistance under human supervision and verification:
- **OpenAI GPT-6.2 Astra Max (Codex):** Authored the initial architectural plan, bootstrap `/health` route, isolated judging policies (`policies.py`), 93-entry fact/feature registry (`facts.py`), banking pipeline (`ledger.py`), rule evaluator (`rules.py`), initial phrase-grounding table (`wording.py`), and initial unit/oracle/holdout test suites.
- **Google Antigravity (Gemini 4 Carbon):** Implemented the deterministic recursive-descent English-to-AST compiler (`compiler.py`) and grounding generalizations (`wording.py`), strict wire-contract validation (`validation.py`), asynchronous per-session sequencing and gap/idempotency engine (`sequencing.py`), `/decide` route integration (`api.py`), adversarial concurrency/differential/blind-paraphrase verification suites, and Azure App Service provisioning, deployment, and production HTTPS verification.
- **Runtime AI Inference:** **None.** All English rule compilation and transaction evaluation in production execute 100% locally and deterministically in Python without calling external LLM APIs.
