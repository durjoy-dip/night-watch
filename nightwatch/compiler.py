"""Deterministic English-to-AST rule compiler (Rule Language §§1.1–1.8, 2)."""

from __future__ import annotations

import copy
import json
import re
from typing import Any

from .facts import BUILTINS, EVENT_FIELDS, FEATURES
from .rules import Rule, Ruleset, references
from .wording import ground, has


class CompilationError(ValueError):
    """Raised when a rule or ruleset cannot be compiled deterministically."""


_VALID_DECISIONS = frozenset(("APPROVE", "HOLD", "DECLINE"))
_VALID_REASONS = frozenset((
    "ACCOUNT_TAKEOVER",
    "MULE_ACTIVITY",
    "SOCIAL_ENGINEERING_SCAM",
    "CARD_TESTING",
    "DORMANT_REACTIVATION",
    "NONE",
))
_VALID_OPS = frozenset((
    "eq", "neq", "gt", "gte", "lt", "lte",
    "in", "not_in", "contains_any", "is_missing",
))

_SPOKEN_COUNTS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
}

_ENUM_RAILS = {
    "npsb": "NPSB",
    "beftn": "BEFTN",
    "rtgs": "RTGS",
    "internal": "INTERNAL",
}
_ENUM_SEGMENTS = {
    "student": "STUDENT",
    "students": "STUDENT",
    "salaried": "SALARIED",
    "business": "BUSINESS",
    "elderly": "ELDERLY",
    "expat family": "EXPAT_FAMILY",
    "expat-family": "EXPAT_FAMILY",
    "expat_family": "EXPAT_FAMILY",
    "expatriate family": "EXPAT_FAMILY",
    "general": "GENERAL",
}
_ENUM_AGE_BANDS = {
    "18-25": "18-25",
    "18 to 25": "18-25",
    "26-35": "26-35",
    "26 to 35": "26-35",
    "36-45": "36-45",
    "36 to 45": "36-45",
    "46-59": "46-59",
    "46 to 59": "46-59",
    "60+": "60+",
    "60 __or__ more": "60+",
    "60 or more": "60+",
    "aged 60 __or__ more": "60+",
    "aged 60 or more": "60+",
    "60 __or__ older": "60+",
    "60 or older": "60+",
    "aged 60 __or__ older": "60+",
    "aged 60 or older": "60+",
    "at least 60": "60+",
    "aged at least 60": "60+",
    "60 plus": "60+",
}
_ENUM_ENTRY_MODES = {
    "online": "ONLINE",
    "pos": "POS",
    "at pos": "POS",
    "point of sale": "POS",
    "point-of-sale": "POS",
    "a point of sale": "POS",
    "at a point of sale": "POS",
    "at point of sale": "POS",
}
_ENUM_VERDICTS = {
    "fraud": "FRAUD",
    "fraudulent": "FRAUD",
    "legit": "LEGIT",
    "legitimate": "LEGIT",
}
_ENUM_EVENT_TYPES = {
    "login": "LOGIN",
    "a login": "LOGIN",
    "sign-in": "LOGIN",
    "a sign-in": "LOGIN",
    "device change": "DEVICE_CHANGE",
    "a device change": "DEVICE_CHANGE",
    "sim swap": "SIM_SWAP",
    "a sim swap": "SIM_SWAP",
    "password reset": "PASSWORD_RESET",
    "a password reset": "PASSWORD_RESET",
    "beneficiary add": "BENEFICIARY_ADD",
    "a beneficiary add": "BENEFICIARY_ADD",
    "transfer": "TRANSFER",
    "a transfer": "TRANSFER",
    "mfs cash-out": "MFS_CASHOUT",
    "an mfs cash-out": "MFS_CASHOUT",
    "mfs cashout": "MFS_CASHOUT",
    "an mfs cashout": "MFS_CASHOUT",
    "card payment": "CARD_TXN",
    "a card payment": "CARD_TXN",
    "card transaction": "CARD_TXN",
    "a card transaction": "CARD_TXN",
    "bill payment": "BILL_PAY",
    "a bill payment": "BILL_PAY",
    "salary credit": "SALARY_CREDIT",
    "a salary credit": "SALARY_CREDIT",
    "incoming remittance": "REMITTANCE_IN",
    "an incoming remittance": "REMITTANCE_IN",
    "remittance": "REMITTANCE_IN",
    "a remittance": "REMITTANCE_IN",
    "analyst verdict": "ANALYST_VERDICT",
    "an analyst verdict": "ANALYST_VERDICT",
    "session start": "SESSION_START",
    "a session start": "SESSION_START",
    "session end": "SESSION_END",
    "a session end": "SESSION_END",
    "rules update": "RULES_UPDATE",
    "a rules update": "RULES_UPDATE",
    "ruleset update": "RULES_UPDATE",
    "a ruleset update": "RULES_UPDATE",
}

_ALL_PLAIN_ENUMS: dict[str, str] = {
    **_ENUM_RAILS,
    **_ENUM_SEGMENTS,
    **_ENUM_AGE_BANDS,
    **_ENUM_ENTRY_MODES,
    **_ENUM_VERDICTS,
    **_ENUM_EVENT_TYPES,
}

_COMPILE_CACHE: dict[str, dict[str, Any]] = {}


def _placeholder_name(index: int) -> str:
    letters = []
    n = index
    while True:
        letters.append(chr(ord("a") + (n % 26)))
        n = n // 26 - 1
        if n < 0:
            break
    return f"__qstr_{''.join(reversed(letters))}__"


def _extract_string_literals(text: str) -> tuple[str, dict[str, str]]:
    """Replace double-quoted strings with digit-free placeholders, keeping exact bytes."""
    if not isinstance(text, str) or not text.strip():
        raise CompilationError("Empty rule text")
    literals: dict[str, str] = {}
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    break
                j += 1
            if j >= n or text[j] != '"':
                raise CompilationError("Unclosed double-quoted literal")
            raw = text[i : j + 1]
            try:
                decoded = json.loads(raw)
            except json.JSONDecodeError as exc:
                # Fallback for literal control chars like raw tabs if ever present
                raw_escaped = raw[1:-1].replace('\\"', '"').replace("\\\\", "\\")
                decoded = raw_escaped
                if not isinstance(decoded, str):
                    raise CompilationError("Invalid string literal") from exc
            token = _placeholder_name(len(literals))
            literals[token] = decoded
            out.append(f" {token} ")
            i = j + 1
        else:
            out.append("'" if ch in ("’", "‘") else ch)
            i += 1
    normalized = re.sub(r"\s+", " ", "".join(out)).strip()
    return normalized, literals


_STOP_TRUE_CORE = (
    r"(?:(?:don't|do\s+not|never)\s+(?:check|evaluate|run|inspect|test|look\s+at)\s+"
    r"(?:any\s+)?(?:further|more|other|later|remaining|additional)(?:\s+rules?)?"
    r"|(?:without|not)\s+(?:checking|evaluating|running)\s+(?:any\s+)?(?:further|more|other|later|remaining)\s+rules?"
    r"|check\s+no\s+(?:further|more|other|later|remaining)\s+rules?)"
)
_STOP_FALSE_CORE = (
    r"(?:(?:keep|continue|go\s+on)\s+(?:on\s+)?(?:checking|evaluating|running)"
    r"(?:\s+(?:the\s+)?(?:rest|remaining|further|other|more)(?:\s+(?:of\s+the\s+)?rules?|\s+rules?)?"
    r"|\s+(?:any\s+)?(?:further|other|remaining|later)\s+rules?)?)"
)
_STOP_PREFIX = (
    r"(?:(?:once|when|if|after)\s+(?:that|this|it|the\s+rule)\s+"
    r"(?:matches|triggers|fires|applies|holds|succeeds)\s*,?\s*)?"
)

_TRAILING_STOP_SENTENCE_RE = re.compile(
    rf"(?:[.;]\s*{_STOP_PREFIX}(?:and\s+|then\s+)?(?:please\s+)?({_STOP_TRUE_CORE}|{_STOP_FALSE_CORE}))\s*\.?\s*$",
    re.IGNORECASE,
)
_TRAILING_STOP_CLAUSE_RE = re.compile(
    rf"(?:,?\s*(?:and|then)\s+(?:please\s+)?|,\s*{_STOP_PREFIX})({_STOP_TRUE_CORE}|{_STOP_FALSE_CORE})\s*\.?\s*$",
    re.IGNORECASE,
)

_REASON_PATTERNS = (
    ("ACCOUNT_TAKEOVER", re.compile(r"\b(?:as\s+(?:an?\s+)?|for\s+(?:an?\s+)?)?account[ -]takeovers?\b", re.IGNORECASE)),
    ("MULE_ACTIVITY", re.compile(r"\b(?:as\s+(?:an?\s+)?|for\s+(?:an?\s+)?)?mule[ -]activit(?:y|ies)\b", re.IGNORECASE)),
    ("SOCIAL_ENGINEERING_SCAM", re.compile(r"\b(?:as\s+(?:an?\s+)?|for\s+(?:an?\s+)?)?social[ -]engineering[ -]scams?\b", re.IGNORECASE)),
    ("CARD_TESTING", re.compile(r"\b(?:as\s+(?:an?\s+)?|for\s+(?:an?\s+)?)?card[ -]testings?\b", re.IGNORECASE)),
    ("DORMANT_REACTIVATION", re.compile(r"\b(?:as\s+(?:an?\s+)?|for\s+(?:an?\s+)?)?dormant[ -]reactivations?\b", re.IGNORECASE)),
    ("NONE", re.compile(r"\b(?:with\s+|for\s+)?no[ -]fraud[ -]reasons?\b|\bwithout\s+(?:a\s+|any\s+)?fraud[ -]reasons?\b", re.IGNORECASE)),
)
_DECISION_PATTERNS = (
    ("APPROVE", re.compile(r"\bapprov(?:e|es|ing|ed)\b", re.IGNORECASE)),
    ("HOLD", re.compile(r"\bhold(?:s|ing)?\b", re.IGNORECASE)),
    ("DECLINE", re.compile(r"\bdeclin(?:e|es|ing|ed)\b", re.IGNORECASE)),
)
_FREEZE_RE = re.compile(
    r"\b(?:and\s+|also\s+|then\s+)?freez(?:e|es|ing)\s+(?:the\s+|this\s+|their\s+|its\s+|customer's\s+)?accounts?\b",
    re.IGNORECASE,
)
_NEG_FREEZE_RE = re.compile(
    r"\b(?:don't|do\s+not|never|without)\s+freez(?:e|ing)\b",
    re.IGNORECASE,
)
_STOP_TRUE_RE = re.compile(_STOP_TRUE_CORE, re.IGNORECASE)
_STOP_FALSE_RE = re.compile(_STOP_FALSE_CORE, re.IGNORECASE)

_OUTCOME_ALLOWED_RESIDUE = frozenset((
    "it", "this", "that", "the", "a", "an", "event", "payment", "transaction",
    "transfer", "request", "charge", "cash-out", "cashout", "for", "to", "by",
    "our", "bank", "bank's", "analysts", "analyst", "analyst's", "analysts'",
    "review", "desk", "team", "as", "with", "and", "then", "also", "please",
    "we", "you", "should", "must", "will",
    "once", "when", "whenever", "if", "after", "matches", "match", "triggers",
    "fires", "applies", "holds", "hold", "all", "both", "two", "three", "four",
    "five", "six", "conditions", "things", "they", "those", "are", "is", "met",
    "rule",
))


def _parse_outcome_and_stop(segments: list[str]) -> tuple[dict[str, Any], bool]:
    combined = " ; ".join(segments)
    if "__qstr_" in combined:
        raise CompilationError("Quoted literal leaked into outcome span")
    if _NEG_FREEZE_RE.search(combined):
        raise CompilationError("Negated freeze is unsupported")

    decisions = [code for code, pat in _DECISION_PATTERNS if pat.search(combined)]
    if len(decisions) != 1:
        raise CompilationError(f"Expected exactly one decision, got {decisions}")
    decision = decisions[0]

    reasons = [code for code, pat in _REASON_PATTERNS if pat.search(combined)]
    if len(reasons) != 1:
        raise CompilationError(f"Expected exactly one reason, got {reasons}")
    reason = reasons[0]

    has_stop_true = bool(_STOP_TRUE_RE.search(combined))
    has_stop_false = bool(_STOP_FALSE_RE.search(combined))
    if has_stop_true == has_stop_false:
        raise CompilationError("Rule must state either stop or continue once")
    stop = has_stop_true

    freeze = bool(_FREEZE_RE.search(combined))
    if freeze and decision != "DECLINE":
        raise CompilationError("Freeze is only legal on DECLINE rules")

    # Verify no condition words were swallowed into outcome segments
    scrubbed = combined
    for _, pat in _DECISION_PATTERNS:
        scrubbed = pat.sub(" ", scrubbed)
    for _, pat in _REASON_PATTERNS:
        scrubbed = pat.sub(" ", scrubbed)
    scrubbed = _FREEZE_RE.sub(" ", scrubbed)
    scrubbed = _STOP_TRUE_RE.sub(" ", scrubbed)
    scrubbed = _STOP_FALSE_RE.sub(" ", scrubbed)
    words = re.findall(r"[A-Za-z0-9_'-]+", scrubbed.lower())
    unexpected = [w for w in words if w not in _OUTCOME_ALLOWED_RESIDUE]
    if unexpected:
        raise CompilationError(f"Unexpected words in outcome span: {unexpected}")

    return {"decision": decision, "reason": reason, "freeze": freeze}, stop


_LEADING_DECISION_RE = re.compile(
    r"^(?:(?:please|(?:we|you)(?:\s+(?:should|must|will))?)\s+)?(?:approv(?:e|es)|hold(?:s)?|declin(?:e|es))\b",
    re.IGNORECASE,
)
_COND_CONNECTOR_RE = re.compile(
    r"\b(?:whenever|when|if|where|provided(?:\s+that)?|in\s+case)\b",
    re.IGNORECASE,
)
_LEADING_COND_INTRO_RE = re.compile(
    r"^(?:whenever|when|if|where|provided(?:\s+that)?|in\s+case"
    r"|(?:for|on)\s+(?:any|every|each|a|an)\s+(?:event|payment|transaction|transfer)\s+(?:where|when|if)"
    r"|look\s+for(?=\s+(?:all|any|both|either|\d+|two|three|four|five|six)\b))\s+",
    re.IGNORECASE,
)
_TRAILING_OUTCOME_START_RE = re.compile(
    r"(?:[.;]\s*(?:(?:whenever|when|if|once)\s+(?:all(?:\s+\w+)?|both|that|this|they|it|those(?:\s+conditions)?)\s+"
    r"(?:hold|holds|matches|match|are\s+met|is\s+met|apply|applies)\s*,\s*(?:then\s+)?|(?:then\s+)?)"
    r"|,\s*then\s+|,\s*|;\s*then\s+|;\s*|\s+then\s+|:\s*)"
    r"(?=(?:(?:please|(?:we|you)(?:\s+(?:should|must|will))?)\s+)?(?:approv(?:e|es|ing|ed)|hold(?:s|ing)?|declin(?:e|es|ing|ed))\b)",
    re.IGNORECASE,
)


def _split_condition_and_outcome(work: str) -> tuple[str, dict[str, Any], bool]:
    outcome_segments: list[str] = []
    s = work.strip()

    # Strip trailing standalone stop sentence if present: ". Once that matches, don't check..."
    m_stop = _TRAILING_STOP_SENTENCE_RE.search(s)
    if m_stop:
        outcome_segments.append(m_stop.group(0))
        s = s[: m_stop.start()].strip()

    if _LEADING_DECISION_RE.match(s):
        # Outcome-first layout: "<outcome> [and <stop>] when/if <condition> [, and <stop>]"
        # Find the first condition connector after the reason phrase (and optional freeze/stop)
        reason_end = -1
        for _, pat in _REASON_PATTERNS:
            m_r = pat.search(s)
            if m_r and (reason_end < 0 or m_r.end() < reason_end):
                reason_end = m_r.end()
        if reason_end < 0:
            raise CompilationError("Missing reason in outcome-first rule")

        chosen_conn = None
        for m_conn in _COND_CONNECTOR_RE.finditer(s, reason_end):
            candidate_prefix = s[: m_conn.start()].strip(" ,;.")
            # Check if candidate_prefix consists purely of valid outcome/stop tokens
            test_Check = candidate_prefix
            for _, pat in _DECISION_PATTERNS:
                test_Check = pat.sub(" ", test_Check)
            for _, pat in _REASON_PATTERNS:
                test_Check = pat.sub(" ", test_Check)
            test_Check = _FREEZE_RE.sub(" ", test_Check)
            test_Check = _STOP_TRUE_RE.sub(" ", test_Check)
            test_Check = _STOP_FALSE_RE.sub(" ", test_Check)
            rem = [w for w in re.findall(r"[A-Za-z0-9_'-]+", test_Check.lower()) if w not in _OUTCOME_ALLOWED_RESIDUE]
            if not rem:
                chosen_conn = m_conn
                break
        if chosen_conn is None:
            raise CompilationError("Could not locate condition connector in outcome-first rule")

        outcome_segments.insert(0, s[: chosen_conn.start()].strip(" ,;."))
        cond = s[chosen_conn.end() :].strip()
        # Check if stop clause was placed at the very end after the condition
        m_tail_stop = _TRAILING_STOP_CLAUSE_RE.search(cond)
        if m_tail_stop:
            outcome_segments.append(m_tail_stop.group(1))
            cond = cond[: m_tail_stop.start()].strip()
        cond = cond.rstrip(".").strip()
        outcome, stop = _parse_outcome_and_stop(outcome_segments)
        return cond, outcome, stop

    # Condition-first layout: "[If/When] <condition>, [then] <outcome> [, and <stop>]."
    matches = list(_TRAILING_OUTCOME_START_RE.finditer(s))
    chosen_tail = None
    for m_tail in reversed(matches):
        tail_text = s[m_tail.end() :].strip().rstrip(".")
        try:
            outcome, stop = _parse_outcome_and_stop([tail_text, *outcome_segments])
            chosen_tail = (m_tail.start(), outcome, stop)
            break
        except CompilationError:
            continue
    if chosen_tail is None:
        raise CompilationError("Could not extract valid outcome and stop from rule text")

    split_idx, outcome, stop = chosen_tail
    cond = s[:split_idx].strip()
    cond = _LEADING_COND_INTRO_RE.sub("", cond, count=1).strip().rstrip(".,;")
    return cond, outcome, stop


def _protect_phrase_internals(s: str) -> str:
    """Protect 'or', 'and', and commas that belong inside single fact/operator phrases."""
    # 1. Parenthesized phrases without comparison predicates (e.g. "(transfers, MFS cash-outs, card payments or bill payments)")
    def _protect_parens(m: re.Match[str]) -> str:
        inner = m.group(1)
        if re.search(r"\b(?:equals?|is\s+at\s+least|is\s+more\s+than|is\s+less\s+than|is\s+no\s+more|is\s+one\s+of|is\s+none\s+of|contains\s+any|is\s+missing)\b", inner, re.IGNORECASE):
            return m.group(0)
        inner = inner.replace(",", " __pcomma__ ")
        inner = re.sub(r"\bor\b", "__por__", inner, flags=re.IGNORECASE)
        inner = re.sub(r"\band\b", "__pand__", inner, flags=re.IGNORECASE)
        return f"({inner})"

    s = re.sub(r"\(([^()]*)\)", _protect_parens, s)

    # 2. Parenthetical participial modifiers inside historical features (e.g. ", counting this event too if it qualifies,")
    def _protect_participial(m: re.Match[str]) -> str:
        body = m.group(1)
        trailing = " __pcomma__ " if m.group(2) == "," else " "
        return f" __pcomma__ {body}{trailing}"

    s = re.sub(
        r",\s*((?:counting|including|excluding|not\s+counting|not\s+including|omitting|leaving\s+out|also\s+counting|taking\s+into\s+account)\s+"
        r"(?:this|the\s+current|the\s+present)(?:\s+(?!or\b|and\b)[\w'-]+){0,8}?)(,|\s*(?=\b(?:is|are|was|were|equals?|does|has|have|or|and)\b)|$)",
        _protect_participial,
        s,
        flags=re.IGNORECASE,
    )
    s = re.sub(
        r",\s*(rounded\s+down|counted\s+on\s+a\s+calendar(?:\s+in\s+dhaka)?|both\s+ends\s+of\s+the\s+window\s+included)\s*,",
        r" __pcomma__ \1 __pcomma__ ",
        s,
        flags=re.IGNORECASE,
    )
    # Protect comma-introduced historical window clauses like ", in the last 90 minutes is at least 1"
    s = re.sub(
        r",\s*((?:in|over|during)\s+the\s+(?:last\s+|past\s+|previous\s+)?\d+\s*(?:-\s*)?(?:minutes?|mins?)"
        r"(?:\s+before\s+(?:this|the)\s+(?:event|one|payment|transfer|transaction|cash[ -]?out|charge))?(?:\s+ending\s+now)?)"
        r"(?=\s*(?:,|\b(?:is|are|was|were|equals?|contains?|does|do|did|differs?)\b))",
        r" __pcomma__ \1",
        s,
        flags=re.IGNORECASE,
    )
    s = re.sub(r",\s*(ignoring\s+case)\b", r" __pcomma__ \1", s, flags=re.IGNORECASE)
    s = re.sub(
        r",\s*(which\s+is\s+(?:always|never)\s+(?:true|false))\b",
        r" __pcomma__ \1",
        s,
        flags=re.IGNORECASE,
    )

    # 3. Boundary and missing collocations: "or more", "or less", "missing or null"
    s = re.sub(
        r"\bor\s+(more|less|fewer|greater|higher|lower|older|equal)\b",
        r"__or__ \1",
        s,
        flags=re.IGNORECASE,
    )
    s = re.sub(r"\b(missing|absent)\s+or\s+null\b", r"\1 __or__ null", s, flags=re.IGNORECASE)
    s = re.sub(r"\bnull\s+or\s+(missing|absent)\b", r"null __or__ \1", s, flags=re.IGNORECASE)

    # 4. Standard noun pairs in published meanings
    s = re.sub(r"\b(city|town|district)\s+or\s+(district|city|town|area)\b", r"\1 __or__ \2", s, flags=re.IGNORECASE)

    # Unparenthesized 4-kind outgoing enumeration
    s = re.sub(
        r"\b(a\s+transfer|transfers?)\s*,\s*(an?\s+mfs\s+cash[ -]?outs?|mfs\s+cash[ -]?outs?)\s*,\s*"
        r"(a\s+card\s+(?:payment|transaction)|card\s+(?:payments?|transactions?))\s*,?\s*(or|and)\s+"
        r"(a\s+bill\s+payment|bill\s+payments?)\b",
        r"\1 __pcomma__ \2 __pcomma__ \3 __por__ \5",
        s,
        flags=re.IGNORECASE,
    )
    # Pairwise feature event-type combinations (nominal and verbal)
    s = re.sub(
        r"\b((?:made|sent)\s+transfers?|transferred|transfers?)\s+or\s+"
        r"(log(?:ged|ging)?\s+in|logins?|sign(?:ed)?[ -]?ins?|(?:made\s+)?(?:mfs\s+)?cash(?:ed)?[ -]?outs?)\b",
        r"\1 __or__ \2",
        s,
        flags=re.IGNORECASE,
    )
    s = re.sub(
        r"\b(log(?:ged|ging)?\s+in|logins?|sign(?:ed)?[ -]?ins?|(?:made\s+)?(?:mfs\s+)?cash(?:ed)?[ -]?outs?)\s+or\s+"
        r"((?:made|sent)\s+transfers?|transferred|transfers?)\b",
        r"\1 __or__ \2",
        s,
        flags=re.IGNORECASE,
    )

    # 5. Protect scalar value lists after "one of" / "none of" / "contains any"
    enum_alts = "|".join(
        re.escape(k).replace(r"\ ", r"\s+")
        for k in sorted(
            {
                *_ALL_PLAIN_ENUMS.keys(),
                "60 __or__ more",
                "aged 60 __or__ more",
                "60 __or__ older",
                "aged 60 __or__ older",
            },
            key=len,
            reverse=True,
        )
    )
    scalar_item = (
        rf"(?:(?:the\s+(?:number|integer|string|text|boolean)\s+)(?:-?\d+(?![\w+-])|true|false|null|__qstr_[a-z]+__)"
        rf"|{enum_alts}"
        rf"|(?:-?\d+(?![\w+-])|true\b|false\b|null\b|__qstr_[a-z]+__))"
    )
    list_intro_re = re.compile(
        rf"(\b(?:one\s+of|none\s+of|not\s+one\s+of|neither\s+of|contains\s+any(?:\s+of)?)"
        rf"(?:\s+(?:these|the\s+following))?(?:\s+__pcomma__\s+ignoring\s+case)?\s*:?\s*)"
        rf"({scalar_item}(?:\s*(?:,\s*(?:or\s+|and\s+)?|\s+or\s+|\s+and\s+){scalar_item})+)",
        re.IGNORECASE,
    )

    def _protect_list(m: re.Match[str]) -> str:
        intro, items = m.group(1), m.group(2)
        items = re.sub(r"\s*,\s*(?:or|and)\s+", " __lsep__ ", items, flags=re.IGNORECASE)
        items = re.sub(r"\s*,\s*", " __lsep__ ", items)
        items = re.sub(r"\s+(?:or|and)\s+", " __lsep__ ", items, flags=re.IGNORECASE)
        return intro + items

    s = list_intro_re.sub(_protect_list, s)
    return re.sub(r"\s+", " ", s).strip()


def _restore_phrase_internals(s: str) -> str:
    s = s.replace("__pcomma__", ",")
    s = s.replace("__por__", "or")
    s = s.replace("__pand__", "and")
    s = s.replace("__or__", "or")
    return re.sub(r"\s+", " ", s).strip()


def _parse_scalar_token(raw: str, literals: dict[str, str]) -> tuple[Any, str | None]:
    """Parse one scalar literal or plain-word enum; return (typed_value, implied_field_or_None)."""
    t = _restore_phrase_internals(raw).strip(" ,;.")
    low = t.lower()

    m_str_typed = re.fullmatch(r"(?:the\s+(?:string|text)\s+)(__qstr_[a-z]+__)", t, flags=re.IGNORECASE)
    if m_str_typed:
        return literals[m_str_typed.group(1).lower()], None

    if re.fullmatch(r"__qstr_[a-z]+__", low):
        return literals[low], None

    m_num_typed = re.fullmatch(r"(?:the\s+(?:number|integer)\s+)(-?\d+)", low)
    if m_num_typed:
        return int(m_num_typed.group(1)), None

    m_bool_typed = re.fullmatch(r"(?:the\s+boolean\s+)?(true|false)", low)
    if m_bool_typed:
        return m_bool_typed.group(1) == "true", None

    if low == "null":
        return None, None

    m_int = re.fullmatch(r"(-?\d+)(?:\s*(?:taka|%|percent|days?|minutes?|mins?|hours?|times?))?", low)
    if m_int:
        return int(m_int.group(1)), None

    if low in _ENUM_RAILS:
        return _ENUM_RAILS[low], "event.rail"
    if low in _ENUM_SEGMENTS:
        return _ENUM_SEGMENTS[low], "event.customer.segment"
    if low in _ENUM_AGE_BANDS:
        return _ENUM_AGE_BANDS[low], "event.customer.age_band"
    if low in _ENUM_ENTRY_MODES:
        return _ENUM_ENTRY_MODES[low], "event.entry_mode"
    if low in _ENUM_VERDICTS:
        return _ENUM_VERDICTS[low], "event.verdict"
    if low in _ENUM_EVENT_TYPES:
        return _ENUM_EVENT_TYPES[low], "event.type"

    raise CompilationError(f"Unrecognized scalar value: {raw!r}")


def _parse_value_list(raw_items: str, literals: dict[str, str]) -> list[Any]:
    parts = [p.strip() for p in re.split(r"\s*__lsep__\s*|\s*,\s*", raw_items.strip(" ,;.")) if p.strip()]
    if not parts:
        raise CompilationError("Empty value list without explicit empty-list wording")
    return [_parse_scalar_token(p, literals)[0] for p in parts]


def _ground_or_fail(subject: str, original: str, implied_field: str | None = None) -> str:
    clean_subj = _restore_phrase_internals(subject).strip(" ,;:.")
    clean_orig = _restore_phrase_internals(original).strip(" ,;:.")
    if not clean_subj:
        if implied_field:
            return implied_field
        raise CompilationError(f"Empty fact subject in {clean_orig!r}")
    fact = ground(clean_subj.lower(), clean_orig.lower())
    if fact.startswith("unknown:") and implied_field:
        return implied_field
    return fact


_EMPTY_ALL_RE = re.compile(
    r"^(?:all|every\s+one)\s+of\s+an\s+empty\s+list\s+of\s+conditions\b.*$",
    re.IGNORECASE,
)
_EMPTY_ANY_RE = re.compile(
    r"^(?:any(?:\s+one)?|at\s+least\s+one|one)\s+of\s+an\s+empty\s+list\s+of\s+conditions\b.*$",
    re.IGNORECASE,
)

_INTRINSIC_BIG_RE = re.compile(
    r"\b(?:for\s+amounts?\s+of|of\s+amounts?(?:\s+of)?|of|for|with\s+(?:an?\s+)?amounts?(?:\s+of)?|whose\s+(?:event\.)?amount\s+is)\s+"
    r"(?:at\s+least\s+10000(?:\s*taka)?|10000(?:\s*taka)?\s+__or__\s+more)(?!\s*(?:-\s*)?(?:minutes?|mins?|hours?|days?|times?)\b)\b",
    re.IGNORECASE,
)
_INTRINSIC_SMALL_RE = re.compile(
    r"\b(?:for\s+amounts?\s+of|of\s+amounts?(?:\s+of)?|of|for|with\s+(?:an?\s+)?amounts?(?:\s+of)?|whose\s+(?:event\.)?amount\s+is)\s+"
    r"(?:at\s+most\s+100(?:\s*taka)?|no\s+more\s+than\s+100(?:\s*taka)?|100(?:\s*taka)?\s+__or__\s+less)(?!\s*(?:-\s*)?(?:minutes?|mins?|hours?|days?|times?)\b)\b",
    re.IGNORECASE,
)
_INTRINSIC_ANY_AMOUNT_FILTER_RE = re.compile(
    r"\b(?:for\s+amounts?\s+of|of\s+amounts?(?:\s+of)?|of|for|with\s+(?:an?\s+)?amounts?(?:\s+of)?|whose\s+(?:event\.)?amount\s+is)\s+"
    r"(?:(?:at\s+least|at\s+most|no\s+more\s+than|(?:more|greater|higher|less|fewer|lower)\s+than|equals?|equal\s+to)\s+-?\d+(?:\s*taka)?(?!\s*(?:-\s*)?(?:minutes?|mins?|hours?|days?|times?)\b)"
    r"|-?\d+(?:\s*taka)?(?!\s*(?:-\s*)?(?:minutes?|mins?|hours?|days?|times?)\b)\s+__or__\s+(?:more|greater|higher|less|fewer|lower)"
    r"|-?\d+\s*taka)\b",
    re.IGNORECASE,
)

_OUTER_COMPARISON_RE = re.compile(
    r"\b(?:(?:is|are|was|were)\s+(?:(?:missing|absent)\s+__or__\s+null|null\s+__or__\s+(?:missing|absent)|missing|absent)"
    r"|contains\s+any|(?:one|none|not\s+one|neither)\s+of"
    r"|equals?|(?:is|are|was|were)\s+(?:not\s+)?equal(?:\s+to)?|(?:does|do|did)\s+not\s+equal"
    r"|(?:is|are|was|were)\s+(?:something|anything)\s+other\s+than|(?:differs?|differed)\s+from|(?:is|are|was|were)\s+different\s+from"
    r"|at\s+least|at\s+most|no\s+more\s+than|(?:more|greater|higher|less|fewer|lower)\s+than"
    r"|__or__\s+(?:more|greater|higher|less|fewer|lower))\b",
    re.IGNORECASE,
)

_AGGREGATE_OR_MEASURE_PREFIX_RE = re.compile(
    r"^(?:whether\b|(?:the\s+)?(?:total|sum|combined|number|count|largest|biggest|maximum|max|minimum|min"
    r"|smallest|median|average|mean|memo|full\s+minutes|whole\s+minutes|minutes|how\s+many|how\s+much)\b)"
    r"|\bearlier\s+(?:transfers?|payments?|outgoing|mfs|card|bill|logins?|cash[ -]?outs?)\b",
    re.IGNORECASE,
)


def _is_inverted_boolean_subject(subject: str, fact: str) -> bool:
    s = _restore_phrase_internals(subject).lower()
    if fact == "counterparty.is_new":
        if has(s, r"\b(?:not|isn't|wasn't|aren't)\s+(?:a\s+)?new\b"):
            return True
        if has(s, r"\b(?:never|not\s+(?:been\s+)?paid|hasn't\s+(?:been\s+)?paid|haven't\s+(?:been\s+)?paid|hadn't\s+(?:been\s+)?paid|unfamiliar|first[ -]time|new)\b"):
            return False
        return has(
            s,
            r"\b(?:already\s+(?:been\s+)?paid|paid\s+(?:this\s+payee\s+)?before|paid\s+previously"
            r"|previously\s+paid|paid\s+in\s+the\s+past|(?:has|have|had)\s+(?:already\s+)?(?:been\s+)?paid"
            r"|been\s+paid\s+before|known\s+payee|existing\s+payee|familiar\s+payee)\b",
        )
    if fact == "event.success":
        return has(s, r"\b(?:failed|unsuccessful|did\s+not\s+(?:succeed|work)|didn't\s+(?:succeed|work)|without\s+(?:any\s+)?success)\b")
    return False


def _adjust_boolean_polarity(subject: str, fact: str, op: str, val: Any) -> Any:
    if not _is_inverted_boolean_subject(subject, fact):
        return val
    if op in ("eq", "neq") and type(val) is bool:
        return not val
    if op in ("in", "not_in") and isinstance(val, list):
        return [not x if type(x) is bool else x for x in val]
    return val

_BOUND_PATTERNS = (
    ("gte", re.compile(r"\bat\s+least\s+(?:the\s+(?:number|integer)\s+)?(-?\d+)(?:\s*(taka|%|percent|minutes?|mins?|days?|times?|hours?))?(?:\s+ago)?\b", re.IGNORECASE)),
    ("gte", re.compile(r"(?<![\w-])(?:the\s+(?:number|integer)\s+)?(-?\d+)(?:\s*(taka|%|percent|minutes?|mins?|days?|times?|hours?))?(?:\s+ago)?\s+__or__\s+(?:more|greater|higher)(?:\s+(times?))?\b", re.IGNORECASE)),
    ("lte", re.compile(r"\b(?:no\s+more\s+than|at\s+most)\s+(?:the\s+(?:number|integer)\s+)?(-?\d+)(?:\s*(taka|%|percent|minutes?|mins?|days?|times?|hours?))?(?:\s+ago)?\b", re.IGNORECASE)),
    ("lte", re.compile(r"(?<![\w-])(?:the\s+(?:number|integer)\s+)?(-?\d+)(?:\s*(taka|%|percent|minutes?|mins?|days?|times?|hours?))?(?:\s+ago)?\s+__or__\s+(?:less|fewer|lower)(?:\s+(times?))?\b", re.IGNORECASE)),
    ("gt", re.compile(r"\b(?:more|greater|higher)\s+than\s+(?:the\s+(?:number|integer)\s+)?(-?\d+)(?:\s*(taka|%|percent|minutes?|mins?|days?|times?|hours?))?(?:\s+ago)?\b", re.IGNORECASE)),
    ("lt", re.compile(r"\b(?:less|fewer|lower)\s+than\s+(?:the\s+(?:number|integer)\s+)?(-?\d+)(?:\s*(taka|%|percent|minutes?|mins?|days?|times?|hours?))?(?:\s+ago)?\b", re.IGNORECASE)),
)


def _parse_leaf(clause: str, literals: dict[str, str]) -> dict[str, Any]:
    s = clause.strip(" ,;.")
    if not s:
        raise CompilationError("Empty condition clause")
    # Any raw logical conjunction/disjunction or semicolon means this span crosses multiple clauses.
    if ";" in s or re.search(r"\b(?:and|or)\b", s, flags=re.IGNORECASE):
        raise CompilationError("Clause contains unsplit logical connector")

    # 1. Empty condition groups
    if _EMPTY_ALL_RE.match(s):
        return {"all": []}
    if _EMPTY_ANY_RE.match(s):
        return {"any": []}

    original = s

    # 2. Age band "60 or more" / "60+" special enum before numeric bounds (only when not a list membership check)
    if (
        "__lsep__" not in s
        and not re.search(r"\b(?:one|none|not\s+one|neither)\s+of\b", s, flags=re.IGNORECASE)
        and re.search(r"\b(?:aged|age[ -]?(?:band|group|bracket|range))\b", s, flags=re.IGNORECASE)
        and not re.search(r"\b(?:days?|minutes?|mins?|hours?|taka|amount|account\s+age|inactive|dormant|balance)\b", s, flags=re.IGNORECASE)
    ):
        m_age60 = re.search(
            r"^(.*?)\s+"
            r"(?P<op>(?:is|are|was|were)\s+not\s+equal(?:\s+to)?|(?:does|do|did)\s+not\s+equal"
            r"|(?:is|are|was|were)\s+(?:something|anything)\s+other\s+than|(?:differs?|differed)\s+from"
            r"|(?:is|are|was|were)\s+different\s+from|(?:is|are|was|were)\s+not"
            r"|equals?|(?:is|are|was|were)\s+equal\s+to|(?:is|are|was|were))\s+"
            r"(?P<aged>aged\s+|in\s+(?:the\s+)?)?(?:60\s+__or__\s+(?:more|older)|60\+|at\s+least\s+60)"
            r"(?:\s+(?:age[ -](?:band|group|bracket|range)|years?\s+old))?\s*$",
            s,
            flags=re.IGNORECASE,
        )
        if m_age60:
            op_txt = m_age60.group("op").lower()
            is_neq = bool(re.search(r"\b(?:not|other\s+than|differs?|differed|different)\b", op_txt))
            subj = m_age60.group(1).strip()
            if m_age60.group("aged"):
                subj_for_ground = f"{subj} {m_age60.group('aged').strip()}"
            else:
                subj_for_ground = subj
            fact = _ground_or_fail(subj_for_ground, original, "event.customer.age_band")
            return {"fact": fact, "op": "neq" if is_neq else "eq", "value": "60+"}

    # 3. Pre-mark intrinsic feature amount filters whenever a history window is present
    # and an outer comparison still remains after removing the intrinsic filter.
    if re.search(r"(?<![\w\d-])\d+\s*(?:-\s*)?(?:minutes?|mins?)\b", s, flags=re.IGNORECASE):
        s_big = _INTRINSIC_BIG_RE.sub(" intrinsic_big ", s, count=1)
        if s_big != s and _OUTER_COMPARISON_RE.search(s_big):
            s = s_big
        s_small = _INTRINSIC_SMALL_RE.sub(" intrinsic_small ", s, count=1)
        if s_small != s and _OUTER_COMPARISON_RE.search(s_small):
            s = s_small
        s_other = _INTRINSIC_ANY_AMOUNT_FILTER_RE.sub(" intrinsic_other_filter ", s, count=1)
        if s_other != s and _OUTER_COMPARISON_RE.search(s_other):
            s = s_other

    # 4. is_missing
    m_miss = re.search(
        r"^(.*?)\s+(?:is|are|was|were)\s+(?:(?:missing|absent)\s+__or__\s+null|null\s+__or__\s+(?:missing|absent)|missing|absent)\s*$",
        s,
        flags=re.IGNORECASE,
    )
    if m_miss:
        fact = _ground_or_fail(m_miss.group(1), original)
        return {"fact": fact, "op": "is_missing", "value": None}

    # 5. contains_any
    m_contains_empty = re.search(
        r"^(.*?)\s+contains\s+any(?:\s+of)?\s+an\s+empty\s+list\b.*$",
        s,
        flags=re.IGNORECASE,
    )
    if m_contains_empty:
        fact = _ground_or_fail(m_contains_empty.group(1), original)
        return {"fact": fact, "op": "contains_any", "value": []}

    m_contains = re.search(
        r"^(.*?)\s+contains\s+any(?:\s+of(?:\s+(?:these|the\s+following))?)?(?:\s+__pcomma__\s+ignoring\s+case|\s+ignoring\s+case)?\s*:?\s*(.+?)(?:\s+__pcomma__\s+ignoring\s+case|\s+ignoring\s+case)?\s*$",
        s,
        flags=re.IGNORECASE,
    )
    if m_contains:
        fact = _ground_or_fail(m_contains.group(1), original)
        vals = _parse_value_list(m_contains.group(2), literals)
        if not all(isinstance(v, str) for v in vals):
            raise CompilationError("contains_any requires string list elements")
        return {"fact": fact, "op": "contains_any", "value": vals}

    # 6. Empty list in / not_in
    m_in_empty = re.search(
        r"^(.*?)\s+(?:is|are|was|were)\s+(none|not\s+one|neither|one|any)\s+of\s+an\s+empty\s+list\b.*$",
        s,
        flags=re.IGNORECASE,
    )
    if m_in_empty:
        fact = _ground_or_fail(m_in_empty.group(1), original)
        kind = m_in_empty.group(2).lower()
        op = "not_in" if ("none" in kind or "not" in kind or "neither" in kind) else "in"
        return {"fact": fact, "op": op, "value": []}

    # 7. Non-empty in / not_in
    m_notin = re.search(
        r"^(.*?)\s+(?:is|are|was|were|sent\s+by|made\s+at|in)\s+(?:none|not\s+one|neither)\s+of(?:\s+(?:these|the\s+following))?\s*:?\s*(.+)$",
        s,
        flags=re.IGNORECASE,
    )
    if m_notin:
        fact = _ground_or_fail(m_notin.group(1), original)
        vals = _adjust_boolean_polarity(m_notin.group(1), fact, "not_in", _parse_value_list(m_notin.group(2), literals))
        return {"fact": fact, "op": "not_in", "value": vals}

    m_in = re.search(
        r"^(.*?)\s+(?:is|are|was|were|sent\s+by|made\s+at|in)\s+one\s+of(?:\s+(?:these|the\s+following))?\s*:?\s*(.+)$",
        s,
        flags=re.IGNORECASE,
    )
    if m_in:
        fact = _ground_or_fail(m_in.group(1), original)
        vals = _adjust_boolean_polarity(m_in.group(1), fact, "in", _parse_value_list(m_in.group(2), literals))
        return {"fact": fact, "op": "in", "value": vals}

    # 8. Numeric boundaries (gte, lte, gt, lt) — either predicate or embedded quantifier
    found_bounds: list[tuple[int, int, str, int, str]] = []
    for op, pat in _BOUND_PATTERNS:
        for m_b in pat.finditer(s):
            unit = (m_b.group(2) or "") if m_b.lastindex and m_b.lastindex >= 2 else ""
            found_bounds.append((m_b.start(), m_b.end(), op, int(m_b.group(1)), unit))
    if found_bounds:
        # Deduplicate overlapping regex matches on the same span
        found_bounds.sort(key=lambda item: (item[0], -(item[1] - item[0])))
        unique_bounds = [found_bounds[0]]
        for b in found_bounds[1:]:
            if b[0] >= unique_bounds[-1][1]:
                unique_bounds.append(b)
        if len(unique_bounds) != 1:
            raise CompilationError(f"Ambiguous multiple numeric bounds in clause: {clause!r}")
        start, end, op, num_val, unit = unique_bounds[0]
        keep_unit = " days " if unit.lower().startswith("day") else " "
        subj = (s[:start] + keep_unit + s[end:]).strip()
        subj = re.sub(r"\b(?:is|are|was|were|equals?|stood\s+at|reached)\s*$", "", subj, flags=re.IGNORECASE).strip()
        fact = _ground_or_fail(subj, original)
        return {"fact": fact, "op": op, "value": num_val}

    # 9. Explicit neq ("is not equal to", "does not equal", "is something other than", "differs from", "is not named/called")
    m_neq = re.search(
        r"^(.*)\s+(?:(?:is|are|was|were)\s+not\s+equal(?:\s+to)?|(?:does|do|did)\s+not\s+equal"
        r"|(?:is|are|was|were)\s+(?:something|anything)\s+other\s+than|(?:differs?|differed)\s+from"
        r"|(?:is|are|was|were)\s+different\s+from|(?:is|are|was|were)\s+not\s+(?:named|called))\s+(.+)$",
        s,
        flags=re.IGNORECASE,
    )
    if m_neq:
        val, implied = _parse_scalar_token(m_neq.group(2), literals)
        fact = _ground_or_fail(m_neq.group(1), original, implied)
        val = _adjust_boolean_polarity(m_neq.group(1), fact, "neq", val)
        return {"fact": fact, "op": "neq", "value": val}

    # 10. Explicit eq ("equals X", "is equal to X")
    m_eq_word = re.search(
        r"^(.*)\s+(?:equals?|(?:is|are|was|were)\s+equal\s+to)\s+(.+)$",
        s,
        flags=re.IGNORECASE,
    )
    if m_eq_word:
        val, implied = _parse_scalar_token(m_eq_word.group(2), literals)
        fact = _ground_or_fail(m_eq_word.group(1), original, implied)
        val = _adjust_boolean_polarity(m_eq_word.group(1), fact, "eq", val)
        return {"fact": fact, "op": "eq", "value": val}

    # 11. Domain plain-word phrases before generic "is X"
    # 11a. Implicit booleans (e.g. "it's a transfer to a payee they have never paid before")
    # Never fire on incomplete aggregate/measure/whether noun phrases!
    s_restored = _restore_phrase_internals(s).lower()
    if not _AGGREGATE_OR_MEASURE_PREFIX_RE.search(s_restored):
        if has(s_restored, r"\b(?:payees?|recipients?|counterpart(?:y|ies))\b"):
            if has(s_restored, r"\b(?:never\s+(?:been\s+)?paid|has\s+not\s+paid|haven't\s+paid|hasn't\s+paid|first[ -]time\s+payee)\b") or re.search(r"\bpayee\s+(?:is|was)\s+new\b", s_restored):
                return {"fact": "counterparty.is_new", "op": "eq", "value": True}
            if has(s_restored, r"\b(?:already\s+(?:been\s+)?paid|paid\s+(?:this\s+payee\s+)?before|previously\s+paid|paid\s+in\s+the\s+past)\b") or re.search(r"\bpayee\s+(?:is|was)\s+not\s+new\b", s_restored):
                return {"fact": "counterparty.is_new", "op": "eq", "value": False}
            if has(s_restored, r"\bconfirmed\b") and has(s_restored, r"\bfraud(?:ster|ulent)?\b"):
                neg = has(s_restored, r"\b(?:not|never|hasn't|haven't)\b")
                return {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": not neg}

        if has(s_restored, r"\b(?:usual|home)\s+(?:city|district|place|location|area|geo)\b") and not re.search(r"__qstr_[a-z]+__", s_restored):
            if has(s_restored, r"\b(?:not\s+(?:made|located|in|at)|outside|away\s+from|differs?|different\s+from)\b"):
                return {"fact": "txn.geo_is_home", "op": "eq", "value": False}
            if has(s_restored, r"\b(?:made\s+in|happened\s+in|located\s+in|in\s+the\s+customer's|matches|same\s+as)\b"):
                return {"fact": "txn.geo_is_home", "op": "eq", "value": True}

        if has(s_restored, r"\blog(?:in|ged\s+in)\b") and not has(s_restored, r"\b(?:minutes?|mins?|times?|count|number|earlier)\b"):
            if has(s_restored, r"\b(?:did\s+not|didn't)\s+(?:succeed|work)\b|\bfailed\b|\bunsuccessful\b|\bwithout\s+(?:any\s+)?success\b|\bwithout\s+succeeding\b"):
                return {"fact": "event.success", "op": "eq", "value": False}
            if has(s_restored, r"\b(?:succeeded|worked|was\s+successful)\b"):
                return {"fact": "event.success", "op": "eq", "value": True}

    # 11b. Domain enum phrases ("the transfer was sent by RTGS", "the customer is in the business segment", "the card payment was made at a point of sale")
    m_rail = re.search(
        r"^(.*?)\b(?:sent|routed|transferred|made)\s+(?:by|over|via|through|on)\s+(npsb|beftn|rtgs|internal)\s*$",
        s,
        flags=re.IGNORECASE,
    )
    if m_rail:
        return {"fact": "event.rail", "op": "eq", "value": _ENUM_RAILS[m_rail.group(2).lower()]}
    if re.fullmatch(r"(?:it's|it\s+is|this\s+is|the\s+transfer\s+is)\s+an\s+internal\s+transfer", s_restored):
        return {"fact": "event.rail", "op": "eq", "value": "INTERNAL"}

    m_seg = re.search(
        r"^(.*?)\b(?P<neg>is\s+not|are\s+not|was\s+not|were\s+not|is|are|was|were|belongs\s+to)"
        r"(?:\s+(?:made|sent|initiated|placed|done|paid))?"
        r"(?:\s+(?:by|from|for))?"
        r"\s+(?:in\s+the\s+|in\s+|the\s+|an?\s+)?"
        r"(?P<seg>student|salaried|business|elderly|expat[ -]family|expatriate\s+family|general)"
        r"(?:\s+(?:segment|customers?|clients?|category|group|class))?\s*$",
        s,
        flags=re.IGNORECASE,
    )
    if (
        m_seg
        and has(s_restored, r"\b(?:customer|segment|client|elderly|student|salaried|expat)\b")
        and not has(s_restored, r"\b(?:merchant|biller|memo)\b")
    ):
        op = "neq" if "not" in m_seg.group("neg").lower().split() else "eq"
        return {"fact": "event.customer.segment", "op": op, "value": _ENUM_SEGMENTS[m_seg.group("seg").lower()]}

    m_seg_active = re.match(
        r"^(?:an?|the)\s+(?P<seg>student|salaried|business|elderly|expat[ -]family|expatriate\s+family|general)"
        r"\s+(?:customer|client)\s+(?:made|sent|initiated|did|paid)\b",
        s_restored,
    )
    if m_seg_active and not has(s_restored, r"\b(?:minutes?|mins?|earlier|count|number|total)\b"):
        return {"fact": "event.customer.segment", "op": "eq", "value": _ENUM_SEGMENTS[m_seg_active.group("seg").lower()]}

    m_entry = re.search(
        r"^(.*?)\b(?:was\s+made|is\s+made|was\s+used|is\s+used|happened|is|was)\s+(?:at\s+)?(online|a\s+point\s+of\s+sale|point\s+of\s+sale|point-of-sale|pos)\s*$",
        s,
        flags=re.IGNORECASE,
    )
    if m_entry and has(s_restored, r"\b(?:card|entry\s+mode|point\s+of\s+sale|point-of-sale|pos|online)\b"):
        return {"fact": "event.entry_mode", "op": "eq", "value": _ENUM_ENTRY_MODES[m_entry.group(2).lower()]}

    m_age = re.search(
        r"^(.*?)\b(?:aged|(?:age|age\s+band|age\s+group|age\s+bracket)\s+(?:is|equals?))\s+(18-25|26-35|36-45|46-59|60\+)\s*$",
        s,
        flags=re.IGNORECASE,
    )
    if m_age:
        return {"fact": "event.customer.age_band", "op": "eq", "value": _ENUM_AGE_BANDS[m_age.group(2).lower()]}

    # 12. Copula eq: "<subject> is/was [named/called] <scalar_or_enum>"
    m_copula = re.search(
        r"^(.*)\s+(?:(?:is|are|was|were)\s+(?:named|called)|(?:is|are|was|were)|(?:came|comes)\s+from)\s+(.+)$",
        s,
        flags=re.IGNORECASE,
    )
    if m_copula:
        val, implied = _parse_scalar_token(m_copula.group(2), literals)
        subj_raw = m_copula.group(1).strip()
        if implied == "event.type" and re.fullmatch(r"(?:it|this|this\s+event|the\s+event|the\s+type\s+of\s+this\s+event|this\s+event's\s+type|the\s+event\s+type)", _restore_phrase_internals(subj_raw).lower()):
            return {"fact": "event.type", "op": "eq", "value": val}
        fact = _ground_or_fail(subj_raw, original, implied)
        val = _adjust_boolean_polarity(subj_raw, fact, "eq", val)
        return {"fact": fact, "op": "eq", "value": val}

    # Check "it's <event_type>" contraction
    m_its = re.match(r"^(?:it's|that's)\s+(.+)$", s, flags=re.IGNORECASE)
    if m_its:
        val, implied = _parse_scalar_token(m_its.group(1), literals)
        if implied:
            return {"fact": implied, "op": "eq", "value": val}

    raise CompilationError(f"Cannot parse leaf condition: {_restore_phrase_internals(clause)!r}")


# --- Recursive-descent logical structure parser ---

_NOT_PREFIX_RE = re.compile(
    r"^(?:it\s+is\s+not\s+the\s+case\s+that|it's\s+not\s+the\s+case\s+that|not\s+the\s+case\s+that)\s+",
    re.IGNORECASE,
)
_BOTH_PREFIX_RE = re.compile(r"^both\s+", re.IGNORECASE)
_EITHER_PREFIX_RE = re.compile(r"^either\s+", re.IGNORECASE)

_ORDINAL_PREFIX_RE = re.compile(
    r"^(?:first|second|third|fourth|fifth|sixth|firstly|secondly|thirdly)\s*,\s*",
    re.IGNORECASE,
)
_COLON_ANY_HEADER_RE = re.compile(
    r"^(?:(?:any(?:\s+one)?|at\s+least\s+one|one|either(?:\s+one)?)\s+of\s+"
    r"(?:these|the\s+following|(?:(?P<cnt_a>\d+|two|three|four|five|six|seven|eight)\s+)?"
    r"(?:things|conditions|checks|cases|possibilities|options|ways))"
    r"|(?:any|at\s+least)\s+one\s+(?:thing|condition|case))(?:\s+[\w']+){0,5}\s*:\s*",
    re.IGNORECASE,
)
_COLON_ALL_HEADER_RE = re.compile(
    r"^(?:(?:all|every\s+one|both)\s+(?:(?P<cnt_a>\d+|two|three|four|five|six|seven|eight)\s+)?of\s+"
    r"(?:these|the\s+following)(?:\s+[\w']+){0,5}"
    r"|(?:all\s+)?(?P<cnt_b>\d+|two|three|four|five|six|seven|eight)\s+"
    r"(?:things|conditions|checks|facts|points|requirements|criteria|parts)(?:\s+[\w']+){0,5})\s*:\s*",
    re.IGNORECASE,
)

_BRIDGE_WORDS = (
    r"(?:on\s+top\s+of\s+(?:both|all)\s+of\s+(?:those|them|these)\s*,?\s*"
    r"|in\s+addition(?:\s+to\s+(?:that|those|both))?\s*,?\s*"
    r"|at\s+the\s+same\s+time\s*,?\s*"
    r"|besides\s+that\s*,?\s*"
    r"|furthermore\s*,?\s*"
    r"|moreover\s*,?\s*"
    r"|also\s+)?"
)
_AND_SEP_RE = re.compile(rf"(?:\s*[,;]\s*and\s+|\s+and\s+){_BRIDGE_WORDS}", re.IGNORECASE)
_OR_SEP_RE = re.compile(r"(?:\s*[,;]\s*or\s+|\s+or\s+)", re.IGNORECASE)
_COMMA_OR_SEMI_RE = re.compile(r"\s*[,;](?!\s*(?:and|or)\b)\s*", re.IGNORECASE)


def _spoken_int(raw: str | None) -> int | None:
    if not raw:
        return None
    low = raw.lower()
    if low.isdigit():
        return int(low)
    return _SPOKEN_COUNTS.get(low)


def _starts_nested_construct(s: str) -> bool:
    s = _ORDINAL_PREFIX_RE.sub("", s.lstrip(), count=1)
    return bool(
        _NOT_PREFIX_RE.match(s)
        or _BOTH_PREFIX_RE.match(s)
        or _EITHER_PREFIX_RE.match(s)
        or _COLON_ANY_HEADER_RE.match(s)
        or _COLON_ALL_HEADER_RE.match(s)
    )


def _consume_leaf_prefix(s: str, literals: dict[str, str]) -> tuple[dict[str, Any], str]:
    """Consume the shortest valid leaf from the start of s that ends at end-of-string or a logical separator."""
    s = s.lstrip()
    # Collect candidate split points: logical 'and', 'or', ',', ';' and end of string
    candidates: list[int] = []
    for pat in (_AND_SEP_RE, _OR_SEP_RE, _COMMA_OR_SEMI_RE):
        for m in pat.finditer(s):
            if m.start() > 0:
                candidates.append(m.start())
    candidates = sorted(set(candidates))
    candidates.append(len(s))

    for pos in candidates:
        prefix = s[:pos].strip()
        if not prefix or _starts_nested_construct(prefix):
            continue
        try:
            node = _parse_leaf(prefix, literals)
            return node, s[pos:]
        except CompilationError:
            continue
    raise CompilationError(f"Could not parse atomic condition at start of: {_restore_phrase_internals(s)!r}")


def _consume_unit(s: str, literals: dict[str, str], depth: int = 0) -> tuple[dict[str, Any], str]:
    """Consume one complete logical unit (a group, a negation, or a single atomic leaf)."""
    if depth > 24:
        raise CompilationError("Maximum condition nesting depth exceeded")
    s = _ORDINAL_PREFIX_RE.sub("", s.lstrip(" "), count=1)
    if not s:
        raise CompilationError("Expected condition unit, found end of text")

    m_not = _NOT_PREFIX_RE.match(s)
    if m_not:
        child, rest = _consume_unit(s[m_not.end() :], literals, depth + 1)
        return {"not": child}, rest

    m_any_hdr = _COLON_ANY_HEADER_RE.match(s)
    if m_any_hdr:
        expected_cnt = _spoken_int(m_any_hdr.group("cnt_a"))
        children, rest = _consume_list("any", s[m_any_hdr.end() :], literals, expected_cnt, depth + 1)
        return {"any": children}, rest

    m_all_hdr = _COLON_ALL_HEADER_RE.match(s)
    if m_all_hdr:
        expected_cnt = _spoken_int(m_all_hdr.group("cnt_a") or m_all_hdr.group("cnt_b"))
        children, rest = _consume_list("all", s[m_all_hdr.end() :], literals, expected_cnt, depth + 1)
        return {"all": children}, rest

    m_both = _BOTH_PREFIX_RE.match(s)
    if m_both:
        first, rest = _consume_unit(s[m_both.end() :], literals, depth + 1)
        m_and = _AND_SEP_RE.match(rest)
        if not m_and:
            raise CompilationError(f"Expected 'and' matching 'both', got: {_restore_phrase_internals(rest)!r}")
        second, rest2 = _consume_unit(rest[m_and.end() :], literals, depth + 1)
        return {"all": [first, second]}, rest2

    m_either = _EITHER_PREFIX_RE.match(s)
    if m_either:
        branches = []
        first, rest = _consume_unit(s[m_either.end() :], literals, depth + 1)
        branches.append(first)
        while True:
            m_comma = _COMMA_OR_SEMI_RE.match(rest)
            if m_comma:
                mid, rest = _consume_unit(rest[m_comma.end() :], literals, depth + 1)
                branches.append(mid)
                continue
            break
        m_or = _OR_SEP_RE.match(rest)
        if not m_or:
            raise CompilationError(f"Expected 'or' matching 'either', got: {_restore_phrase_internals(rest)!r}")
        last, rest2 = _consume_unit(rest[m_or.end() :], literals, depth + 1)
        branches.append(last)
        return {"any": branches}, rest2

    return _consume_leaf_prefix(s, literals)


def _consume_list(
    mode: str,
    s: str,
    literals: dict[str, str],
    expected_count: int | None,
    depth: int,
) -> tuple[list[dict[str, Any]], str]:
    items: list[dict[str, Any]] = []
    primary_sep = _AND_SEP_RE if mode == "all" else _OR_SEP_RE
    opposite_sep = _OR_SEP_RE if mode == "all" else _AND_SEP_RE

    first, rest = _consume_unit(s, literals, depth)
    items.append(first)

    while rest.strip():
        if expected_count is not None and len(items) >= expected_count:
            break
        m_prim = primary_sep.match(rest)
        if m_prim:
            nxt, rest = _consume_unit(rest[m_prim.end() :], literals, depth)
            items.append(nxt)
            continue
        m_comma = _COMMA_OR_SEMI_RE.match(rest)
        if m_comma:
            nxt, rest = _consume_unit(rest[m_comma.end() :], literals, depth)
            items.append(nxt)
            continue
        if opposite_sep.match(rest):
            break
        break

    if expected_count is not None and len(items) != expected_count:
        raise CompilationError(f"Spoken list promised {expected_count} conditions, parsed {len(items)}")
    return items, rest


def _parse_top_condition(cond_work: str, literals: dict[str, str]) -> dict[str, Any]:
    protected = _protect_phrase_internals(cond_work)
    first, rest = _consume_unit(protected, literals, depth=0)
    rest_stripped = rest.strip(" .")
    if not rest_stripped:
        return first

    # Top-level unprefixed chain: "A, and B, and C" or "A or B or C" (never mixed bare A and B or C!)
    if _AND_SEP_RE.match(rest) or _COMMA_OR_SEMI_RE.match(rest):
        items = [first]
        saw_and = False
        cur = rest
        while cur.strip(" ."):
            m_and = _AND_SEP_RE.match(cur)
            if m_and:
                saw_and = True
                nxt, cur = _consume_unit(cur[m_and.end() :], literals, depth=0)
                items.append(nxt)
                continue
            m_or = _OR_SEP_RE.match(cur)
            if m_or:
                if saw_and:
                    raise CompilationError("Ambiguous bare 'and' mixed with 'or'")
                # Actually a comma-or disjunction "A, B, or C"! Re-parse as disjunction below.
                items = []
                break
            m_comma = _COMMA_OR_SEMI_RE.match(cur)
            if m_comma:
                nxt, cur = _consume_unit(cur[m_comma.end() :], literals, depth=0)
                items.append(nxt)
                continue
            raise CompilationError(f"Unconsumed trailing condition text: {_restore_phrase_internals(cur)!r}")
        if items:
            if cur.strip(" ."):
                raise CompilationError(f"Unconsumed trailing condition text: {_restore_phrase_internals(cur)!r}")
            return {"all": items}

    # Try top-level disjunction: "A or B" or "A, B, or C"
    items = [first]
    saw_or = False
    cur = rest
    while cur.strip(" ."):
        m_or = _OR_SEP_RE.match(cur)
        if m_or:
            saw_or = True
            nxt, cur = _consume_unit(cur[m_or.end() :], literals, depth=0)
            items.append(nxt)
            continue
        m_comma = _COMMA_OR_SEMI_RE.match(cur)
        if m_comma:
            nxt, cur = _consume_unit(cur[m_comma.end() :], literals, depth=0)
            items.append(nxt)
            continue
        raise CompilationError(f"Unconsumed or ambiguous trailing condition text: {_restore_phrase_internals(cur)!r}")
    if not saw_or:
        raise CompilationError("Comma-separated top-level clauses lacked conjunction/disjunction word")
    return {"any": items}


def validate_condition_ast(node: Any, depth: int = 0) -> None:
    if depth > 24 or not isinstance(node, dict):
        raise CompilationError("Invalid AST node structure or excessive depth")
    keys = set(node.keys())
    if keys in ({"all"}, {"any"}):
        key = "all" if "all" in node else "any"
        children = node[key]
        if not isinstance(children, list):
            raise CompilationError(f"{key} children must be a list")
        for child in children:
            validate_condition_ast(child, depth + 1)
        return
    if keys == {"not"}:
        validate_condition_ast(node["not"], depth + 1)
        return
    if keys == {"fact", "op", "value"}:
        fact, op, val = node["fact"], node["op"], node["value"]
        if not isinstance(fact, str) or not fact:
            raise CompilationError("Leaf fact must be a non-empty string")
        if (
            fact not in EVENT_FIELDS
            and fact not in BUILTINS
            and fact not in FEATURES
            and not fact.startswith("unknown:")
        ):
            raise CompilationError(f"Unrecognized fact key: {fact}")
        if op not in _VALID_OPS:
            raise CompilationError(f"Invalid operator: {op}")
        if op in ("gt", "gte", "lt", "lte") and type(val) is not int:
            raise CompilationError(f"Numeric operator {op} requires integer value")
        if op in ("in", "not_in"):
            if not isinstance(val, list) or not all(type(x) in (str, int, bool, type(None)) for x in val):
                raise CompilationError(f"{op} requires a list of scalars")
        if op == "contains_any":
            if not isinstance(val, list) or not all(type(x) is str for x in val):
                raise CompilationError("contains_any requires a list of strings")
        if op == "is_missing" and val is not None:
            raise CompilationError("is_missing value must be None")
        if op in ("eq", "neq") and type(val) not in (str, int, bool, type(None)):
            raise CompilationError(f"{op} requires a scalar value")
        return
    raise CompilationError(f"Malformed AST node keys: {keys}")


def compile_text(text: str) -> dict[str, Any]:
    """Compile one spoken English rule into {'when': ..., 'then': ..., 'stop': ...}."""
    if not isinstance(text, str):
        raise CompilationError("Rule text must be a string")
    cached = _COMPILE_CACHE.get(text)
    if cached is not None:
        return copy.deepcopy(cached)

    work, literals = _extract_string_literals(text)
    cond_work, outcome, stop = _split_condition_and_outcome(work)
    when = _parse_top_condition(cond_work, literals)
    validate_condition_ast(when)
    if outcome["decision"] not in _VALID_DECISIONS or outcome["reason"] not in _VALID_REASONS:
        raise CompilationError("Invalid compiled outcome")
    if outcome["freeze"] and outcome["decision"] != "DECLINE":
        raise CompilationError("Freeze only valid on DECLINE")

    result = {"when": when, "then": outcome, "stop": stop}
    _COMPILE_CACHE[text] = copy.deepcopy(result)
    return result


def fallback_ruleset(raw_ruleset: dict[str, Any]) -> Ruleset:
    """Zero-rule ruleset used when SESSION_START compilation fails with 422."""
    default = raw_ruleset["default"]
    return Ruleset(
        default={"decision": default["decision"], "reason": default["reason"]},
        rules=(),
        read_set=(),
    )


def compile_ruleset(raw_ruleset: dict[str, Any]) -> Ruleset:
    """Compile an entire ruleset, skipping disabled rules completely."""
    default = raw_ruleset["default"]
    enabled_raw = [r for r in raw_ruleset["rules"] if r["enabled"] is True]
    enabled_raw.sort(key=lambda r: (r["priority"], r["id"]))

    compiled_rules: list[Rule] = []
    seen_reads: dict[str, None] = {}
    for item in enabled_raw:
        parsed = compile_text(item["text"])
        rule = Rule(
            id=item["id"],
            when=parsed["when"],
            outcome=parsed["then"],
            stop=parsed["stop"],
        )
        compiled_rules.append(rule)
        for fact_name in references(rule.when):
            if fact_name in BUILTINS or fact_name in FEATURES:
                seen_reads[fact_name] = None

    return Ruleset(
        default={"decision": default["decision"], "reason": default["reason"]},
        rules=tuple(compiled_rules),
        read_set=tuple(seen_reads),
    )
