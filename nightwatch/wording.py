"""Ground a spoken fact description in the Rule Language keyword table."""

import re


def has(text: str, pattern: str) -> bool:
    return re.search(pattern, text) is not None


def unknown(description: str) -> str:
    return "unknown:" + description.strip()


TYPE_WORDS = {
    "TRANSFER": r"\btransfers?\b|\btransferred\b",
    "MFS_CASHOUT": r"\bcash(?:ed)?[ -]?outs?\b|\bcash withdrawals?\b|\bcashed out\b",
    "CARD_TXN": r"\bcard(?:s|['’]s)?[ -](?:payments?|transactions?|charges?|purchases?|spends?)\b|\b(?:payments?|transactions?|charges?|purchases?|spends?) (?:made )?(?:on|to|with|using) (?:this|the|a|same) card\b",
    "BILL_PAY": r"\bbill[ -](?:payments?|pays?)\b|\bbills? (?:paid|settled)\b|\bpaid (?:\w+ ){0,2}bills?\b",
    "SALARY_CREDIT": r"\bsalar(?:y|ies)\b|\bpayroll credits?\b",
    "REMITTANCE_IN": r"\bremittances?\b|\bmoney (?:sent|received) from abroad\b",
    "LOGIN": r"\blog(?:s|ged|ging)?[ -]?(?:in|on)s?\b|\bsign(?:s|ed|ing)?[ -]?ins?\b|\blogins?\b",
    "DEVICE_CHANGE": r"\bdevice[ -](?:changes?|switch(?:es)?)\b|\b(?:changed|switched|changing|switching) (?:\w+ ){0,3}devices?\b",
    "SIM_SWAP": r"\bsim\b",
    "PASSWORD_RESET": r"\b(?:password|passcode)\b.*\breset|\breset\b.*\bpassword\b",
    "BENEFICIARY_ADD": r"\bbeneficiar(?:y|ies)\b.*\badd|\badd(?:ed|ing)?\b.*\b(?:beneficiar|payee|recipient)|\bbeneficiary add\b",
    "ANALYST_VERDICT": r"\banalyst(?:s|'s|s')? (?:verdict|ruling)\b",
    "SESSION_START": r"\b(?:session|night) start\b|\bstart of (?:the )?(?:session|night)\b",
    "SESSION_END": r"\b(?:session|night) end\b|\bend of (?:the )?(?:session|night)\b",
    "RULES_UPDATE": r"\brules?(?:et)? update\b",
}

PAYMENTS = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}
LATEST = r"\b(?:last|latest|prior|previous|preceding|most recent|recent|earlier|previously|before this one)\b"
PAYEE = (
    r"\b(?:payees?|recipients?|counterpart(?:y|ies)|receivers?|destinations?|beneficiar(?:y|ies))\b"
    r"|\baccount\s+receiving\b|\b(?:receiving|target|destination|credited)\s+account\b"
    r"|\baccount\s+(?:to\s+which\s+(?:this|the)\s+(?:transfer|money|funds|payment)|(?:that\s+)?(?:this|the)\s+(?:transfer|money|funds|payment)\s+(?:is|was)\s+(?:being\s+)?sent\s+to|being\s+credited)\b"
)
CUSTOMER = r"\b(?:customers?|clients?|persons?|people|individuals?|users?)\b"
MEMO = r"\b(?:memos?|notes?|messages?|narrations?|remarks?|descriptions? of payments?|free text)\b"
FAIL = (
    r"\b(?:failed|unsuccessful|failure|rejected|unsuccessfully|failed\s+to"
    r"|didn't\s+succeed|did\s+not\s+succeed|without\s+(?:any\s+)?success|without\s+succeeding"
    r"|no\s+success|not\s+(?:been\s+)?successful|not\s+succeed(?:ed)?|never\s+succeeded"
    r"|was(?:n't|\s+not)\s+successful|were(?:n't|\s+not)\s+successful"
    r"|could(?:n't|\s+not)\s+(?:log|sign)[ -]?in|unable\s+to\s+(?:log|sign)[ -]?in)\b"
    r"|\bsuccess\b.{0,15}\bfalse\b"
)
DISTINCT = r"\b(?:distinct|unique|different|separate)\b"
TOTAL = r"\b(?:sum|summed|total|totalled|combined|cumulative|altogether|aggregate|added together)\b|\bhow much\b"
MAXIMUM = r"\b(?:maximum|max|largest|biggest|highest|greatest|most expensive|single largest)\b"
WINDOW = re.compile(r"(?<![\w\d-])(\d+)\s*(?:-\s*)?(?:minutes?|mins?)\b")
INCLUDE = r"\b(?:includ\w*|count\w*|with|plus|also|along with|taking into account)\s+(?:(?:the|this|that|our)\s+)?(?:(?:current|present|ongoing)\b|this\s+(?:one|event|payment|transaction|transfer|cash[ -]?out|charge|attempt|bill)\b)|\b(?:even |also )?(?:this|current|present) (?:(?:one|event|payment|transaction|transfer|cash[ -]?out|charge|attempt|bill) )?(?:itself|included|counts|contributes|counted|is included|is counted|as well|too|also)\b|\bthis one (?:too|included|as well|also)\b|\bitself included\b"
EXCLUDE = r"\b(?:exclud\w*|without(?:\s+(?:including|counting))?|except|omit\w*|not\s+(?:including|counting)|leaving\s+(?:out|aside))\s+(?:the\s+)?(?:current|present|this)\b|\b(?:current|present|this) (?:\w+ ){0,2}(?:excluded|does not count|is not counted|doesn't count|does not contribute)\b"


def sources(s: str) -> set[str]:
    events = {event for event, pattern in TYPE_WORDS.items() if has(s, pattern)}
    if has(s, r"\boutgoing (?:payments?|money|transactions?)\b|\bmoney[ -]out (?:payments?|events?|transactions?)\b"):
        events |= PAYMENTS
    return events


def history_window(s: str) -> int | None:
    times = WINDOW.findall(s)
    return int(times[0]) if times else None


_UNPUBLISHED_GROUP_KEY_NOUNS = (
    r"merchants?|stores?|shops?|vendors?"
    r"|cit(?:y|ies)|districts?|places?|locations?|geos?|geograph(?:y|ies)|areas?"
    r"|countr(?:y|ies)|nations?"
    r"|(?:mfs\s+)?agents?"
    r"|billers?|biller\s+categor(?:y|ies)|merchant\s+categor(?:y|ies)"
    r"|banks?|rails?|networks?|entry\s+modes?"
)


def _has_unpublished_group_key(s: str) -> bool:
    return has(s, rf"\b(?:same|this|current)\s+(?:particular\s+)?(?:{_UNPUBLISHED_GROUP_KEY_NOUNS})\b")


def _group_keys(s: str) -> set[str]:
    keys = (
        ("counterparty.account_id", r"payees?|recipients?|counterpart(?:y|ies)|receivers?|destinations?"),
        ("device_id", r"devices?|handsets?|phones?"),
        ("card_id", r"cards?"),
        ("customer.id", r"customers?|clients?|persons?|users?"),
        ("account_id", r"accounts?|senders?"),
    )
    found = {
        key for key, noun in keys
        if has(s, rf"\b(?:same|this|current) (?:source |sending |customer's |payment |bank |particular )?(?:{noun})\b")
    }
    if found:
        return found
    return {
        key for key, noun in keys
        if has(s, rf"\b(?:the|their) (?:source |sending |customer's |payment |bank |particular )?(?:{noun})\b")
    }


def _historical(s: str, minutes: int) -> str:
    from .facts import FEATURES

    if _has_unpublished_group_key(s):
        return unknown(s)
    if has(
        s,
        r"\b(?:median|mean|average|avg|minimum|min|smallest|lowest|percentile|quartile|variance"
        r"|standard\s+deviation|std\s*dev|mode|ratio|proportion|percentage|earliest|oldest)\b",
    ):
        return unknown(s)
    if has(
        s,
        r"\bintrinsic_other_filter\b|__qstr_[a-z]+__"
        r"|\b(?:npsb|beftn|rtgs|internal|online|point[ -]of[ -]sale|pos|fraudster|confirmed\s+fraud"
        r"|elderly|salaried|student|expat)\b",
    ):
        return unknown(s)

    events = sources(s)
    candidate_keys = _group_keys(s)
    distinct = has(s, DISTINCT) or (
        has(s, r"\b(?:number of|how many|count of|many)\b") and
        has(s, r"\b(?:agents|devices|senders|payers|people|customers|sending accounts)\b")
    )
    if distinct and has(s, PAYEE) and has(s, r"\b(?:sender|payer|accounts?|people|customers?)s?\b"):
        candidate_keys = {"counterparty.account_id"}
        events = events or {"TRANSFER"}
    if distinct and has(s, r"\bagents?\b"):
        events = events or {"MFS_CASHOUT"}
    if not events and has(s, r"\bcard\b") and has(s, r"\b(?:purchases?|charges?|payments?|transactions?|spends?|used)\b"):
        events = {"CARD_TXN"}
    if not events and has(s, r"\bbills?\b"):
        events = {"BILL_PAY"}
    if not events and has(s, r"\b(?:senders?|payers?|sent|paid (?:to|this))\b") and has(s, PAYEE):
        events = {"TRANSFER"}

    aggregate = "count"
    if distinct:
        aggregate = "distinct"
    elif has(s, MAXIMUM):
        aggregate = "max"
    elif has(s, TOTAL) and not has(s, r"\b(?:total (?:number|count)|(?:number|count) in total)\b"):
        aggregate = "sum"
    # The desk sometimes says that an account "sent N Taka in total".
    if aggregate == "count" and has(s, r"\b(?:worth of|worth in|value of (?:all|the earlier)|amount (?:sent|spent|paid) (?:in|on))\b"):
        aggregate = "sum"
    if aggregate == "count" and has(s, r"\bamount\b") and not has(
        s,
        r"\b(?:number|count|how\s+many|times|intrinsic_small|intrinsic_big)\b",
    ):
        return unknown(s)

    predicate = ""
    if has(s, FAIL):
        predicate = "failed"
    elif has(s, r"\bsuccess(?:ful(?:ly)?)?\b|\bsucceeded\b"):
        predicate = "successful"
    elif has(s, r"\b(?:intrinsic_small|intrinsic_big)\b"):
        predicate = "small" if "intrinsic_small" in s else "big"
    elif events == {"TRANSFER"} and has(s, PAYEE) and has(s, r"\b(?:new|never|first[ -]time|unfamiliar|unknown)\b|\bfirst.{0,15}(?:missing|null)\b"):
        predicate = "new_payee"

    include = None
    if has(s, EXCLUDE):
        include = False
    elif has(s, INCLUDE) or has(s, r"\b(?:including|counting|plus|along with) this (?:one|payment|event|transfer|transaction|attempt|cash-out|charge)\b"):
        include = True

    matches = [
        (name, spec) for name, spec in FEATURES.items()
        if spec.minutes == minutes and spec.aggregate == aggregate and
        set(spec.event_types) == events and (not candidate_keys or spec.key in candidate_keys) and
        (spec.predicate or "") == predicate and (include is None or spec.include_current == include)
    ]
    if len(matches) == 1:
        return matches[0][0]
    if len(matches) > 1 and include is None:
        previous_only = [name for name, spec in matches if not spec.include_current]
        if len(previous_only) == 1:
            return previous_only[0]
    return unknown(s)


def ground(s: str, original: str) -> str:
    """Resolve one complete fact phrase, with its comparison value removed."""
    s = " ".join(s.strip(" ,:.").split())
    if has(
        s,
        r"\b(?:score|rating|unpublished|unsupported|unlisted|ip\s+address|mac\s+address|"
        r"latitude|longitude|gps|imei|imsi|operating\s+system|browser|user\s+agent|app\s+version|"
        r"phone\s+number|email|postal\s+code|zip\s+code|occupation|gender|kyc|cvv|pin\s+code)\b",
    ):
        return unknown(s)
    minutes = history_window(s)
    if minutes is not None:
        return _historical(s, minutes)
    previous = has(s, LATEST)
    elapsed = (
        has(original, r"\b(?:minutes?|mins?|elapsed|ago|since|time passed|time passed since)\b")
        and not (has(original, r"\bdays?\b") and not has(original, r"\b(?:minutes?|mins?)\b"))
    )
    if has(s, MEMO):
        if previous:
            if _has_unpublished_group_key(s):
                return unknown(s)
            memo_keys = _group_keys(s)
            if memo_keys and "account_id" not in memo_keys:
                return unknown(s)
            memo_events = sources(s)
            if memo_events == {"TRANSFER"}:
                return "f.last_memo"
            if memo_events == {"TRANSFER", "MFS_CASHOUT"}:
                return "f.last_out_memo"
            return unknown(s)
        return "event.memo"
    if (has(s, r"\bmethod|\bhow\b|\bmeans\b|\bmechanism\b|\bchannel\b") and has(s, r"\b(?:password|reset)\b")):
        return "f.last_reset_method" if previous else "event.method"
    if (has(s, r"\bnew device|\bnew handset|\breplacement device|\bdevice.{0,35}(?:switched|moved|changed) to|\bdevice.{0,12}(?:after|following)\b")):
        return "f.new_device" if previous else "event.new_device_id"

    if elapsed:
        if has(s, r"\b(?:added|adding|add|saved|registered)\b") and has(s, PAYEE):
            return "counterparty.mins_since_beneficiary_add"
        if has(s, TYPE_WORDS["SIM_SWAP"]):
            return "f.mins_since_sim_swap"
        if has(s, TYPE_WORDS["DEVICE_CHANGE"]) or (has(s, r"\bdevices?\b") and has(s, r"\b(?:change|changed|switch|switched|moved|replaced)\b")):
            return "f.mins_since_device_change"
        if has(s, TYPE_WORDS["PASSWORD_RESET"]):
            return "f.mins_since_reset"
        if has(s, TYPE_WORDS["LOGIN"]):
            return "f.mins_since_fail" if has(s, FAIL) else "f.mins_since_login"
        if PAYMENTS <= sources(s):
            return "f.mins_since_out"
        if has(s, r"\b(?:minutes?|mins?)\b.*\bsince\b"):
            return unknown(s)

    if has(s, r"\b(?:percent(?:age)?|proportion|fraction|pct)\b|%") and has(s, r"\b(?:month|monthly|average|usual)\w*\b"):
        return "txn.amount_pct_of_monthly_avg"
    if has(s, r"\bbalance\b|\b(?:available|spendable) (?:amount|money|funds)\b|\b(?:could|can) (?:still )?spend\b|\b(?:available|left) to spend\b|\bavailable on (?:the |this )?account\b|\bfunds (?:available|left)\b"):
        return "account.balance"
    if has(s, r"\b(?:hour|hour-of-day|clock hour)\b"):
        return "txn.hour"
    if has(s, r"\b(?:home|usual)\b") and (has(s, r"\b(?:matches?|same|at home|away from|is home|is at|outside|equals?|differs?|different from)\b") or has(s, r"\b(?:made|happens?|occur(?:s|red)?|located|takes place)\b")):
        return "txn.geo_is_home"
    if has(s, r"\b(?:confirmed|flagged|identified|known|verified|found|marked|deemed|proven)\b") and has(s, r"\bfraud(?:ster|ulent)?\b") and has(s, PAYEE):
        return "counterparty.confirmed_fraud"
    if has(s, PAYEE) and has(s, r"\b(?:days|calendar days|how long)\b") and has(s, r"\b(?:first|initial|paid)\b"):
        return "counterparty.first_seen_days"
    if has(s, r"\b(?:first|initial)\b") and has(s, r"\bdate\b") and has(s, PAYEE):
        return "event.counterparty.first_seen"
    if has(s, PAYEE) and has(
        s,
        r"\b(?:new|never\s+(?:been\s+)?paid|never\s+sent|unfamiliar|first[ -]time"
        r"|paid\s+(?:this\s+payee\s+)?before|paid\s+previously|paid\s+in\s+the\s+past"
        r"|already\s+(?:been\s+)?paid|previously\s+paid|(?:has|have|had)\s+(?:already\s+)?(?:been\s+)?paid"
        r"|been\s+paid\s+before)\b",
    ):
        return "counterparty.is_new"
    if has(s, r"\b(?:first|initial)\b") and has(s, r"\b(?:date|paid|payment|seen)\b") and has(s, PAYEE):
        return "event.counterparty.first_seen"
    if has(s, r"\b(?:age|old)\b") and has(s, r"\baccount\b") or has(s, r"\baccount\b.*\b(?:opened|open for|established)\b"):
        return "event.customer.account_age_days"
    if has(s, r"\b(?:inactive|inactivity|last active|last activity|dormant|dormancy|last used|last (?:did|transacted))\b"):
        return "event.customer.last_active_days"
    if has(s, r"\b(?:average|usual|typical)\b") and has(s, r"\bmonthly\b|\bper month\b|\beach month\b|\ba month\b"):
        return "event.customer.avg_monthly_out"
    if has(s, r"\b(?:amount|payment sum)\b"):
        return "event.amount"
    if has(s, r"^(?:the\s+)?(?:id|identifier)\s+of\s+(?:the\s+|this\s+)?customer\b|^(?:the\s+|this\s+)?customer\s+who\b"):
        return "event.customer.id"
    if has(s, r"^(?:the\s+|this\s+)?(?:device|handset|phone)\s+used\b|\bwhich\s+(?:device|handset|phone)\b"):
        return "event.device_id"
    if has(
        s,
        r"\b(?:entry[ -]mode|online|point[ -]of[ -]sale"
        r"|(?:how|way|manner|method)\s+(?:in\s+which\s+|by\s+which\s+)?(?:the\s+|this\s+)?card\s+(?:was|is)\s+used"
        r"|mode\s+of\s+(?:card\s+)?entry|card\s+entry(?:\s+mode)?)\b",
    ):
        return "event.entry_mode"
    if has(s, r"\bcard\s+(?:used|id|identifier|number)\b|\bwhich\s+card\b"):
        return "event.card_id"
    if has(s, r"^(?:the\s+|this\s+)?(?:mfs\s+)?agent\b|\bwhich\s+(?:mfs\s+)?agent\b"):
        return "event.agent_id"
    if has(s, r"\b(?:segment|customer category|customer group|customer class|customer type|kind of customer)\b"):
        return "event.customer.segment"
    if has(s, r"\bage(?:d|s)?\b|\bage[ -](?:group|band|bracket|range)\b"):
        return "event.customer.age_band"
    if has(s, r"\b(?:home|usual) (?:city|place|location|district|area|geo)|\bwhere .*?(?:lives?|usually located|based)\b|\bhometown\b"):
        return "event.customer.home_geo"
    if has(s, r"\bmerchant\b"):
        if has(s, r"\bcountry\b|\bnation\b|\bwhere .*? located\b"):
            return "event.merchant.country"
        if has(s, r"\b(?:category|type|kind|sells|business|specialty)\b"):
            return "event.merchant.category"
        return "event.merchant.id"
    if has(s, r"\b(?:biller|bill)\b") and has(s, r"\b(?:category|type|kind)\b"):
        return "event.biller_category"
    if has(s, r"\b(?:rail|network|payment channel|transfer route)\b") or (
        has(s, TYPE_WORDS["TRANSFER"]) and has(s, r"\bsent (?:by|over|via|through|on)\b")
    ):
        return "event.rail"
    if has(s, PAYEE):
        beneficiary = has(
            s,
            r"\bbeneficiar(?:y|ies)\b|\b(?:newly |just )?(?:saved|added|registered)\b.{0,20}\bpayees?\b"
            r"|\bpayees?\b.{0,30}\b(?:saved|added|registered)\b",
        )
        prefix = "event.beneficiary." if beneficiary else "event.counterparty."
        if has(s, r"\bbank\b") and not has(s, r"\bbank account\b"):
            return prefix + "bank"
        if has(s, r"\b(?:name|called|named)\b") or has(original, r"\b(?:is|are|was|were)\s+(?:not\s+)?(?:named|called)\b"):
            return prefix + "name"
        return prefix + "account_id"
    if has(s, r"\b(?:salary|payroll|employer)\b") and has(s, r"\b(?:source|who|from|payer|paid|employer|pays|paying)\b"):
        return "event.source"
    if (has(s, r"\b(?:country|nation)\b") and has(s, r"\b(?:remittance|sent|abroad|origin|source)\b")) or (
        has(s, r"\bremittances?\b") and has(s, r"\b(?:where|from|origin|came)\b")
    ):
        return "event.source_country"
    if has(s, r"\b(?:verdict|analyst's decision|analysts' decision)\b"):
        if has(s, r"\b(?:sequence|earlier event|referenced event|reference)\b"):
            return "event.ref_seq"
        return "event.verdict"
    if has(s, r"\b(?:refere(?:nce|nced)|sequence)\b") and has(s, r"\b(?:earlier|prior|original|event|sequence)\b"):
        return "event.ref_seq"
    if has(s, r"\b(?:success|successful|succeeded|worked|failed)\b") and has(s, TYPE_WORDS["LOGIN"]):
        return "event.success"
    if has(s, r"\b(?:old|previous|former|original) (?:device|handset)|\bdevice (?:used )?before\b"):
        return "event.old_device_id"
    if has(s, r"\b(?:geo|place|city|district|location|geography|where)\b"):
        return "event.geo"
    if has(s, r"\b(?:device|handset|phone)\b"):
        return "event.device_id"
    if has(s, r"\bagent\b"):
        return "event.agent_id"
    if has(s, r"\bcard\b") and not has(s, TYPE_WORDS["CARD_TXN"]):
        return "event.card_id"
    if has(s, r"\b(?:account|sender)\b") and not has(s, r"\bamount\b"):
        return "event.account_id"
    if has(s, r"\b(?:amount|value|size|taka|payment sum)\b"):
        return "event.amount"
    if has(s, r"\b(?:kind|type|event|transaction|payment)\b"):
        return "event.type"
    if has(s, CUSTOMER):
        return "event.customer.id"
    return unknown(s)
