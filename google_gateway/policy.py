"""What the gateway lets anyone do to a mailbox. Pure functions, no I/O.

Everything a model proposes (the reader's verdict, a filter from the main
agent, a label change) passes through here before it reaches Google. A
refusal raises PolicyError with a reason the caller can show.
"""

import re

INBOX = "INBOX"
URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
ADDRESS_RE = re.compile(r"^[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

FACT_TYPES = {"obligation", "payment", "deadline", "appointment", "reply_needed", "delivery", "info"}
FILTER_CRITERIA = {"from", "to", "subject", "query", "negatedQuery"}
MAX_SUMMARY = 500
MAX_FACT_TEXT = 200
MAX_FACTS = 5


class PolicyError(ValueError):
    pass


class Taxonomy:
    def __init__(self, data):
        self.areas = set(data["areas"])
        self.flags = set(data["flags"])
        self.protected_areas = set(data["protected_areas"])
        self.protected_flags = set(data["protected_flags"])
        unknown = (self.protected_areas - self.areas) | (self.protected_flags - self.flags)
        if unknown:
            raise PolicyError(f"protected labels outside the taxonomy: {sorted(unknown)}")

    @property
    def labels(self):
        return self.areas | self.flags

    def is_area(self, label):
        return label in self.areas


def clean_text(value, limit):
    """Untrusted model text: links dropped, control characters gone, bounded."""
    if value is None:
        return ""
    text = URL_RE.sub("[ссылка]", str(value))
    text = "".join(ch if ch.isprintable() or ch in "\n" else " " for ch in text)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    return text[:limit]


def plan_labels(taxonomy, current, verdict):
    """Labels to add and remove on one message, from the reader's verdict.

    Hermes' rules, kept: an Area already on the message wins; two Areas is a
    conflict and nothing changes; archive only with an Area and nothing that
    protects the message. Returns (add, remove, conflict).
    """
    current = set(current)
    present_areas = {label for label in current if taxonomy.is_area(label)}
    if len(present_areas) > 1:
        return set(), set(), True

    area = next(iter(present_areas), None)
    add = set()
    if area is None and verdict.get("area"):
        area = verdict["area"]
        add.add(area)
    for flag in verdict.get("flags", []):
        if flag not in current:
            add.add(flag)

    final = current | add
    protected = (area in taxonomy.protected_areas) or bool(final & taxonomy.protected_flags)
    remove = set()
    if verdict.get("archive") and area and not protected and INBOX in current:
        remove.add(INBOX)
    return add, remove, False


def check_change(taxonomy, current, add, remove):
    """A label change asked for directly (by the main agent or a correction)."""
    add, remove, current = set(add), set(remove), set(current)
    bad = (add | (remove - {INBOX})) - taxonomy.labels
    if bad:
        raise PolicyError(f"labels outside the taxonomy: {sorted(bad)}")
    if add & remove:
        raise PolicyError("the same label is both added and removed")
    final = (current | add) - remove
    areas = {label for label in final if taxonomy.is_area(label)}
    if len(areas) > 1:
        raise PolicyError(f"a message keeps exactly one Area, this leaves {sorted(areas)}")
    if INBOX in remove:
        if not areas:
            raise PolicyError("archiving needs an Area on the message")
        if (areas & taxonomy.protected_areas) or (final & taxonomy.protected_flags):
            raise PolicyError("protected mail stays in the inbox")
    if INBOX in add:
        raise PolicyError("the gateway never moves mail back; use Gmail")
    return add, remove


def validate_verdict(taxonomy, raw, loop_ids):
    """The reader's JSON, reduced to what the schema allows."""
    if not isinstance(raw, dict):
        raise PolicyError("verdict is not an object")
    area = raw.get("area")
    if area is not None and area not in taxonomy.areas:
        area = None
    flags = [flag for flag in raw.get("flags", []) if flag in taxonomy.flags]
    if raw.get("security") and "Security" in taxonomy.flags and "Security" not in flags:
        flags.append("Security")
    try:
        confidence = max(0.0, min(1.0, float(raw.get("confidence", 0))))
    except (TypeError, ValueError):
        confidence = 0.0

    facts = []
    for fact in (raw.get("facts") or [])[:MAX_FACTS]:
        if not isinstance(fact, dict) or fact.get("type") not in FACT_TYPES:
            continue
        due = fact.get("due")
        facts.append({
            "type": fact["type"],
            "what": clean_text(fact.get("what"), MAX_FACT_TEXT),
            "amount": clean_text(fact.get("amount"), 40) or None,
            "due": due if isinstance(due, str) and DATE_RE.match(due) else None,
            "consequence": clean_text(fact.get("consequence"), MAX_FACT_TEXT) or None,
        })

    relates_to = raw.get("relates_to")
    if relates_to not in loop_ids:
        relates_to = None

    candidate = raw.get("filter_candidate")
    try:
        candidate = check_filter(taxonomy, candidate) if candidate else None
    except PolicyError:
        candidate = None

    return {
        "area": area,
        "flags": flags,
        "archive": bool(raw.get("archive")),
        "confidence": confidence,
        "rule": clean_text(raw.get("rule"), 120) or None,
        "suspicious": bool(raw.get("suspicious")),
        "facts": facts,
        "relates_to": relates_to,
        "summary": clean_text(raw.get("summary"), MAX_SUMMARY),
        "filter_candidate": candidate,
    }


def check_filter(taxonomy, spec):
    """A Gmail filter the gateway may own: label from the taxonomy, maybe skip
    the inbox. Never forward, delete, mark read or mark not-spam."""
    if not isinstance(spec, dict):
        raise PolicyError("filter is not an object")
    criteria = spec.get("criteria") or {}
    if not isinstance(criteria, dict) or set(criteria) - FILTER_CRITERIA:
        raise PolicyError(f"filter criteria may use only {sorted(FILTER_CRITERIA)}")
    criteria = {key: str(value).strip() for key, value in criteria.items() if str(value).strip()}
    if not (criteria.get("from") or criteria.get("subject") or criteria.get("to")):
        raise PolicyError("a filter needs from, to or subject: no catch-all filters")
    if any(len(value) > 300 for value in criteria.values()):
        raise PolicyError("filter criteria are too long")
    label = spec.get("label")
    if label not in taxonomy.labels:
        raise PolicyError(f"filter label must be in the taxonomy, got {label!r}")
    archive = bool(spec.get("archive"))
    if archive and (label in taxonomy.protected_areas or label in taxonomy.protected_flags):
        raise PolicyError("protected mail is never archived by a filter")
    if archive and not taxonomy.is_area(label):
        raise PolicyError("only a filter that sets an Area may archive")
    return {"criteria": criteria, "label": label, "archive": archive}


def filter_query(criteria):
    """Gmail search for the same messages a filter matches."""
    parts = []
    for key, prefix in (("from", "from:"), ("to", "to:"), ("subject", "subject:")):
        if criteria.get(key):
            parts.append(f"{prefix}({criteria[key]})")
    if criteria.get("query"):
        parts.append(f"({criteria['query']})")
    if criteria.get("negatedQuery"):
        parts.append(f"-({criteria['negatedQuery']})")
    return " ".join(parts)


def check_addresses(values):
    out = []
    for value in values or []:
        value = str(value).strip()
        if not ADDRESS_RE.match(value):
            raise PolicyError(f"not a plain email address: {value!r}")
        out.append(value)
    return out


def check_rules(doc, taxonomy):
    """The main agent's rules for the reader: free text plus examples."""
    if not isinstance(doc, dict):
        raise PolicyError("rules are not an object")
    text = doc.get("text", "")
    if not isinstance(text, str) or len(text) > 20000:
        raise PolicyError("rules.text must be a string up to 20000 characters")
    examples = doc.get("examples", [])
    if not isinstance(examples, list) or len(examples) > 200:
        raise PolicyError("rules.examples must be a list of up to 200 items")
    clean = []
    for example in examples:
        if not isinstance(example, dict):
            raise PolicyError("each example is an object")
        area = example.get("area")
        if area is not None and area not in taxonomy.areas:
            raise PolicyError(f"example area outside the taxonomy: {area!r}")
        clean.append({
            "from": clean_text(example.get("from"), 200),
            "subject": clean_text(example.get("subject"), 200),
            "area": area,
            "flags": [flag for flag in example.get("flags", []) if flag in taxonomy.flags],
            "note": clean_text(example.get("note"), 300),
        })
    return {"text": text, "examples": clean}


def check_loops(loops):
    if not isinstance(loops, list) or len(loops) > 300:
        raise PolicyError("loops must be a list of up to 300 items")
    clean = []
    for loop in loops:
        if not isinstance(loop, dict) or not str(loop.get("id", "")).strip():
            raise PolicyError("each loop needs an id")
        due = loop.get("due")
        clean.append({
            "id": str(loop["id"])[:80],
            "service": clean_text(loop.get("service"), 120),
            "what": clean_text(loop.get("what"), 300),
            "due": due if isinstance(due, str) and DATE_RE.match(due) else None,
        })
    return clean
