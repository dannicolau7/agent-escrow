from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from . import settings
from .arg_rules import RISK_ORDER, ArgRule, PolicyError, compile_rules, rule_matches

POLICY_PATH = Path(__file__).parent / "policies.yaml"

__all__ = ["PolicyError", "classify_tool_call", "load_policy", "tokenize"]

# Words that chain a second operation onto a read ("get_and_delete_user").
# A tool name containing one of these is never auto-approved.
_DEFAULT_CHAIN_WORDS = ("and", "then", "or", "also", "plus")

# A longer tool name is never auto-approved by its name, and name patterns only look at this
# much of it.  Real names are far shorter; this keeps regex work on agent-chosen text bounded.
MAX_NAME_CHARS = 200

_TOP_KEYS = {"version", "rules", "argument_rules", "always_hold", "always_allow", "default_action"}
_RULES_KEYS = {
    "auto_approve_verbs",
    "auto_approve_prefixes",
    "read_namespaces",
    "trailing_read_verbs",
    "noun_read_verbs",
    "state_words",
    "chain_words",
    "mutations",
}
_MUTATION_KEYS = {"words", "pattern", "risk_level", "category", "override_read", "unless_words"}
_HOLD_ENTRY_KEYS = {"name", "risk_level", "category"}
_WORD = re.compile(r"[a-z0-9]+\Z")


@dataclass(frozen=True)
class MutationRule:
    words: frozenset[str]
    pattern: re.Pattern[str] | None
    risk_level: str
    category: str
    override_read: bool
    # Words that switch off the `words` match, so a better-fitting rule can label the name
    # ("press_key" is a keyboard key, not a secret).  Each one must itself be held by an
    # `override_read` rule, so this can change a label but never let a name pass.
    unless_words: frozenset[str]

    def matches_words(self, word_set: set[str] | frozenset[str]) -> bool:
        return bool(self.words & word_set) and not (self.unless_words & word_set)

    def matches(self, name: str, words: list[str], word_set: set[str]) -> bool:
        if self.matches_words(word_set):
            return True
        if self.pattern is None:
            return False
        # Also try the name with its words joined by "_", so "executeSql" matches "execute_sql".
        return bool(self.pattern.search(name) or self.pattern.search("_".join(words)))


@dataclass(frozen=True)
class NamePolicy:
    read_verbs: frozenset[str]
    namespaces: frozenset[str]
    trailing_verbs: frozenset[str]
    # Read verbs that are also nouns ("view", "count"): a name led by one is checked as
    # strictly as the last-word form, so "view_update" and "count_increment" are held.
    noun_verbs: frozenset[str]
    state_words: frozenset[str]
    chain_words: frozenset[str]
    mutations: tuple[MutationRule, ...]
    # name -> (risk_level, category); None means "take it from the name rules".
    always_hold: dict[str, tuple[str | None, str | None]]
    # The words of each always_hold name -> that name, so "getNetworkRequest" and
    # "get-network-request" are held like the listed "get_network_request".
    always_hold_words: dict[tuple[str, ...], str]
    always_allow: frozenset[str]


# Loaded once at import time; call load_policy() to force a reload (e.g. tests).
_POLICIES: dict[str, Any] = {}
_ARG_RULES: list[ArgRule] = []
_NAMES: NamePolicy | None = None


# ---------------------------------------------------------------------------
# Loading / validation.  A mistake in the file raises PolicyError, so the proxy
# refuses to start instead of running with a rule it silently dropped.
# ---------------------------------------------------------------------------


def _word_list(raw: Any, where: str) -> frozenset[str]:
    if raw is None:
        return frozenset()
    if not isinstance(raw, list):
        raise PolicyError(f"{where}: must be a list of words")
    out = set()
    for item in raw:
        word = item.strip().lower() if isinstance(item, str) else ""
        if not _WORD.match(word):
            raise PolicyError(f"{where}: {item!r} is not a single word (letters and digits only)")
        out.add(word)
    return frozenset(out)


def _risk(raw: Any, where: str) -> str:
    risk = str(raw).upper()
    if risk not in RISK_ORDER:
        raise PolicyError(f"{where}: risk_level must be one of {sorted(RISK_ORDER)}")
    return risk


def _category(raw: Any, where: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise PolicyError(f"{where}: category must be a non-empty string")
    return raw.strip()


def _compile_mutations(raw: Any) -> tuple[MutationRule, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise PolicyError("rules.mutations must be a list")
    rules: list[MutationRule] = []
    for i, item in enumerate(raw):
        where = f"rules.mutations[{i}]"
        if not isinstance(item, dict):
            raise PolicyError(f"{where}: must be a mapping")
        unknown = set(item) - _MUTATION_KEYS
        if unknown:
            raise PolicyError(f"{where}: unknown key(s) {sorted(unknown)}")
        words = _word_list(item.get("words"), f"{where}.words")
        pattern = None
        if item.get("pattern") is not None:
            if not isinstance(item["pattern"], str):
                raise PolicyError(f"{where}: pattern must be a string")
            try:
                pattern = re.compile(item["pattern"], re.IGNORECASE)
            except re.error as exc:
                raise PolicyError(f"{where}: invalid regex {item['pattern']!r}: {exc}") from exc
        if not words and pattern is None:
            raise PolicyError(f"{where}: needs `words` or a `pattern`")
        override = item.get("override_read", False)
        if not isinstance(override, bool):
            raise PolicyError(f"{where}: override_read must be true or false")
        rules.append(
            MutationRule(
                words=words,
                pattern=pattern,
                risk_level=_risk(item.get("risk_level", "MEDIUM"), where),
                category=_category(item.get("category", "GENERIC_WRITE"), where),
                override_read=override,
                unless_words=_word_list(item.get("unless_words"), f"{where}.unless_words"),
            )
        )
    # An exception may relabel a held name but must never free it: every `unless_words`
    # entry has to be held, on its own, by a rule that also beats a read verb.
    always_held = set().union(*(r.words for r in rules if r.override_read and not r.unless_words))
    for i, rule in enumerate(rules):
        loose = sorted(rule.unless_words - always_held)
        if loose:
            raise PolicyError(
                f"rules.mutations[{i}].unless_words: {loose} must also be `words` of an "
                "`override_read: true` rule that has no unless_words, or the name would stop being held"
            )
    return tuple(rules)


def _compile_always_hold(raw: Any) -> dict[str, tuple[str | None, str | None]]:
    if raw is None:
        return {}
    if not isinstance(raw, list):
        raise PolicyError("always_hold must be a list")
    out: dict[str, tuple[str | None, str | None]] = {}
    for i, item in enumerate(raw):
        where = f"always_hold[{i}]"
        if isinstance(item, str):
            name, risk, category = item, None, None
        elif isinstance(item, dict):
            unknown = set(item) - _HOLD_ENTRY_KEYS
            if unknown:
                raise PolicyError(f"{where}: unknown key(s) {sorted(unknown)}")
            name = item.get("name")
            risk = _risk(item["risk_level"], where) if "risk_level" in item else None
            category = _category(item["category"], where) if "category" in item else None
        else:
            raise PolicyError(f"{where}: must be a tool name or a mapping with `name`")
        if not isinstance(name, str) or not name:
            raise PolicyError(f"{where}: needs a tool name")
        if name in out:
            raise PolicyError(f"{where}: {name!r} is listed twice")
        out[name] = (risk, category)
    return out


def _compile_names(policies: dict[str, Any]) -> NamePolicy:
    unknown = set(policies) - _TOP_KEYS
    if unknown:
        raise PolicyError(f"policy file: unknown key(s) {sorted(unknown)}")
    default = policies.get("default_action", "hold")
    if default != "hold":
        raise PolicyError(f"default_action must be 'hold', not {default!r}: a tool no rule matches is always held")

    rules = policies.get("rules")
    if rules is None:
        rules = {}
    if not isinstance(rules, dict):
        raise PolicyError("rules must be a mapping")
    unknown = set(rules) - _RULES_KEYS
    if unknown:
        raise PolicyError(f"rules: unknown key(s) {sorted(unknown)}")

    verbs = set(_word_list(rules.get("auto_approve_verbs"), "rules.auto_approve_verbs"))
    prefixes = rules.get("auto_approve_prefixes") or []
    if not isinstance(prefixes, list):
        raise PolicyError("rules.auto_approve_prefixes: must be a list")
    # Back-compat: "get_" style prefixes → "get"
    verbs |= _word_list([str(p).rstrip("_-.") for p in prefixes], "rules.auto_approve_prefixes")
    trailing = _word_list(rules.get("trailing_read_verbs"), "rules.trailing_read_verbs")
    noun_verbs = _word_list(rules.get("noun_read_verbs"), "rules.noun_read_verbs")
    namespaces = _word_list(rules.get("read_namespaces"), "rules.read_namespaces")
    state_words = _word_list(rules.get("state_words"), "rules.state_words")
    chain = rules.get("chain_words", list(_DEFAULT_CHAIN_WORDS))
    chain_words = _word_list(chain, "rules.chain_words")
    mutations = _compile_mutations(rules.get("mutations"))

    # A word cannot both mean "this is a read" and "this changes something".
    not_reads = set(chain_words) | set(state_words)
    for rule in mutations:
        not_reads |= rule.words
    clash = sorted((verbs | trailing) & not_reads)
    if clash:
        raise PolicyError(
            f"rules: {clash} listed as read verbs and also as mutation, state or chain words; "
            "a name with such a word would run without review"
        )
    if trailing - verbs:
        raise PolicyError(
            f"rules.trailing_read_verbs: {sorted(trailing - verbs)} must also be in auto_approve_verbs "
            "(the last-word rule is the narrower of the two)"
        )

    if noun_verbs - verbs:
        raise PolicyError(
            f"rules.noun_read_verbs: {sorted(noun_verbs - verbs)} must also be in auto_approve_verbs "
            "(the list only makes a read verb stricter)"
        )

    always_hold = _compile_always_hold(policies.get("always_hold"))
    allow_raw = policies.get("always_allow") or []
    if not isinstance(allow_raw, list) or not all(isinstance(n, str) and n for n in allow_raw):
        raise PolicyError("always_allow must be a list of tool names")
    both = sorted(set(allow_raw) & set(always_hold))
    if both:
        raise PolicyError(f"{both} listed in both always_hold and always_allow; decide which one is meant")

    return NamePolicy(
        read_verbs=frozenset(verbs),
        namespaces=namespaces,
        trailing_verbs=trailing,
        noun_verbs=noun_verbs,
        state_words=state_words,
        chain_words=chain_words,
        mutations=mutations,
        always_hold=always_hold,
        always_hold_words={tuple(words): name for name in always_hold if (words := tokenize(name))},
        always_allow=frozenset(allow_raw),
    )


def load_policy() -> dict[str, Any]:
    """Read policies.yaml and cache the result.  Safe to call multiple times."""
    global _POLICIES, _ARG_RULES, _NAMES
    with open(POLICY_PATH, encoding="utf-8") as fh:
        policies = yaml.safe_load(fh) or {}
    if not isinstance(policies, dict):
        raise PolicyError("policy file: must be a mapping")
    # Validate before swapping in, so a broken file never half-applies.
    names = _compile_names(policies)
    arg_rules = compile_rules(policies.get("argument_rules"))
    _POLICIES, _ARG_RULES, _NAMES = policies, arg_rules, names
    return _POLICIES


def _names() -> NamePolicy:
    if _NAMES is None:
        load_policy()
    assert _NAMES is not None
    return _NAMES


def tokenize(tool_name: str) -> list[str]:
    """Split a tool name into lowercase words.

    Handles snake_case, kebab-case, dotted.names and camelCase:
    "getAndDeleteUser" → ["get", "and", "delete", "user"].
    """
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(tool_name))
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    return [w for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if w]


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------
# Argument rules (proxy/arg_rules.py) wrap the name-based steps below:
#   A. `allow` argument rule matches (and the name isn't in always_hold)
#      → AUTO_APPROVE/LOW/READ, skipping steps 2–5.
#   B. Any `hold` argument rule matches → HOLD, at the highest risk of the
#      matching rules and the name-based result.  Hold rules beat allow
#      rules and always_allow; they can only raise risk, never lower it.
#
# Name-based precedence (highest → lowest):
#   1. always_hold list   → HOLD, with the entry's own risk and category, or
#      else whatever the mutation rules say about the name (at least MEDIUM).
#      A name made of the same words as an entry ("getNetworkRequest" for
#      "get_network_request") is held like the entry.
#   2. always_allow list  → AUTO_APPROVE/LOW/READ
#   3. Reads by name (skipped when ESCROW_AUTO_APPROVE=listed).  The name has
#      no chaining word ("and", "then", …), no `override_read` rule matches
#      any of its words, and one of:
#        a. its FIRST word is a read verb                    get_user
#        b. its first word is a listed namespace and the
#           SECOND word is a read verb                       jira_get_issue
#        c. its first word is a listed namespace, its LAST
#           word is a trailing read verb, and no mutation
#           or state word comes after the namespace          storage_account_list
#      A read verb anywhere else never counts.  When the read verb in a or b
#      is also a noun (`noun_read_verbs`: "view", "count", "show"), the rest of
#      the name is checked as strictly as in c ("view_update" is held).
#   4. rules.mutations    → HOLD with the risk/category of the matching rule
#      with the highest risk (the earlier rule on a tie).  Each rule matches
#      whole words of the tool name (`words:`) and/or a regex (`pattern:`).
#      Whole words avoid false positives such as "get_credit_score"
#      matching "edit".
#   5. Default            → HOLD/MEDIUM/GENERIC_WRITE (fail-safe)
#
# Nothing the upstream server says about a tool (readOnlyHint and the other
# MCP annotations) is used here: that is the server's own claim.
# ---------------------------------------------------------------------------

_DEFAULT_HOLD = ("MEDIUM", "GENERIC_WRITE")


def classify_tool_call(tool_name: str, arguments: Any = None) -> dict[str, str]:
    """Return {"action", "risk_level", "category"} (and "rule" when an
    argument rule decided) for a tool call."""
    if not isinstance(tool_name, str):
        tool_name = ""  # not a name at all: no name rule can pass it, so it is held
    args = arguments if arguments is not None else {}

    if _held_entry(_names(), tool_name) is not None:
        result = _classify_name(tool_name)
    else:
        allow = next((r for r in _ARG_RULES if r.action == "allow" and rule_matches(r, tool_name, args)), None)
        if allow is not None:
            result = {"action": "AUTO_APPROVE", "risk_level": allow.risk_level, "category": allow.category}
            result["rule"] = allow.name
        else:
            result = _classify_name(tool_name)

    for rule in _ARG_RULES:
        if rule.action == "hold" and rule_matches(rule, tool_name, args):
            current = RISK_ORDER.get(result["risk_level"], 1) if result["action"] == "HOLD" else -1
            if RISK_ORDER[rule.risk_level] > current:
                result = {"action": "HOLD", "risk_level": rule.risk_level, "category": rule.category, "rule": rule.name}
            elif RISK_ORDER[rule.risk_level] == current and "rule" not in result:
                result["rule"] = rule.name  # same risk: still tell the reviewer why
    return result


def _reads_by_name(p: NamePolicy, words: list[str], word_set: set[str], matching: list[MutationRule]) -> bool:
    """Step 3: does the name alone say this is a plain read?"""
    if not words or p.chain_words & word_set:
        return False
    # A destructive, secret or state-changing word anywhere holds the call, whatever
    # the name starts with ("get_user_delete", "jira_get_token", "kv_get_set").
    if any(rule.override_read for rule in matching):
        return False
    if words[0] in p.read_verbs:
        return words[0] not in p.noun_verbs or _nothing_but_nouns(p, words[1:], matching)
    # Past this point the first word must be a namespace the operator listed.
    if len(words) < 2 or words[0] not in p.namespaces:
        return False
    rest = words[1:]
    if rest[0] in p.read_verbs:
        return rest[0] not in p.noun_verbs or _nothing_but_nouns(p, rest[1:], matching)
    # Last word is a read verb ("storage_account_list").  The words in between could be
    # anything, so this form is the strictest: a mutation rule of any kind, or a state
    # word, after the namespace holds the call ("slack_mark_read", "kv_lock_get").
    if rest[-1] not in p.trailing_verbs:
        return False
    return _nothing_but_nouns(p, rest, matching)


def _nothing_but_nouns(p: NamePolicy, rest: list[str], matching: list[MutationRule]) -> bool:
    """The strict check: no state word and no mutation rule of any kind in these words."""
    rest_set = set(rest)
    if p.state_words & rest_set:
        return False
    for rule in p.mutations:
        if rule.words & rest_set or (rule.pattern is not None and rule in matching):
            return False
    return True


def _held_entry(p: NamePolicy, tool_name: str) -> str | None:
    """The always_hold entry this name falls under: the exact name, or the same words
    written another way ("getNetworkRequest", "get-network-request", a trailing space)."""
    if tool_name in p.always_hold:
        return tool_name
    if len(tool_name) > MAX_NAME_CHARS:
        return None  # held anyway unless always_allow names it exactly
    return p.always_hold_words.get(tuple(tokenize(tool_name)))


def _classify_name(tool_name: str) -> dict[str, str]:
    """Name-only classification (steps 1–5)."""
    p = _names()
    short_enough = len(tool_name) <= MAX_NAME_CHARS
    name = tool_name[:MAX_NAME_CHARS]
    words = tokenize(name)
    word_set = set(words)

    matching = [rule for rule in p.mutations if rule.matches(name, words, word_set)]
    risk, category = _DEFAULT_HOLD
    if matching:  # highest risk wins; the earlier rule on a tie
        top = max(matching, key=lambda rule: RISK_ORDER[rule.risk_level])
        risk, category = top.risk_level, top.category

    # 1. Explicit hold list (overrides everything)
    entry = _held_entry(p, tool_name)
    if entry is not None:
        own_risk, own_category = p.always_hold[entry]
        return {"action": "HOLD", "risk_level": own_risk or risk, "category": own_category or category}

    # 2. Explicit allow list
    if tool_name in p.always_allow:
        return {"action": "AUTO_APPROVE", "risk_level": "LOW", "category": "READ"}

    # 3. Reads by name.  Skipped entirely when ESCROW_AUTO_APPROVE=listed: then only
    #    `always_allow` runs without a person, and a tool's name is never taken as proof
    #    of what it does.
    reads_by_name = settings.auto_approve_mode() == "verbs"
    if reads_by_name and short_enough and _reads_by_name(p, words, word_set, matching):
        return {"action": "AUTO_APPROVE", "risk_level": "LOW", "category": "READ"}

    # 4. Mutation rules, 5. default
    return {"action": "HOLD", "risk_level": risk, "category": category}


load_policy()
