from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

import yaml

from . import settings
from .arg_rules import RISK_ORDER, ArgRule, PolicyError, compile_rules, rule_matches

# The policy shipped with the code.  ESCROW_POLICY_PATH names another file to use instead.
POLICY_PATH = Path(__file__).parent / "policies.yaml"

# Loaded once at import time; call load_policy() to force a reload (e.g. tests).
_POLICIES: dict[str, Any] = {}
_ARG_RULES: list[ArgRule] = []
_LOADED_FROM: dict[str, str] = {}

__all__ = ["PolicyError", "classify_tool_call", "load_policy", "policy_path", "policy_source", "tokenize"]

# Words that chain a second operation onto a read ("get_and_delete_user").
# A tool name containing one of these is never auto-approved.
_DEFAULT_CHAIN_WORDS = ("and", "then", "or", "also", "plus")


# What a policy file may contain.  A misspelt section ("always_hlod") would otherwise be
# skipped without a word, and the tools it was meant to hold would follow the other rules.
_TOP_LEVEL_KEYS = {"version", "rules", "argument_rules", "always_hold", "always_allow", "default_action"}


class _NoDuplicateKeys(yaml.SafeLoader):
    """YAML keeps the last of two equal keys and says nothing.  A second `argument_rules:`
    pasted at the end of a file would replace every rule in the first."""


def _mapping_without_duplicates(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
    seen: set[Any] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=True)
        try:
            repeated = key in seen
            seen.add(key)
        except TypeError:  # a list or mapping used as a key
            raise PolicyError(f"line {key_node.start_mark.line + 1}: a key must be plain text") from None
        if repeated:
            raise PolicyError(f"line {key_node.start_mark.line + 1}: the key {key!r} appears twice")
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_NoDuplicateKeys.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping_without_duplicates)


def policy_path() -> Path:
    """The policy file in use: ESCROW_POLICY_PATH if set, otherwise the shipped file."""
    return settings.policy_path() or POLICY_PATH


def policy_source() -> dict[str, str]:
    """Path and SHA-256 of the policy file that is loaded, for the log and the audit trail."""
    return dict(_LOADED_FROM)


_RULES_KEYS = {"auto_approve_verbs", "auto_approve_prefixes", "chain_words", "mutations"}
_MUTATION_KEYS = {"words", "pattern", "risk_level", "category", "override_read"}


def _list_of_names(value: Any, where: str) -> None:
    """`words: delete` (text, not a list) would be read letter by letter and match nothing."""
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise PolicyError(f"{where} must be a list of names (write [] for none)")


def _check_shape(policies: Any) -> dict[str, Any]:
    """Refuse anything the name rules below would misread, skip or trip over.  They read
    this data on every call: a mistake found only then is a rule that silently does not
    apply, or an error in place of a decision."""
    if not isinstance(policies, dict) or not policies:
        raise PolicyError("the file is empty or is not a mapping of sections (rules, argument_rules, ...)")
    unknown = sorted(str(k) for k in set(policies) - _TOP_LEVEL_KEYS)
    if unknown:
        raise PolicyError(f"unknown section(s) {unknown}; expected {sorted(_TOP_LEVEL_KEYS)}")
    for key in ("always_hold", "always_allow"):
        if key in policies:
            if not isinstance(policies[key], list):
                raise PolicyError(f"{key} must be a list of tool names (write [] for none)")
            _list_of_names(policies[key], key)
    if "argument_rules" in policies and not isinstance(policies["argument_rules"], list):
        # `argument_rules:` with every rule under it commented out is no argument rules at
        # all, where the shipped file has the secret-file, SQL and shell rules.
        raise PolicyError("argument_rules must be a list of rules (write [] for none)")
    if "rules" in policies:
        rules = policies["rules"]
        if not isinstance(rules, dict):
            raise PolicyError("rules must be a mapping (auto_approve_verbs, chain_words, mutations)")
        unknown = sorted(str(k) for k in set(rules) - _RULES_KEYS)
        if unknown:
            raise PolicyError(f"rules: unknown key(s) {unknown}; expected {sorted(_RULES_KEYS)}")
        for key in ("auto_approve_verbs", "auto_approve_prefixes", "chain_words"):
            if key in rules:
                _list_of_names(rules[key], f"rules.{key}")
        if "mutations" in rules:
            if not isinstance(rules["mutations"], list):
                raise PolicyError("rules.mutations must be a list")
            for i, rule in enumerate(rules["mutations"]):
                _check_mutation(rule, f"rules.mutations[{i}]")
    if str(policies.get("default_action", "hold")).strip().lower() != "hold":
        raise PolicyError("default_action must be 'hold': a tool that no rule matches is always held")
    return policies


def _check_mutation(rule: Any, where: str) -> None:
    if not isinstance(rule, dict):
        raise PolicyError(f"{where}: must be a mapping (words, pattern, risk_level, category, override_read)")
    unknown = sorted(str(k) for k in set(rule) - _MUTATION_KEYS)
    if unknown:  # "overide_read: true" would leave "get_user_delete" a read
        raise PolicyError(f"{where}: unknown key(s) {unknown}; expected {sorted(_MUTATION_KEYS)}")
    if "words" in rule:
        _list_of_names(rule["words"], f"{where}.words")
    if "pattern" in rule:
        if not isinstance(rule["pattern"], str) or not rule["pattern"]:
            raise PolicyError(f"{where}.pattern must be a regex")
        try:
            re.compile(rule["pattern"], re.IGNORECASE)
        except re.error as exc:
            raise PolicyError(f"{where}.pattern: invalid regex {rule['pattern']!r}: {exc}") from exc
    if not rule.get("words") and not rule.get("pattern"):
        raise PolicyError(f"{where}: needs words or a pattern, or it matches nothing")
    if "risk_level" in rule and not (isinstance(rule["risk_level"], str) and rule["risk_level"] in RISK_ORDER):
        raise PolicyError(f"{where}.risk_level must be one of {sorted(RISK_ORDER)}")
    if "category" in rule and not isinstance(rule["category"], str):
        raise PolicyError(f"{where}.category must be text")
    if "override_read" in rule and not isinstance(rule["override_read"], bool):
        raise PolicyError(f"{where}.override_read needs true or false")


def load_policy() -> dict[str, Any]:
    """Read the policy file and cache the result.  Safe to call multiple times.

    Raises PolicyError if the file is missing, unreadable or wrong in any way.  There is
    no fallback to the shipped file: a proxy running rules its operator did not choose is
    worse than one that does not start.  A failed reload leaves the previous policy in use.
    """
    global _POLICIES, _ARG_RULES, _LOADED_FROM
    path = policy_path()
    try:
        if path.exists() and not path.is_file():
            # A directory; or a pipe or device, which would be read for ever.
            raise PolicyError("cannot be read (not a regular file)")
        raw = path.read_bytes()
        # Validate before swapping in, so a broken file never half-applies.
        # _NoDuplicateKeys is a SafeLoader: it builds plain data only.
        data = yaml.load(raw.decode("utf-8"), Loader=_NoDuplicateKeys)  # noqa: S506
        policies = _check_shape(data)
        arg_rules = compile_rules(policies.get("argument_rules"), policies.get("always_allow"))
    except OSError as exc:
        raise PolicyError(f"policy file {path}: cannot be read ({exc.strerror or exc})") from exc
    except UnicodeDecodeError as exc:
        raise PolicyError(f"policy file {path}: is not UTF-8 text") from exc
    except yaml.YAMLError as exc:
        raise PolicyError(f"policy file {path}: is not valid YAML: {exc}") from exc
    except PolicyError as exc:
        raise PolicyError(f"policy file {path}: {exc}") from exc
    _POLICIES, _ARG_RULES = policies, arg_rules
    _LOADED_FROM = {"path": str(path.resolve()), "sha256": hashlib.sha256(raw).hexdigest()}
    return _POLICIES


def _policies() -> dict[str, Any]:
    if not _POLICIES:
        load_policy()
    return _POLICIES


def tokenize(tool_name: str) -> list[str]:
    """Split a tool name into lowercase words.

    Handles snake_case, kebab-case, dotted.names and camelCase:
    "getAndDeleteUser" → ["get", "and", "delete", "user"].
    """
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(tool_name))
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    return [w for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if w]


def _read_verbs(rules: dict[str, Any]) -> list[str]:
    verbs = list(rules.get("auto_approve_verbs", []))
    # Back-compat: "get_" style prefixes → "get"
    for prefix in rules.get("auto_approve_prefixes", []):
        verbs.append(str(prefix).rstrip("_-.").lower())
    return [v for v in verbs if v]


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
#   1. always_hold list   → HOLD/MEDIUM/GENERIC_WRITE
#   2. always_allow list  → AUTO_APPROVE/LOW/READ
#   3. Read verb as the FIRST word and no chaining word ("and", "then", …)
#      → AUTO_APPROVE/LOW/READ, unless an `override_read` rule matches.
#   4. rules.mutations    → HOLD with declared risk/category (first match wins).
#      Each rule matches whole words of the tool name (`words:`) and/or a
#      regex (`pattern:`).  Whole words avoid false positives such as
#      "get_credit_score" matching "edit".
#   5. Default            → HOLD/MEDIUM/GENERIC_WRITE (fail-safe)
# ---------------------------------------------------------------------------


def classify_tool_call(tool_name: str, arguments: Any = None) -> dict[str, str]:
    """Return {"action", "risk_level", "category"} (and "rule" when an
    argument rule decided) for a tool call."""
    p = _policies()
    args = arguments if arguments is not None else {}

    if tool_name in p.get("always_hold", []):
        result = {"action": "HOLD", "risk_level": "MEDIUM", "category": "GENERIC_WRITE"}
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


def _classify_name(tool_name: str) -> dict[str, str]:
    """Name-only classification (steps 1–5)."""
    p = _policies()
    rules = p.get("rules", {})
    words = tokenize(tool_name)

    # 1. Explicit hold list (overrides everything)
    if tool_name in p.get("always_hold", []):
        return {"action": "HOLD", "risk_level": "MEDIUM", "category": "GENERIC_WRITE"}

    # 2. Explicit allow list
    if tool_name in p.get("always_allow", []):
        return {"action": "AUTO_APPROVE", "risk_level": "LOW", "category": "READ"}

    word_set = set(words)
    mutations = rules.get("mutations", [])

    def _matches(rule: dict[str, Any]) -> bool:
        rule_words = {str(w).lower() for w in rule.get("words", [])}
        pattern = rule.get("pattern")
        return bool(
            (rule_words and rule_words & word_set) or (pattern and re.search(pattern, tool_name, re.IGNORECASE))
        )

    def _hold(rule: dict[str, Any]) -> dict[str, str]:
        return {
            "action": "HOLD",
            "risk_level": rule.get("risk_level", "MEDIUM"),
            "category": rule.get("category", "GENERIC_WRITE"),
        }

    # 3. Read verb first, with nothing chained after it.  Only rules marked
    #    `override_read: true` (destructive words) can still hold it, so
    #    "get_user_delete" is held but "read_email" / "get_post" are not.
    #    Skipped entirely when ESCROW_AUTO_APPROVE=listed: then only `always_allow` runs
    #    without a person, and a tool's name is never taken as proof of what it does.
    chain_words = set(rules.get("chain_words", _DEFAULT_CHAIN_WORDS))
    reads_by_name = settings.auto_approve_mode() == "verbs"
    if reads_by_name and words and words[0] in _read_verbs(rules) and not (chain_words & word_set):
        for rule in mutations:
            if rule.get("override_read") and _matches(rule):
                return _hold(rule)
        return {"action": "AUTO_APPROVE", "risk_level": "LOW", "category": "READ"}

    # 4. Mutation rules (first match wins)
    for rule in mutations:
        if _matches(rule):
            return _hold(rule)

    # 5. Default
    return {"action": "HOLD", "risk_level": "MEDIUM", "category": "GENERIC_WRITE"}


load_policy()
