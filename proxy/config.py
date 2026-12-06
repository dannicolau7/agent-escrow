from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from . import settings
from .arg_rules import RISK_ORDER, ArgRule, PolicyError, compile_rules, rule_matches

# The policy shipped with the code.  ESCROW_POLICY_PATH names another file to use instead.
POLICY_PATH = Path(__file__).parent / "policies.yaml"

__all__ = ["PolicyError", "classify_tool_call", "load_policy", "policy_path", "policy_source", "tokenize"]

# Words that chain a second operation onto a read ("get_and_delete_user").
# A tool name containing one of these is never auto-approved.
_DEFAULT_CHAIN_WORDS = ("and", "then", "or", "also", "plus")

# A longer tool name is never auto-approved by its name, and name patterns only look at this
# much of it.  Real names are far shorter; this keeps regex work on agent-chosen text bounded.
MAX_NAME_CHARS = 200

# A name with any other character is never auto-approved by its name: a Cyrillic "е" in
# "get_dеlete", a zero-width space or a trailing blank would otherwise split or hide a word.
_NAME_CHARS = re.compile(r"[A-Za-z0-9_\-./:]+")

# The last-word form ("storage_account_list") lets any unlisted word stand between the
# namespace and the read verb, so it is kept short: every extra word is one more place for a
# verb no list knows.  The longest such name in test_data/real_tool_names.json has 6 words
# ("virtualdesktop_hostpool_host_user-list" has 5).
MAX_TRAILING_FORM_WORDS = 6

# Destructive, secret and code-running words at least this long are also found glued to
# another word ("deleteall", "secretvalue", "autodelete").  Shorter ones ("key", "env",
# "rm") would hit "monkey", "event" and "form".
_GLUE_MIN_CHARS = 5

# Behind a namespace that names no product ("api"), the words after the read verb must name
# what is read.  These name nothing: "api_get_request", "api_get_endpoint", "api_get_v2" and
# "api_get_data" are a generic HTTP GET as much as "api_get" is.  A word of one letter, a
# number or a version ("v2") names nothing either.
_GENERIC_NOUNS = frozenset(
    "a an the any all it this that raw json xml data body content contents text result results response responses "
    "request requests endpoint endpoints path paths route routes resource resources item items object objects "
    "thing things proxy passthrough generic http https rest api apis call calls method".split()
)
_VERSION = re.compile(r"v?[0-9]+\Z")

_TOP_KEYS = {"version", "rules", "argument_rules", "always_hold", "always_allow", "default_action"}
_RULES_KEYS = {
    "auto_approve_verbs",
    "auto_approve_prefixes",
    "read_namespaces",
    "generic_namespaces",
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
        # Also try the name with its words joined by "_", so "executeSql" matches
        # "execute_sql", and again without digits, so "get_run2" matches "get_run".
        joined = "_".join(words)
        return bool(self.pattern.search(name) or self.pattern.search(joined) or self.pattern.search(_no_digits(joined)))


@dataclass(frozen=True)
class NamePolicy:
    read_verbs: frozenset[str]
    namespaces: frozenset[str]
    # Namespaces that name no product ("api"): only "<namespace>_<read verb>_<noun…>" passes.
    generic_namespaces: frozenset[str]
    trailing_verbs: frozenset[str]
    # Read verbs that are also nouns ("view", "count"): a name led by one is checked as
    # strictly as the last-word form, so "view_update" and "count_increment" are held.
    noun_verbs: frozenset[str]
    state_words: frozenset[str]
    chain_words: frozenset[str]
    mutations: tuple[MutationRule, ...]
    # Long words of the HIGH and CRITICAL `override_read` rules (deleting, secrets, running
    # code), as (text, word): the text is looked for at the start or end of a longer word.  The milder lists are matched
    # as whole words only: glued, they would hold "attachments", "connections", "fileshare".
    glue_words: tuple[tuple[str, str], ...]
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
_LOADED_FROM: dict[str, str] = {}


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


def _no_digits(joined: str) -> str:
    """ "get_run2", "get_merge_v2_x" → "get_run", "get_merge_x": the words without versions."""
    return "_".join(part for part in re.sub(r"v?[0-9]+", "", joined).split("_") if part)


def _glue_words(mutations: tuple[MutationRule, ...]) -> tuple[tuple[str, str], ...]:
    """(text to look for, the rule word it stands for), from the HIGH and CRITICAL
    `override_read` rules.  A CRITICAL word ending in "e" is also looked for without it,
    so "deleting", "deletion" and "removal" count as "delete" and "remove"."""
    out: set[tuple[str, str]] = set()
    for rule in mutations:
        if not rule.override_read or RISK_ORDER[rule.risk_level] < RISK_ORDER["HIGH"]:
            continue
        for word in rule.words:
            if len(word) < _GLUE_MIN_CHARS:
                continue
            out.add((word, word))
            if rule.risk_level == "CRITICAL" and word.endswith("e"):
                out.add((word[:-1], word))
    return tuple(sorted(out))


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
    generic = _word_list(rules.get("generic_namespaces"), "rules.generic_namespaces")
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

    # A namespace word is skipped when the name is read, so it must not be a word that
    # would have held the name, or a read verb ("list_delete" with "list" as a namespace).
    held_anywhere = set(chain_words) | set(state_words)
    for rule in mutations:
        if rule.override_read:
            held_anywhere |= rule.words
    clash = sorted(namespaces & held_anywhere)
    if clash:
        raise PolicyError(
            f"rules.read_namespaces: {clash} listed as a namespace and also as a state, chain or "
            "`override_read` mutation word; the namespace would hide the word that holds the name"
        )
    clash = sorted(namespaces & verbs)
    if clash:
        raise PolicyError(f"rules.read_namespaces: {clash} listed as a namespace and also as a read verb")
    if generic - namespaces:
        raise PolicyError(
            f"rules.generic_namespaces: {sorted(generic - namespaces)} must also be in read_namespaces "
            "(the list only makes a namespace stricter)"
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
    # The same words written another way ("getReport" for "get_report") are held like the
    # always_hold entry, so the two lists, or two entries with different labels, contradict.
    hold_words: dict[tuple[str, ...], str] = {}
    for name in always_hold:
        words = tuple(tokenize(name))
        if not words:
            continue
        first = hold_words.setdefault(words, name)
        if first != name and always_hold[first] != always_hold[name]:
            raise PolicyError(f"always_hold: {first!r} and {name!r} are the same words with different labels; keep one")
    for name in allow_raw:
        held_as = hold_words.get(tuple(tokenize(name)))
        if held_as is not None:
            raise PolicyError(
                f"always_allow: {name!r} is the same words as always_hold entry {held_as!r}, which "
                "holds it; decide which one is meant"
            )

    return NamePolicy(
        read_verbs=frozenset(verbs),
        namespaces=namespaces,
        generic_namespaces=generic,
        trailing_verbs=trailing,
        noun_verbs=noun_verbs,
        state_words=state_words,
        chain_words=chain_words,
        mutations=mutations,
        glue_words=_glue_words(mutations),
        always_hold=always_hold,
        always_hold_words=hold_words,
        always_allow=frozenset(allow_raw),
    )


# What a policy file may contain.  A misspelt section ("always_hlod") would otherwise be
# skipped without a word, and the tools it was meant to hold would follow the other rules.
_TOP_LEVEL_KEYS = _TOP_KEYS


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


# Every list of words or names under `rules:`.  Written as text (`state_words: export`) or
# left empty (`read_namespaces:`), one of these would be a rule that silently does nothing.
_RULES_LIST_KEYS = (
    "auto_approve_verbs",
    "auto_approve_prefixes",
    "read_namespaces",
    "generic_namespaces",
    "trailing_read_verbs",
    "noun_read_verbs",
    "state_words",
    "chain_words",
)


def _list_of_names(value: Any, where: str) -> None:
    """`words: delete` (text, not a list) would be read letter by letter and match nothing."""
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise PolicyError(f"{where} must be a list of names (write [] for none)")


def _check_shape(policies: Any) -> dict[str, Any]:
    """Refuse anything the name rules below would misread, skip or trip over.  They read
    this data on every call: a mistake found only then is a rule that silently does not
    apply, or an error in place of a decision."""
    if not isinstance(policies, dict) or not policies:
        raise PolicyError(
            "the file is empty or is not a mapping: it must be a mapping of sections (rules, argument_rules, ...)"
        )
    unknown = sorted(str(k) for k in set(policies) - _TOP_LEVEL_KEYS)
    if unknown:
        raise PolicyError(
            f"unknown section(s) {unknown}: unknown key(s) at the top of the file; expected {sorted(_TOP_LEVEL_KEYS)}"
        )
    for key in ("always_hold", "always_allow"):
        if key in policies:
            if not isinstance(policies[key], list):
                raise PolicyError(f"{key} must be a list of tool names (write [] for none)")
            entries = policies[key]
            if key == "always_hold":
                # An entry may be a mapping that carries its own label ({name, risk_level,
                # category}); _compile_always_hold checks those.
                entries = [v for v in entries if not isinstance(v, dict)]
                if not all(isinstance(v, str) and v.strip() for v in entries):
                    raise PolicyError(
                        "always_hold must be a list of names: each entry a tool name or a mapping with `name`"
                    )
            elif any(isinstance(v, dict) for v in entries):
                raise PolicyError("always_allow must be a list of tool names; only always_hold takes mappings")
            _list_of_names(entries, key)
    if "argument_rules" in policies and not isinstance(policies["argument_rules"], list):
        # `argument_rules:` with every rule under it commented out is no argument rules at
        # all, where the shipped file has the secret-file, SQL and shell rules.
        raise PolicyError("argument_rules must be a list of rules (write [] for none)")
    if "rules" in policies:
        rules = policies["rules"]
        if not isinstance(rules, dict):
            raise PolicyError(
                "rules must be a mapping (auto_approve_verbs, read_namespaces, chain_words, mutations, ...)"
            )
        unknown = sorted(str(k) for k in set(rules) - _RULES_KEYS)
        if unknown:
            raise PolicyError(f"rules: unknown key(s) {unknown}; expected {sorted(_RULES_KEYS)}")
        for key in _RULES_LIST_KEYS:
            # Each word is checked by _word_list; here, that the list is there at all.
            if key in rules and not isinstance(rules[key], list):
                raise PolicyError(f"rules.{key} must be a list of words (write [] for none)")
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
        raise PolicyError(
            f"{where}: must be a mapping (words, pattern, risk_level, category, override_read, unless_words)"
        )
    unknown = sorted(str(k) for k in set(rule) - _MUTATION_KEYS)
    if unknown:  # "overide_read: true" would leave "get_user_delete" a read
        raise PolicyError(f"{where}: unknown key(s) {unknown}; expected {sorted(_MUTATION_KEYS)}")
    if "words" in rule:
        _list_of_names(rule["words"], f"{where}.words")
    if "unless_words" in rule:
        _list_of_names(rule["unless_words"], f"{where}.unless_words")
    if "pattern" in rule:
        if not isinstance(rule["pattern"], str) or not rule["pattern"]:
            raise PolicyError(f"{where}.pattern must be a regex: the pattern must be a string")
        try:
            re.compile(rule["pattern"], re.IGNORECASE)
        except re.error as exc:
            raise PolicyError(f"{where}.pattern: invalid regex {rule['pattern']!r}: {exc}") from exc
    if not rule.get("words") and not rule.get("pattern"):
        raise PolicyError(f"{where}: needs `words` or a `pattern` (it needs words or a pattern, or it matches nothing)")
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
    global _POLICIES, _ARG_RULES, _NAMES, _LOADED_FROM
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
        names = _compile_names(policies)
        arg_rules = compile_rules(policies.get("argument_rules"), policies.get("always_allow"))
    except OSError as exc:
        raise PolicyError(f"policy file {path}: cannot be read ({exc.strerror or exc})") from exc
    except UnicodeDecodeError as exc:
        raise PolicyError(f"policy file {path}: is not UTF-8 text") from exc
    except yaml.YAMLError as exc:
        raise PolicyError(f"policy file {path}: is not valid YAML: {exc}") from exc
    except PolicyError as exc:
        raise PolicyError(f"policy file {path}: {exc}") from exc
    _POLICIES, _ARG_RULES, _NAMES = policies, arg_rules, names
    _LOADED_FROM = {"path": str(path.resolve()), "sha256": hashlib.sha256(raw).hexdigest()}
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
#   3. Reads by name (skipped when ESCROW_AUTO_APPROVE=listed).  The name is
#      made of ASCII letters, digits and _ - . / : only, has no chaining word
#      ("and", "then", …) and no state word ("export", "reboot", …), no
#      `override_read` rule matches any of its words, and one of:
#        a. its FIRST word is a read verb                    get_user
#        b. its first word is a listed namespace and the
#           SECOND word is a read verb                       jira_get_issue
#           (behind a generic namespace such as "api", only
#           with a word after the verb that names what is
#           read: API-get-user, not api_get_request)
#        c. its first word is a listed namespace, its LAST
#           word is a trailing read verb, no mutation word
#           of any kind comes after the namespace, and it
#           has at most MAX_TRAILING_FORM_WORDS words        storage_account_list
#      A read verb anywhere else never counts.  Hold words are looked for in
#      the words of the name and also behind digits, versions and changes of
#      case, and the worst ones glued to other words (_all_words).  When the read verb in a or b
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


def _all_words(p: NamePolicy, name: str, words: list[str]) -> set[str]:
    """Every word a hold rule should see in the name: `words`, plus the pieces that a
    stricter split finds, plus long hold words glued to something else.

    "get_delete2" and "list2delete" hide "delete" behind a digit, "get_DELETEuser" behind a
    change of case, "kv_deletev2_get" behind a version, "get_deleteall" by leaving out the
    separator.  These extra words can only hold a name; which FORM the name has is still
    read from `words` alone (so "d1_list_databases" keeps its namespace "d1").
    """
    found = set(words)
    for part in re.split(r"[^A-Za-z0-9]+", name):
        found.update(piece.lower() for piece in re.findall(r"[A-Z][a-z]+|[A-Z]+|[a-z]+|[0-9]+", part))
        # "deletev2", "deleteV10": drop the version, keep the word.
        found.update(re.findall(r"[a-z]+", re.sub(r"v?[0-9]+", " ", part.lower())))
    # "killall", "swapall", "evictall": any hold word with "all" stuck to it is that word.
    hold_words = p.state_words | p.chain_words | frozenset().union(*(rule.words for rule in p.mutations))
    found.update(w[:-3] for w in list(found) if w.endswith("all") and w[:-3] in hold_words)
    # The namespace is a product name ("azurebackup"), not a place to look for "backup".
    skip = words[0] if words and words[0] in p.namespaces else None
    for word in [w for w in found if w != skip and len(w) > _GLUE_MIN_CHARS]:
        for glue, held in p.glue_words:
            # At the end only behind two letters or more: "autodelete", not "preset".
            if word.startswith(glue) or (word.endswith(glue) and len(word) - len(glue) >= 2):
                found.add(held)
    return found


def _reads_by_name(
    p: NamePolicy, name: str, words: list[str], word_set: set[str], matching: list[MutationRule]
) -> bool:
    """Step 3: does the name alone say this is a plain read?"""
    if not words or not _NAME_CHARS.fullmatch(name):
        return False
    # A chaining word, or a word that changes state, anywhere holds the call, whatever
    # the name starts with ("get_and_delete", "get_export", "jira_get_download").
    if p.chain_words & word_set or p.state_words & word_set:
        return False
    # So does a destructive, secret or writing word ("get_user_delete", "jira_get_token").
    if any(rule.override_read for rule in matching):
        return False
    if words[0] in p.read_verbs:
        return words[0] not in p.noun_verbs or _nothing_but_nouns(p, words, 1, word_set, matching)
    # Past this point the first word must be a namespace the operator listed.
    if len(words) < 2 or words[0] not in p.namespaces:
        return False
    if words[1] in p.read_verbs:
        if words[0] in p.generic_namespaces and not any(_names_something(w) for w in words[2:]):
            return False  # "api_get", "api_get_request", "api_get_v2": a read of nothing in particular
        return words[1] not in p.noun_verbs or _nothing_but_nouns(p, words, 2, word_set, matching)
    # Last word is a read verb ("storage_account_list").  The words in between could be
    # anything, so this form is the strictest: a mutation rule of any kind after the
    # namespace holds the call ("storage_message_post_list"), and the name must be short.
    if words[-1] not in p.trailing_verbs or words[0] in p.generic_namespaces:
        return False
    if len(words) > MAX_TRAILING_FORM_WORDS:
        return False
    return _nothing_but_nouns(p, words, 1, word_set, matching)


def _names_something(word: str) -> bool:
    return len(word) > 1 and word not in _GENERIC_NOUNS and not _VERSION.match(word)


def _nothing_but_nouns(
    p: NamePolicy, words: list[str], skip: int, word_set: set[str], matching: list[MutationRule]
) -> bool:
    """The strict check: no mutation rule of any kind matches after the first `skip` words
    (the namespace and the read verb, which may be mutation words themselves: "subscription")."""
    rest = (word_set - set(words[:skip])) | set(words[skip:])
    for rule in p.mutations:
        if rule.words & rest or (rule.pattern is not None and rule in matching):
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
    word_set = _all_words(p, name, words)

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
    if reads_by_name and short_enough and _reads_by_name(p, name, words, word_set, matching):
        return {"action": "AUTO_APPROVE", "risk_level": "LOW", "category": "READ"}

    # 4. Mutation rules, 5. default
    return {"action": "HOLD", "risk_level": risk, "category": category}


load_policy()
