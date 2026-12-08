"""Argument rules: decisions based on what a tool call *does*, not just its name.

`run_sql("SELECT 1")` and `run_sql("DROP TABLE users")` have the same tool
name.  Argument rules in ``policies.yaml`` look inside ``arguments``:

    argument_rules:
      - name: sql-destructive
        action: hold                 # hold | allow
        risk_level: CRITICAL
        category: DATABASE
        tools: [run_sql]             # exact names, and/or
        tool_pattern: "sql|query"    # a regex searched in the tool name
        when:                        # every condition must match
          query: {regex: "\\b(drop|delete)\\b"}

Condition keys are one of:

* an argument path (``query``, ``options.force``, ``items.0.amount``);
* ``"*"``: any key or value anywhere in the arguments (hold rules only);
* ``"~regex"``: every value under an argument whose NAME matches the regex,
  at any depth, including each item of a list and everything inside a nested
  object (hold rules only).  The name is matched in snake_case, so
  ``"~(^|_)path(_|$)"`` covers ``path``, ``repo_path``, ``filePath`` and
  ``requestFilePath``.  An agent cannot choose argument names (the server's
  schema does), so this is how a rule follows a kind of argument across
  servers.

``"*"`` and ``"~regex"`` also read text that an upstream is likely to glue
together, so a command cannot arrive in pieces that are harmless one by one:
a list of words is read as one line too (``argv: ["rm", "-rf", "/"]``), and
``"~regex"`` reads all the matching arguments as one line too
(``command: "rm", args: ["-rf", "/"]``), in every order: the agent chooses the
order of the keys it sends.  (For the other orders a long argument is cut to
its two ends, so a regex meant to match across arguments should not need more
than a few hundred characters of any one of them.)  Not with ``read_as: path``.
A number at the end of an argument name is ignored (``file1``, ``path_2``).

Operators: ``regex``, ``not_regex``, ``equals``, ``in``, ``gt``, ``gte``,
``lt``, ``lte``, ``exists``.  Regexes ignore case; start one with ``(?x)`` to
spread it over several lines with comments.

``read_as`` (with ``regex`` / ``not_regex``) says what the text is, so the
rule is not fooled by how it is written:

* ``read_as: path``  the regex is tried on the text as sent and on the ways
  the same path can be spelled: percent-decoded (repeatedly), backslashes as
  ``/``, ``./`` ``../`` and doubled slashes resolved, trailing dots and spaces
  dropped, Unicode look-alikes folded, tabs, newlines, invisible characters and
  control characters at either end removed.  A hold rule
  matches when ANY spelling matches; an allow rule needs EVERY spelling.
* ``read_as: sql``   string literals, quoted identifiers and comments are
  blanked first, so ``WHERE note = 'please delete'`` is not a DELETE.  This is
  done only when every SQL dialect reads the quotes the same way.  A
  backslash, backtick, ``$tag$``, ``[``, ``#``, ``//``, triple quotes, a
  prefixed literal (``E'..'``, ``q'..'``), a nested or MySQL ``/*!`` comment,
  a non-ASCII or control character, or anything left unclosed means the text
  is matched exactly as sent, as if ``read_as`` were not there.  See
  ``sql_code`` below.

``unless_always_allow: true`` (hold rules only) skips the rule for tools named
in ``always_allow``.  It is for rules that describe what a tool is FOR rather
than a danger in one call: a fetch tool takes URLs by design, and listing it
in ``always_allow`` is the operator saying so.  Without the flag a hold rule
beats ``always_allow``.

Fail-closed semantics
---------------------
* A **hold** rule only ever makes a call *more* restricted.  If the argument
  is present but can't be checked (wrong type, NaN, too long), the condition
  counts as matched, so an agent can't dodge a hold by sending
  ``"amount": "75"`` or ``"amount": [75]``.
* An **allow** rule matches only when every argument is present and has the
  expected type.  Anything odd → no match → normal (usually holding) rules.
  It vouches for the whole call, so it is strict: exact ``tools`` only (a
  pattern for "refund" would also match "refund_and_delete_account"); numeric
  comparisons take real numbers, never text such as ``"49"``; ``lt``/``lte``
  needs a lower bound, or ``-5000`` would pass; and an argument with no
  condition that is not listed in ``other_args`` means no match.
* ``"*"`` and ``"~regex"`` conditions also count as matched when the call is
  too big to read in bounded time: more than 5,000 keys and values, argument
  names of 100,000 characters in all, or 400,000 characters of text for one
  condition to read (each spelling of a path counts, and each value counts 50
  more).  Reading a call must never take long, whatever is sent.
* A missing argument never matches either kind, except via ``exists: false``.
* String comparisons ignore case and surrounding whitespace.
* Policy mistakes (unknown keys, bad regex, allow rule without a tool
  selector) raise ``PolicyError`` at load time, so the proxy refuses to start
  rather than silently ignoring a rule.
"""

from __future__ import annotations

import functools
import itertools
import math
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

from .safe_json import MAX_DEPTH

MAX_VALUE_CHARS = 100_000  # longer strings are "uncheckable"
# Limits that keep one call cheap to read whatever an agent sends.  Past any of them a
# "*" or "~regex" condition cannot check the call, and so it holds.
MAX_ITEMS = 5_000  # keys and values in one call
# Nesting deeper than `/mcp` accepts (safe_json.MAX_DEPTH) is never read: it holds.
MAX_NAME_CHARS = 100_000  # all argument names of one call together
MAX_TEXT_CHARS = 4 * MAX_VALUE_CHARS  # text one condition reads: every value, every reading of it
_COST_OF_A_SEARCH = 50  # a regex search on a short text costs about what 50 characters do
_MAX_ARGS_IN_EVERY_ORDER = 4  # 24 orders; more arguments than that are read two at a time
_END_CHARS = 400  # of a long argument, what is read next to another argument
RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

_OPS = {"regex", "not_regex", "equals", "in", "gt", "gte", "lt", "lte", "exists"}
_OPTIONS = {"read_as"}  # allowed beside operators in a condition
_READ_AS = ("text", "sql", "path")
_RULE_KEYS = {
    "name",
    "action",
    "risk_level",
    "category",
    "tools",
    "tool_pattern",
    "when",
    "other_args",
    "unless_always_allow",
}
_MISSING = object()


class PolicyError(ValueError):
    """policies.yaml contains an invalid argument rule."""


class _Unchecked(Exception):
    """The value is present but can't be compared (wrong type, too long, …)."""


@dataclass
class Condition:
    path: str
    ops: dict[str, Any]
    regexes: dict[str, re.Pattern[str]] = field(default_factory=dict)
    read_as: str = "text"
    # Set for a "~regex" key: the condition applies to arguments whose name matches.
    name_pattern: re.Pattern[str] | None = None


@dataclass
class ArgRule:
    name: str
    action: str  # "hold" | "allow"
    risk_level: str
    category: str
    tools: frozenset[str]
    tool_pattern: re.Pattern[str] | None
    conditions: list[Condition]
    # Allow rules only: argument names that may be present without a condition.
    other_args: frozenset[str] = frozenset()
    # Hold rules with `unless_always_allow: true`: the tools on always_allow, which the rule skips.
    skip_tools: frozenset[str] = frozenset()

    def applies_to(self, tool_name: str) -> bool:
        if tool_name in self.skip_tools:
            return False
        if not self.tools and self.tool_pattern is None:
            return True  # hold rules may apply to every tool
        return tool_name in self.tools or bool(self.tool_pattern and self.tool_pattern.search(tool_name))


# ---------------------------------------------------------------------------
# Loading / validation
# ---------------------------------------------------------------------------


def _compile(pattern: Any, where: str) -> re.Pattern[str]:
    if not isinstance(pattern, str):
        raise PolicyError(f"{where}: regex must be a string")
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise PolicyError(f"{where}: invalid regex {pattern!r}: {exc}") from exc


def compile_rules(raw: Any, always_allow: Any = None) -> list[ArgRule]:
    """Check and compile `argument_rules`.  `always_allow` is the policy's list of that name;
    rules marked `unless_always_allow` do not apply to the tools on it."""
    if raw is None:
        return []
    allowed_by_name = frozenset(t for t in always_allow or [] if isinstance(t, str))
    if not isinstance(raw, list):
        raise PolicyError("argument_rules must be a list")
    rules: list[ArgRule] = []
    for i, item in enumerate(raw):
        where = f"argument_rules[{i}]"
        if not isinstance(item, dict):
            raise PolicyError(f"{where}: must be a mapping")
        unknown = set(item) - _RULE_KEYS
        if unknown:
            raise PolicyError(f"{where}: unknown key(s) {sorted(unknown)}")
        name = str(item.get("name") or f"rule-{i}")
        where = f"argument_rules[{i}] ({name})"

        action = str(item.get("action", "")).lower()
        if action not in ("hold", "allow"):
            raise PolicyError(f"{where}: action must be 'hold' or 'allow'")
        risk = str(item.get("risk_level", "MEDIUM" if action == "hold" else "LOW")).upper()
        if risk not in RISK_ORDER:
            raise PolicyError(f"{where}: risk_level must be one of {sorted(RISK_ORDER)}")
        category = str(item.get("category", "GENERIC_WRITE" if action == "hold" else "READ"))

        tools = item.get("tools") or []
        if not isinstance(tools, list) or not all(isinstance(t, str) for t in tools):
            raise PolicyError(f"{where}: tools must be a list of tool names")
        tool_pattern = _compile(item["tool_pattern"], where) if item.get("tool_pattern") is not None else None
        if action == "allow" and tool_pattern is not None:
            # A pattern for "refund" also matches "refund_and_delete_account".
            raise PolicyError(f"{where}: an allow rule must list exact tool names in `tools`, not a tool_pattern")
        if action == "allow" and not tools:
            raise PolicyError(f"{where}: an allow rule must name its tools (tools)")
        other_args = item.get("other_args") or []
        if not isinstance(other_args, list) or not all(isinstance(a, str) for a in other_args):
            raise PolicyError(f"{where}: other_args must be a list of argument names")
        if other_args and action != "allow":
            raise PolicyError(f"{where}: other_args only applies to allow rules")

        yields = item.get("unless_always_allow", False)
        if not isinstance(yields, bool):
            raise PolicyError(f"{where}: unless_always_allow needs true or false")
        if yields and action != "hold":
            raise PolicyError(f"{where}: unless_always_allow only applies to hold rules")

        when = item.get("when")
        if not isinstance(when, dict) or not when:
            raise PolicyError(f"{where}: 'when' must be a non-empty mapping of argument -> condition")
        conditions: list[Condition] = []
        for path, ops in when.items():
            cwhere = f"{where}.when.{path}"
            if not isinstance(ops, dict) or not ops:
                raise PolicyError(f"{cwhere}: condition must be a mapping like {{regex: ...}}")
            bad = set(ops) - _OPS - _OPTIONS
            if bad:
                raise PolicyError(f"{cwhere}: unknown operator(s) {sorted(bad)}; use {sorted(_OPS | _OPTIONS)}")
            read_as = ops.get("read_as", "text")
            if read_as not in _READ_AS:
                raise PolicyError(f"{cwhere}: read_as must be one of {list(_READ_AS)}")
            if "read_as" in ops and not {"regex", "not_regex"} & set(ops):
                raise PolicyError(f"{cwhere}: read_as needs a regex or not_regex to apply to")
            ops = {op: v for op, v in ops.items() if op not in _OPTIONS}
            if not isinstance(path, str) or not path:
                raise PolicyError(f"{cwhere}: an argument name must be text (put quotes around it)")
            name_pattern = None
            if path == "*" or path.startswith("~"):
                kind = "'*' (any argument)" if path == "*" else "'~' (arguments by name)"
                if action != "hold":
                    raise PolicyError(f"{cwhere}: {kind} is only allowed in hold rules")
                if set(ops) != {"regex"}:
                    raise PolicyError(f"{cwhere}: {kind} supports only the regex operator")
                if path.startswith("~"):
                    if not path[1:].strip():
                        raise PolicyError(f"{cwhere}: '~' needs a regex for the argument name")
                    name_pattern = _compile(path[1:], f"{cwhere} (argument name)")
            for op in ("gt", "gte", "lt", "lte"):
                if op in ops and not _is_number(ops[op]):
                    raise PolicyError(f"{cwhere}: {op} needs a number")
            if "in" in ops and not isinstance(ops["in"], list):
                raise PolicyError(f"{cwhere}: in needs a list")
            if "exists" in ops and not isinstance(ops["exists"], bool):
                raise PolicyError(f"{cwhere}: exists needs true or false")
            if action == "allow" and {"lt", "lte"} & set(ops) and not {"gt", "gte"} & set(ops):
                # "amount < 50" alone also allows -5000.
                raise PolicyError(f"{cwhere}: an allow rule with lt/lte needs a lower bound too (gt or gte)")
            regexes = {op: _compile(ops[op], f"{cwhere}.{op}") for op in ("regex", "not_regex") if op in ops}
            conditions.append(Condition(path, dict(ops), regexes, read_as, name_pattern))

        rules.append(
            ArgRule(
                name,
                action,
                risk,
                category,
                frozenset(tools),
                tool_pattern,
                conditions,
                frozenset(other_args),
                allowed_by_name if yields else frozenset(),
            )
        )
    return rules


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def _is_number(v: Any) -> bool:
    return isinstance(v, int | float) and not isinstance(v, bool)


def _lookup(args: Any, path: str) -> Any:
    cur = args
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return _MISSING
    return cur


def _as_text(v: Any) -> str:
    if isinstance(v, str):
        if len(v) > MAX_VALUE_CHARS:
            raise _Unchecked
        return v
    if isinstance(v, bool):
        return "true" if v else "false"
    if _is_number(v):
        return str(v)
    raise _Unchecked


def _as_number(v: Any, strict: bool = False) -> float:
    if _is_number(v):
        n = float(v)
    elif strict:
        # Allow rules take real numbers only. "49", " 4e1 " and non-ASCII digits all parse
        # here, and the upstream may read the same text as a different amount.
        raise _Unchecked
    elif isinstance(v, str) and len(v) <= 64:
        try:
            n = float(v.strip())
        except ValueError:
            raise _Unchecked from None
    else:
        raise _Unchecked
    if not math.isfinite(n):
        raise _Unchecked
    return n


def _norm(v: Any) -> Any:
    return v.strip().casefold() if isinstance(v, str) else v


def _same(a: Any, b: Any) -> bool:
    if _is_number(a) and _is_number(b):
        return float(a) == float(b)
    if isinstance(a, str) and isinstance(b, str):
        return _norm(a) == _norm(b)
    return type(a) is type(b) and a == b


# --- read_as: sql ------------------------------------------------------------
# Blanking literals and comments is only safe when every database would split the text
# into the same pieces.  They do not agree on much: MySQL and BigQuery take a backslash
# as an escape; MySQL, SQLite and BigQuery quote with backticks; PostgreSQL has $tag$
# strings, E'..' strings and comments inside comments; SQLite and SQL Server quote with
# [brackets]; Oracle has q'[..]'; MySQL runs the inside of /*! ... */, starts a comment
# at # and wants a space after --; Snowflake starts one at //; BigQuery has triple
# quotes; and a driver may turn a look-alike character into a real quote.  Getting it
# wrong the dangerous way means reading `'; DROP TABLE x; --'` as one harmless string
# when the database runs it.  So any of those marks means: do not blank anything.
_SQL_UNSURE = re.compile(
    r"""[^\t\n\r\x20-\x7e]     # not plain ASCII text (look-alike quotes, control characters)
      | [\\`\[\#]              # backslash, backtick, [bracket], # comment
      | \$\w*\$                 # $$ or $tag$
      | //
      | ''' | \"\"\"
      | --(?![ \t\r\n]|\Z)     # MySQL needs a space after --
      | /\*M?!                   # MySQL / MariaDB run what is inside
    """,
    re.VERBOSE,
)
_SQL_PIECE = re.compile(
    r"""'(?:[^']|'')*+'      # 'string', with '' for a quote inside
      | "(?:[^"]|"")*+"          # "identifier" (a string in MySQL), with "" inside
      | --[^\r\n]*              # comment to the end of the line (either line ending)
      | /\*.*?\*/               # /* comment */
      | ['"] | /\*              # a quote or comment that never closes
    """,
    re.VERBOSE | re.DOTALL,
)


@functools.lru_cache(maxsize=8)  # several rules read the same argument of one call
def sql_code(text: str) -> str:
    """`text` with string literals, quoted identifiers and comments blanked.

    Returns `text` unchanged whenever the quoting could be read in more than one way (see
    _SQL_UNSURE above), so the caller then matches everything, as it would without this.
    A string becomes '' and a comment becomes one space, so `DROP/**/TABLE` still reads
    as two words and nothing on either side is joined together.
    """
    if _SQL_UNSURE.search(text):
        return text
    out: list[str] = []
    pos = 0
    for m in _SQL_PIECE.finditer(text):
        piece = m.group()
        if piece in ("'", '"', "/*"):
            return text  # never closed: no telling where it ends
        if piece[0] in "'\"":
            before = text[m.start() - 1] if m.start() else " "
            if before.isalnum() or before in "_&":
                return text  # E'..', N'..', x'..', q'[..]', U&'..': rules differ by database
            blank = piece[0] * 2
        else:
            if piece.startswith("/*") and "/*" in piece[2:]:
                return text  # a comment inside a comment ends in different places
            blank = " "
        out.append(text[pos : m.start()])
        out.append(blank)
        pos = m.end()
    out.append(text[pos:])
    return "".join(out)


# --- read_as: path -----------------------------------------------------------
_MAX_DECODE_ROUNDS = 5
_SKIPPED_BY_URL_PARSERS = str.maketrans("", "", "\t\r\n")
# URL parsers drop control characters and spaces at both ends ("\x01http://host" is a URL).
_C0_AND_SPACE = "".join(chr(c) for c in range(0x21))


# Built once, at import (a tenth of a second), so that no request has to wait for it.
_INVISIBLE = {c: None for c in range(0x110000) if unicodedata.category(chr(c)) == "Cf"}


def _visible(text: str) -> str:
    """`text` without format characters (zero-width space and joiners, direction marks,
    BOM).  HFS+ ignores them in file names, so ".e\u200cnv" opens ".env" on a Mac."""
    return text if text.isascii() else text.translate(_INVISIBLE)


def _tidy_path(path: str) -> str:
    """Resolve `.`, `..` and doubled slashes by the text alone; drop the trailing dots and
    spaces that Windows ignores.  `a/./b//c/../.env.` → `a/b/.env`."""
    parts: list[str] = []
    for seg in path.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            else:
                parts.append(seg)
            continue
        parts.append(seg.rstrip(" .") or seg)
    return ("/" if path.startswith("/") else "") + "/".join(parts)


def path_forms(text: str) -> tuple[str, ...]:
    """The ways the path, key or URI in `text` may be read by whatever opens it.

    The upstream might decode percent signs once, twice or not at all, and might be on
    Windows, so a hold rule tries its regex on every form.  Raises _Unchecked when the text
    is still percent-encoded after several rounds: nothing honest looks like that.
    """
    # Several rules read the same arguments of one call: every path of a short list of
    # them is kept, and the last few long ones.
    return _short_path_forms(text) if len(text) <= 128 else _long_path_forms(text)


def _path_forms(text: str) -> tuple[str, ...]:
    decoded = [text]
    for _ in range(_MAX_DECODE_ROUNDS):
        nxt = unquote(decoded[-1])
        if nxt == decoded[-1]:
            break
        decoded.append(nxt)
    else:
        if unquote(decoded[-1]) != decoded[-1]:
            raise _Unchecked
    forms: dict[str, None] = {}  # a set that keeps its order
    seen: set[str] = set()  # most of the readings below are the same text again
    chars = 0
    for d in decoded:
        folded = unicodedata.normalize("NFKC", d)
        if len(folded) > MAX_VALUE_CHARS:
            raise _Unchecked  # some characters fold to eighteen: too long to check after all
        for u in (d, folded, _visible(folded)):
            for cut in (u, u.split("\x00", 1)[0]):  # some readers stop at a NUL
                clean = cut.translate(_SKIPPED_BY_URL_PARSERS).strip(_C0_AND_SPACE)
                for c in (cut, clean):
                    if c in seen:
                        continue
                    seen.add(c)
                    slashed = c.replace("\\", "/")
                    for form in (c, slashed, _tidy_path(slashed)):
                        if form not in forms:
                            forms[form] = None
                            chars += len(form)
                    if chars > MAX_TEXT_CHARS:
                        raise _Unchecked  # a long text with many readings: too much to check
    return tuple(forms)


_short_path_forms = functools.lru_cache(maxsize=2 * MAX_ITEMS)(_path_forms)
_long_path_forms = functools.lru_cache(maxsize=8)(_path_forms)


def _texts(cond: Condition, value: Any) -> tuple[str, ...]:
    text = _as_text(value)
    if cond.read_as == "sql":
        return (sql_code(text),)
    if cond.read_as == "path":
        return path_forms(text)
    return (text,)


def _arg_name(key: str) -> str:
    """An argument name in snake_case: `requestFilePath` → `request_file_path`."""
    # Several rules ask about the same names of one call.  Long names are not kept.
    return _snake_case(key) if len(key) <= 64 else _snake_case.__wrapped__(key)


@functools.lru_cache(maxsize=2 * MAX_ITEMS)
def _snake_case(key: str) -> str:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", key)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    return "_".join(w for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if w)


def _check_value(cond: Condition, value: Any, strict: bool = False, budget: list[int] | None = None) -> bool:
    """Evaluate every operator of one condition.  Raises _Unchecked.

    `budget` is what is left of MAX_TEXT_CHARS for a condition that reads many values; the
    texts read here are taken off it, and _Unchecked is raised when it runs out."""
    # With read_as there can be several readings of one value.  A hold rule (not strict)
    # is satisfied by any of them; an allow rule (strict) needs all of them.
    some = all if strict else any
    for op, expected in cond.ops.items():
        if op == "exists":
            ok = expected  # value is present here
        elif op == "regex":
            texts = _texts(cond, value)
            if budget is not None:
                budget[0] -= sum(len(t) + _COST_OF_A_SEARCH for t in texts)
                if budget[0] < 0:
                    raise _Unchecked
            ok = some(bool(cond.regexes["regex"].search(t)) for t in texts)
        elif op == "not_regex":
            ok = some(not cond.regexes["not_regex"].search(t) for t in _texts(cond, value))
        elif op == "equals":
            if isinstance(value, dict | list):
                raise _Unchecked
            ok = _same(value, expected)
        elif op == "in":
            if isinstance(value, dict | list):
                raise _Unchecked
            ok = any(_same(value, e) for e in expected)
        else:
            n = _as_number(value, strict)
            ok = {"gt": n > expected, "gte": n >= expected, "lt": n < expected, "lte": n <= expected}[op]
        if not ok:
            return False
    return True


def _leaves(value: Any, depth: int = 0):
    """Every key and scalar inside the arguments (for the '*' path)."""
    if depth > MAX_DEPTH:
        raise _Unchecked
    if isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from _leaves(v, depth + 1)
    elif isinstance(value, list):
        for v in value:
            yield from _leaves(v, depth + 1)
    elif value is not None:
        yield value


def _name_matches(name: re.Pattern[str], key: str) -> bool:
    """Whether an argument name matches.  A number at the end does not make it another
    kind of argument: `file1`, `path_2` and `command2` are a file, a path and a command."""
    snake = _arg_name(key)
    return bool(name.search(snake) or name.search(snake.rstrip("0123456789").rstrip("_")))


def _check_size(args: Any) -> None:
    """Raise _Unchecked for a call with too many keys and values, or too much text in its
    argument names, to read in bounded time."""
    items = name_chars = 0
    todo = [args]
    while todo:
        value = todo.pop()
        if isinstance(value, dict):
            items += len(value)
            name_chars += sum(len(k) for k in value if isinstance(k, str))
            todo.extend(value.values())
        elif isinstance(value, list):
            items += len(value)
            todo.extend(value)
        if items > MAX_ITEMS or name_chars > MAX_NAME_CHARS:
            raise _Unchecked


def _pieces(value: Any, depth: int = 0) -> Iterator[list[Any]]:
    """The keys and scalars under one argument, in pieces whose order is fixed.

    A list keeps its order (`["rm", "-rf", "/"]` is one piece).  The entries of an object
    do not: the agent chooses the order of the keys it sends, so each entry is a piece of
    its own (`{"argv": ["-rf", "/"], "program": "rm"}` is two)."""
    if depth > MAX_DEPTH:
        raise _Unchecked
    if isinstance(value, dict):
        for k, v in value.items():
            parts = list(_pieces(v, depth + 1))
            if len(parts) == 1:
                yield [k, *parts[0]]  # "program rm", "argv -rf /"
            else:
                yield [k]
                yield from parts
    elif isinstance(value, list):
        run: list[Any] = []
        for v in value:
            parts = list(_pieces(v, depth + 1))
            if len(parts) == 1 and not isinstance(v, dict):
                run.extend(parts[0])
                continue
            if run:
                yield run
                run = []
            yield from parts
        if run:
            yield run
    elif value is not None:
        yield [value]


def _named(args: Any, name: re.Pattern[str], depth: int = 0) -> Iterator[list[Any]]:
    """For each argument whose name matches (for a '~regex' path), the keys and scalars
    under it, in pieces (see _pieces)."""
    if depth > MAX_DEPTH:
        raise _Unchecked
    if isinstance(args, dict):
        for k, v in args.items():
            if isinstance(k, str) and _name_matches(name, k):
                yield from _pieces(v, depth + 1)
            else:
                yield from _named(v, name, depth + 1)
    elif isinstance(args, list):
        for v in args:
            yield from _named(v, name, depth + 1)


def _word_lists(value: Any, depth: int = 0) -> Iterator[str]:
    """Each list of plain values, as one line: ["rm", "-rf", "/"] → "rm -rf /"."""
    if depth > MAX_DEPTH:
        raise _Unchecked
    if isinstance(value, list):
        if len(value) > 1 and all(isinstance(v, str) or _is_number(v) for v in value):
            yield " ".join(str(v) for v in value)
        for v in value:
            yield from _word_lists(v, depth + 1)
    elif isinstance(value, dict):
        for v in value.values():
            yield from _word_lists(v, depth + 1)


def _ends(line: str) -> str:
    """A long line cut to its two ends.  The line break in the middle keeps a regex from
    matching across the cut as if the ends were next to each other on one line."""
    if len(line) <= 2 * _END_CHARS:
        return line
    return f"{line[:_END_CHARS]}\n{line[-_END_CHARS:]}"


def _in_other_orders(lines: list[str]) -> Iterator[str]:
    """`lines` joined in the orders an upstream may put them in, other than as sent.

    What matters is which argument ends up next to which, so a long one is cut to its two
    ends.  Up to four arguments are joined in every order; more than that two at a time,
    each pair both ways round.  Raises _Unchecked when even that is too much to read."""
    short = [_ends(line) for line in lines]
    if len(short) <= _MAX_ARGS_IN_EVERY_ORDER:
        for order in itertools.permutations(short):
            yield " ".join(order)
        return
    if 2 * (len(short) - 1) * sum(len(line) + 1 for line in short) > MAX_TEXT_CHARS:
        raise _Unchecked
    for a, b in itertools.permutations(short, 2):
        yield f"{a} {b}"


def _candidates(cond: Condition, args: Any) -> Iterator[Any]:
    """What a '*' or '~regex' condition looks at.

    Besides each value on its own, text that an upstream is likely to glue together, so a
    command cannot be passed in pieces that are harmless one by one:
      * a list of words is also read as one line (`argv: ["rm", "-rf", "/"]`);
      * for '~regex', all the matching arguments are also read as one line
        (`command: "rm", args: ["-rf", "/"]`).  The agent chooses the order of the keys
        in the JSON it sends and the upstream does not care, so `args` before `command`
        must read the same: the arguments are also joined in the other orders (see
        _in_other_orders).
    Not with `read_as: path`, where each item is a path of its own.
    """
    if cond.name_pattern is None:
        yield from _leaves(args)
        if cond.read_as != "path":
            yield from _word_lists(args)
        return
    pieces = list(_named(args, cond.name_pattern))
    for piece in pieces:
        yield from piece
    if cond.read_as == "path" or sum(len(piece) for piece in pieces) < 2:
        return
    lines = [" ".join(_as_text(v) for v in piece) for piece in pieces]
    yield " ".join(lines)
    if len(lines) > 1:
        yield from _in_other_orders(lines)


def _condition_matches(rule: ArgRule, cond: Condition, args: Any) -> bool:
    hold = rule.action == "hold"
    if cond.path == "*" or cond.name_pattern is not None:
        try:
            _check_size(args)
            budget = [MAX_TEXT_CHARS]
            return any(_check_value(cond, found, budget=budget) for found in _candidates(cond, args))
        except _Unchecked:
            return True  # hold-only path: can't check → hold
    value = _lookup(args, cond.path)
    if value is _MISSING:
        return cond.ops.get("exists") is False and len(cond.ops) == 1
    if cond.ops.get("exists") is False:
        return False
    try:
        return _check_value(cond, value, strict=not hold)
    except _Unchecked:
        return hold  # hold rules fail closed, allow rules don't match


def rule_matches(rule: ArgRule, tool_name: str, args: Any) -> bool:
    if not rule.applies_to(tool_name):
        return False
    if rule.action == "allow":
        # An allow rule vouches for the whole call, so every argument has to be one it
        # checks or one it was told to expect. An extra "to_account" means no match.
        if not isinstance(args, dict):
            return False
        checked = {c.path.split(".")[0] for c in rule.conditions}
        if set(args) - checked - rule.other_args:
            return False
    return all(_condition_matches(rule, c, args) for c in rule.conditions)
