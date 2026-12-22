"""Conservative literal candidates for SQLite LIKE and text equality.

This is an accelerator, never an evaluator. Every returned candidate still
passes the original WHERE clause. None denotes the universe of rows, so an
unknown predicate cannot accidentally narrow a rule.
"""

import re
import sqlite3
import sys
from collections import Counter, OrderedDict, defaultdict
from collections.abc import Iterable, Iterator, Sequence
from contextlib import closing
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Any, NamedTuple

import ahocorasick
from pyroaring import BitMap64

from ._json import dumps, loads
from .shutdown import is_shutdown_requested
from .sqlscan import (
    _unquote,
    _Unsupported,
    admitted_pairs,
    census_bounds,
    census_collations_supported,
    is_per_row,
    iter_tokens,
    normalize_rule_sql,
    rebalance_sql,
    scan_query,
)

_ASCII_FOLD = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_ASCII_UPPER = str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")


@lru_cache(maxsize=2048)
def _short_leaf(kind, column, literal):
    return (kind, (column, literal))


def _leaf(kind, column, literal):
    """Share common immutable terms across rules without retaining long patterns."""
    if len(column) + len(literal) <= 128:
        return _short_leaf(kind, column, literal)
    return (kind, (column, literal))


def _fold_ascii(value: str) -> str:
    """``value.translate(_ASCII_FOLD)``, fast enough to run on every scanned value.

    translate() looks each character up one by one once a string holds any
    non-ASCII character, so long PowerShell script blocks would dominate the
    scan. bytes.lower() folds ASCII letters only, and UTF-8 encodes every other
    character as bytes outside that range.
    """
    if value.isascii():
        return value.lower()
    return value.encode("utf-8", "surrogatepass").lower().decode("utf-8", "surrogatepass")


AUTO_MIN_ROWS = 1000
AUTO_MIN_QUERIES = 32
# Share of the rows a rule's Channel/EventID bounds select past which the
# candidates narrow its scan too little to repay handing them over. Measured
# insensitive between 0.25 and 1.0 on the test corpus; a third of a partition still won.
BROAD_FRACTION = 0.5
# What a rule no row can match runs instead of its own SQL.
NO_ROWS = "SELECT 1 WHERE 0"
_UNSUPPORTED_WORDS = frozenset((
    "SELECT", "FROM", "WHERE", "JOIN", "UNION", "INTERSECT", "EXCEPT", "ORDER",
    "GROUP", "HAVING", "LIMIT", "OFFSET", "WINDOW", "CASE", "WHEN", "THEN",
    "ELSE", "END", "BETWEEN", "OVER", "FILTER", "GLOB", "MATCH",
    # Always keywords, even where a column carries the same name.
    "CURRENT_TIMESTAMP", "CURRENT_DATE", "CURRENT_TIME",
))


def _literal(pattern, escape):
    if "\x00" in pattern or (escape is not None and (len(escape) != 1 or escape == "\x00")):
        return None
    if escape is None or escape not in pattern:
        runs = pattern.replace("_", "%").split("%") if "_" in pattern else pattern.split("%")
        if pattern.isascii():
            best = max(runs, key=len)
            return best.lower() if len(best) >= 3 else None
        best = max(runs, key=lambda candidate: (_selective(candidate), len(candidate)))
        return _fold_ascii(best) if _selective(best) else None
    runs, run = [], []
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if char == escape:
            i += 1
            if i == len(pattern):
                return None
            run.append(pattern[i])
        elif char in ("%", "_"):
            runs.append("".join(run))
            run = []
        else:
            run.append(char)
        i += 1
    runs.append("".join(run))
    best = max(runs, key=lambda candidate: (_selective(candidate), len(candidate)))
    return best.translate(_ASCII_FOLD) if _selective(best) else None


def _selective(run):
    # Short ASCII runs cost more to index than they eliminate. Any non-ASCII
    # character is rare in logs, and LIKE compares it exactly.
    return len(run) >= 3 or not run.isascii()


# Two-character escapes that match something other than themselves. Any other
# letter or digit after a backslash starts syntax not modelled here.
_REGEX_CLASS_ESCAPES = frozenset("dDwWsSbBAZtnrfv")
# Under IGNORECASE the regex module also matches i, k and s to U+0130, U+212A
# and U+017F, which ASCII folding of the value would not find, so a caseless
# literal is cut at those letters and at anything outside ASCII.
_CASELESS_BREAKS = re.compile(r"[iksIKS]|[^\x00-\x7f]")
_QUANTIFIER_BRACE = re.compile(r"\{(\d*)(?:,(\d*))?\}")


class _Unbounded(Exception):
    """The pattern uses syntax this reader does not model."""


def _class_end(pattern, i, stop):
    """Index past the character class opening at ``i``, or raise."""
    j = i + 1
    if j < stop and pattern[j] == "^":
        j += 1
    if j < stop and pattern[j] == "]":
        j += 1
    while j < stop and pattern[j] != "]":
        if pattern[j] == "[":
            raise _Unbounded("nested or POSIX class")
        j += 2 if pattern[j] == "\\" else 1
    if j >= stop:
        raise _Unbounded("unterminated class")
    return j + 1


def _group_end(pattern, i, stop):
    """Index past the group opening at ``i``, or raise."""
    depth, j = 1, i + 1
    while j < stop and depth:
        if pattern[j] == "\\":
            j += 2
            continue
        if pattern[j] == "[":
            # A class may hold parentheses; skip it whole.
            k = j + 1
            if k < stop and pattern[k] == "^":
                k += 1
            if k < stop and pattern[k] == "]":
                k += 1
            while k < stop and pattern[k] != "]":
                k += 2 if pattern[k] == "\\" else 1
            j = k + 1
            continue
        depth += {"(": 1, ")": -1}.get(pattern[j], 0)
        j += 1
    if depth:
        raise _Unbounded("unbalanced group")
    return j


def _regex_runs(pattern, start, stop):
    """Literal runs every match of ``pattern[start:stop]`` must contain, or raise."""
    runs, run = [], []
    i = start
    last_literal = False
    while i < stop:
        char = pattern[i]
        if char == "\\":
            if i + 1 >= stop:
                raise _Unbounded("trailing escape")
            nxt = pattern[i + 1]
            i += 2
            if nxt.isascii() and not nxt.isalnum():
                run.append(nxt)
                last_literal = True
                continue
            if nxt not in _REGEX_CLASS_ESCAPES:
                raise _Unbounded("escape")
            runs.append("".join(run))
            run, last_literal = [], False
            continue
        if char == "[":
            i = _class_end(pattern, i, stop)
            runs.append("".join(run))
            run, last_literal = [], False
            continue
        if char == "(":
            i = _group_end(pattern, i, stop)
            runs.append("".join(run))
            run, last_literal = [], False
            continue
        if char in "*+?{":
            minimum = 1
            if char == "{":
                match = _QUANTIFIER_BRACE.match(pattern, i, stop)
                if match is None:
                    raise _Unbounded("brace")
                minimum = int(match.group(1) or 0)
                i = match.end()
            else:
                minimum = 0 if char in "*?" else 1
                i += 1
            if i < stop and pattern[i] in "?+":
                i += 1
            if last_literal and run:
                kept = run[:-1] if minimum == 0 else run
                runs.append("".join(kept))
                run = []
            last_literal = False
            continue
        if char in ".^$":
            runs.append("".join(run))
            run, last_literal = [], False
            i += 1
            continue
        if char in ")|":
            raise _Unbounded("stray")
        run.append(char)
        last_literal = True
        i += 1
    runs.append("".join(run))
    return runs


def _regex_branches(pattern):
    """Split ``pattern`` at its top-level alternations, as (start, stop) pairs."""
    branches, depth, start, i = [], 0, 0, 0
    in_class = False
    while i < len(pattern):
        char = pattern[i]
        if char == "\\":
            i += 2
            continue
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
            if pattern[i + 1:i + 2] == "^":
                i += 1
            if pattern[i + 1:i + 2] == "]":
                i += 1
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "|" and depth == 0:
            branches.append((start, i))
            start = i + 1
        i += 1
    branches.append((start, len(pattern)))
    return branches


def _regex_expression(column, pattern):
    """A necessary-literal bound for ``column REGEXP pattern``, or None.

    Conservative by construction: only syntax read here can contribute, and a
    branch without a literal of its own leaves the whole pattern unbounded.
    """
    if "\x00" in pattern or len(pattern) > 4096:
        return None
    caseless = False
    for flags in re.findall(r"\(\?([a-zA-Z]+)[:)]", pattern):
        if set(flags) - set("ims"):
            return None
        caseless = caseless or "i" in flags
    try:
        leaves = []
        for start, stop in _regex_branches(pattern):
            runs = _regex_runs(pattern, start, stop)
            if caseless:
                runs = [part for run in runs for part in _CASELESS_BREAKS.split(run)]
            best = max(runs, key=lambda candidate: (_selective(candidate), len(candidate)))
            if not _selective(best):
                return None
            leaves.append(_leaf("literal", column, best.translate(_ASCII_FOLD)))
    except _Unbounded:
        return None
    return _combine("or", leaves)


def _regex_atoms(pattern, start):
    """Top-level atoms of ``pattern[start:]`` as ``(start, repeat, stop)`` spans, or raise.

    ``repeat`` is where a plain ``*`` or ``+`` on a one-character atom begins,
    and equals ``stop`` for every other atom.
    """
    atoms = []
    i, stop = start, len(pattern)
    while i < stop:
        begin, char = i, pattern[i]
        single = True
        if char == "\\":
            if i + 1 >= stop:
                raise _Unbounded("trailing escape")
            nxt = pattern[i + 1]
            if not nxt.isascii() or (nxt.isalnum() and nxt not in _REGEX_CLASS_ESCAPES):
                raise _Unbounded("escape")
            single = nxt not in "bBAZ"
            i += 2
        elif char == "[":
            i = _class_end(pattern, i, stop)
        elif char == "(":
            i, single = _group_end(pattern, i, stop), False
        elif char in "*+?{)|":
            raise _Unbounded("stray")
        else:
            i, single = i + 1, char not in "^$"
        repeat = i
        if i < stop and pattern[i] in "*+?{":
            if pattern[i] == "{":
                match = _QUANTIFIER_BRACE.match(pattern, i, stop)
                if match is None:
                    raise _Unbounded("brace")
                i, single = match.end(), False
            else:
                single = single and pattern[i] != "?"
                i += 1
            if i < stop and pattern[i] in "?+":
                # A possessive repeat gives nothing back to what follows it.
                single = single and pattern[i] == "?"
                i += 1
            if i < stop and pattern[i] in "*+?{":
                raise _Unbounded("repeated quantifier")
        atoms.append((begin, repeat if single else i, i))
    return atoms


def search_form(pattern):
    """A pattern found in exactly the same values as ``pattern``, cheaper to search for.

    A search only asks whether a match exists. ``x+`` at either end of a match
    can always give up all but one repetition, and ``x*`` all of them, but the
    engine tries every length: on script blocks of 10 KB, ``\\w+`...`` cost five
    times as much as ``\\w`...``. Unmodelled syntax leaves the pattern as it is.
    """
    # Verbs, search anchors and unusual flags can make a match depend on its length.
    if len(pattern) > 4096 or any(token in pattern for token in ("(*", "\\G", "\\K")):
        return pattern
    if any(set(flags) - set("ims") for flags in re.findall(r"\(\?([a-zA-Z0-9-]+)[:)]", pattern)):
        return pattern
    flags = re.match(r"\(\?[ims]+\)", pattern)
    head = flags.group() if flags else ""
    try:
        atoms = _regex_atoms(pattern, len(head))
    except _Unbounded:
        return pattern
    texts = [(pattern[begin:repeat], pattern[repeat:stop]) for begin, repeat, stop in atoms]
    for end in (0, -1):
        while texts and texts[end][1].startswith("*"):
            del texts[end]
        if texts and texts[end][1]:
            texts[end] = (texts[end][0], "")
    return head + "".join(atom + repeat for atom, repeat in texts)


# Steps a search may take before it is worth reading a clock: a few milliseconds.
_UNCLOCKED_STEPS = 1_000_000
_GROUP_OPENING = re.compile(r"\((?:\?:|\?P<\w+>|(?![?*]))")
_REPEATS: dict[str, tuple[int, int | None]] = {"*": (0, None), "+": (1, None), "?": (0, 1)}


def _regex_tree(pattern):
    """``pattern`` as alternatives, each a list of ``(what, least, most)`` atoms, or raise.

    ``what`` is a group's own alternatives, or the cost of testing one
    character. ``most`` is None for a repeat without a limit.
    """
    branches = []
    for i, stop in _regex_branches(pattern):
        atoms = []
        while i < stop:
            begin, char = i, pattern[i]
            what: Any = 1
            if char == "\\":
                escaped = pattern[i + 1:i + 2]
                if not escaped.isascii() or not escaped or (
                        escaped.isalnum() and escaped not in _REGEX_CLASS_ESCAPES):
                    raise _Unbounded("escape")
                i += 2
            elif char == "[":
                i = _class_end(pattern, i, stop)
                what += (i - begin) // 16
            elif char == "(":
                opening = _GROUP_OPENING.match(pattern, i)
                if opening is None:
                    raise _Unbounded("special group")
                i = _group_end(pattern, i, stop)
                what = _regex_tree(pattern[opening.end():i - 1])
            elif char in "*+?{)":
                raise _Unbounded("stray")
            else:
                i += 1
            least: int = 1
            most: int | None = 1
            if i < stop and pattern[i] in "*+?{":
                if pattern[i] == "{":
                    brace = _QUANTIFIER_BRACE.match(pattern, i, stop)
                    if brace is None or brace.group() == "{}":
                        raise _Unbounded("brace")
                    low, high = brace.groups()
                    least = int(low or 0)
                    most = least if high is None else int(high) if high else None
                    i = brace.end()
                else:
                    least, most = _REPEATS[pattern[i]]
                    i += 1
                # A lazy repeat takes the same paths in another order, and a
                # possessive one fewer.
                if i < stop and pattern[i] in "?+":
                    i += 1
                if i < stop and pattern[i] in "*+?{":
                    raise _Unbounded("repeated quantifier")
            atoms.append((what, least, most))
        branches.append(atoms)
    return branches


def _paths(branches, length):
    """How many ways ``branches`` can match from one position, and the steps to try them all."""
    ways = steps = 0
    for atoms in branches:
        reached = spent = 1
        for what, least, most in atoms:
            count, cost = (1, what) if isinstance(what, int) else _paths(what, length)
            if count == 1:
                # Each further repetition gives one more place to go on from.
                most = max(length + 1, least) if most is None else most
                count, cost = most - least + 1, (most + 1) * cost
            elif (least, most) != (1, 1):
                if most is None or most > 32:
                    raise _Unbounded("a choice repeated")
                cost *= sum(count ** times for times in range(most + 1))
                count = sum(count ** times for times in range(least, most + 1))
            spent += reached * cost
            reached *= count
        ways += reached
        steps += spent
    return ways, steps


def _search_steps(tree, length):
    """At most how many steps a backtracking search of ``length`` characters takes, or raise."""
    return (length + 1) * _paths(tree, length)[1]


def unclocked_length(pattern):
    """Longest value ``pattern`` can search without a time limit, whatever the value holds.

    Counts every path a backtracking matcher could take, as if each test on the
    way succeeded and the last one never did. 0 for a pattern that repeats a
    choice without a limit, whose paths multiply with each character, and for
    any syntax the reader does not model.
    """
    if len(pattern) > 4096 or any(token in pattern for token in ("(*", "\\G", "\\K")):
        return 0
    flags = re.match(r"\(\?[ims]+\)", pattern)
    longest = 0
    try:
        tree = _regex_tree(pattern[flags.end():] if flags else pattern)
        for length in (32 << doubled for doubled in range(16)):
            if _search_steps(tree, length) > _UNCLOCKED_STEPS:
                break
            longest = length
    except (_Unbounded, RecursionError):
        return 0
    return longest


def _posting_budget(rows):
    """Row IDs the index may retain: enough for dense literals on large tables."""
    return max(2_000_000, 16 * rows)


def _combine(operator, nodes):
    if operator == "or" and any(node is None for node in nodes):
        return None
    bounded = tuple(node for node in nodes if node is not None)
    return None if not bounded else bounded[0] if len(bounded) == 1 else (operator, bounded)


class _Reader:
    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else ("end", "")

    def read_or(self):
        nodes = [self.read_and()]
        while self.peek() == ("word", "OR"):
            self.pos += 1
            nodes.append(self.read_and())
        return _combine("or", nodes)

    def read_and(self):
        nodes = [self.primary()]
        while self.peek() == ("word", "AND"):
            self.pos += 1
            nodes.append(self.primary())
        return _combine("and", nodes)

    def primary(self):
        if self.peek() == ("word", "NOT"):
            self.pos += 1
            if self.peek() == ("word", "COALESCE"):
                # normalize_rule_sql's NOT COALESCE((group), 0): the group is
                # read like any other; a negation never narrows the candidates.
                self.pos += 1
                if self.peek() != ("punct", "("):
                    raise _Unsupported("COALESCE")
                self.pos += 1
                self.primary()
                if self.tokens[self.pos:self.pos + 3] != [("punct", ","), ("number", "0"), ("punct", ")")]:
                    raise _Unsupported("COALESCE")
                self.pos += 3
                return None
            self.primary()
            return None
        if self.peek() == ("punct", "("):
            self.pos += 1
            node = self.read_or()
            if self.peek() != ("punct", ")"):
                raise _Unsupported("parentheses")
            self.pos += 1
            return node
        start, depth = self.pos, 0
        while self.pos < len(self.tokens):
            token = self.peek()
            if depth == 0 and token in (("word", "AND"), ("word", "OR"), ("punct", ")")):
                break
            if token == ("punct", "("):
                depth += 1
            elif token == ("punct", ")"):
                depth -= 1
            self.pos += 1
        atom = self.tokens[start:self.pos]
        if not atom or depth:
            raise _Unsupported("atom")
        if ("word", "LIKE") in atom and not (
            len(atom) in (3, 5) and atom[0][0] in ("word", "name")
            and atom[1] == ("word", "LIKE") and atom[2][0] == "literal"
        ):
            raise _Unsupported("complex LIKE")
        if len(atom) not in (3, 5) or atom[0][0] not in ("word", "name"):
            return None
        if atom[1] == ("punct", "=") and atom[2][0] == "literal":
            if len(atom) == 5 and atom[3:] != [("word", "COLLATE"), ("word", "NOCASE")]:
                return None
            value = atom[2][1]
            if "\x00" in value or len(value) > 4096 or not _selective(value):
                return None
            # Keep affinity-dependent predicates distinct in the shared syntax
            # cache. Only a per-database binding can turn them into literals.
            return _leaf("equality", atom[0][1].translate(_ASCII_FOLD), value.translate(_ASCII_FOLD))
        if atom[1] == ("word", "REGEXP") and atom[2][0] == "literal" and len(atom) == 3:
            return _regex_expression(atom[0][1].translate(_ASCII_FOLD), atom[2][1])
        if atom[1] != ("word", "LIKE") or atom[2][0] != "literal":
            return None
        if len(atom[2][1].encode("utf-8")) > 4096:
            raise _Unsupported("long LIKE pattern")
        escape = None
        if len(atom) == 5:
            if atom[3] != ("word", "ESCAPE") or atom[4][0] != "literal":
                raise _Unsupported("complex LIKE escape")
            escape = atom[4][1]
            if len(escape) != 1 or escape == "\x00":
                raise _Unsupported("invalid LIKE escape")
        literal = _literal(atom[2][1], escape)
        return None if literal is None else _leaf("literal", atom[0][1].translate(_ASCII_FOLD), literal)


@dataclass(frozen=True)
class LiteralPlan:
    sql: str
    where_start: int
    expression: Any
    # SQLite rejects a LIKE pattern past SQLITE_LIMIT_LIKE_PATTERN_LENGTH.
    max_literal_bytes: int = 0
    # SQLite compiled the statement for a table with every column it names.
    # Known only from ``check_compiling``; False says nothing.
    compiles: bool = field(default=False, compare=False)


def _parse_literal_plan(sql, tokenize=None):
    try:
        tokens, ends = [], []
        longest = 0
        read_tokens = tokenize or iter_tokens
        for kind, start, end in read_tokens(sql):
            value = sql[start:end]
            if kind == "comment":
                return None
            if value.isspace():
                continue
            if kind == "literal":
                value = value[1:-1].replace("''", "'")
                longest = max(longest, len(value.encode("utf-8")))
            elif kind == "identifier":
                kind, value = "name", _unquote(value)
            elif kind == "word":
                value = value.translate(_ASCII_UPPER)
            tokens.append((kind, value))
            ends.append(end)
        if tokens and tokens[-1] == ("punct", ";"):
            tokens.pop()
            sql = sql[:ends[-1] - 1].rstrip()
        if len(tokens) < 6 or tokens[:3] != [("word", "SELECT"), ("punct", "*"), ("word", "FROM")]:
            return None
        if tokens[3][0] not in ("word", "name") or tokens[3][1].translate(_ASCII_FOLD) != "logs":
            return None
        if tokens[4] != ("word", "WHERE"):
            return None
        body = tokens[5:]
        for i, (kind, value) in enumerate(body):
            if kind == "word" and value in _UNSUPPORTED_WORDS:
                return None
            # Every logs column is declared NOCASE, so an explicit NOCASE on an
            # equality changes nothing; the reader rejects it after a LIKE.
            if (kind, value) == ("word", "COLLATE") and body[i + 1:i + 2] != [("word", "NOCASE")]:
                return None
            if kind == "punct" and value in (";", "?", ":", "@", "$", "."):
                return None
            # A REGEXP bounds nothing, but its AND siblings still can. Its pattern
            # must be a literal: _uncompilable_regex checks those before the rule
            # runs, so the function cannot raise on a row the candidates skip.
            if (kind, value) == ("word", "REGEXP") and body[i + 1:i + 2] != [] and body[i + 1][0] != "literal":
                return None
            # JSON operators can raise on rows the candidate set would skip.
            if (kind, value) == ("punct", "-") and body[i + 1:i + 2] == [("punct", ">")]:
                return None
            # Function calls may change error behavior when rows are skipped.
            # COALESCE directly under NOT is normalize_rule_sql's wrapper, and
            # cannot raise.
            if kind in ("word", "name") and body[i + 1:i + 2] == [("punct", "(")] and not (
                kind == "word" and (value in ("IN", "NOT", "AND", "OR")
                                    or (value == "COALESCE" and body[i - 1:i] == [("word", "NOT")]))
            ):
                return None
        reader = _Reader(body)
        expression = reader.read_or()
        if reader.pos != len(body) or expression is None:
            return None
        return LiteralPlan(sql, ends[4], expression, longest)
    except (_Unsupported, RecursionError):
        return None


# Plans depend on the SQL text alone, so every file and worker shares them.
_PLANS: dict[str, "LiteralPlan | None"] = {}
# Plans read back from the analysis cache, still as JSON: most rules of a run
# never reach the filter, so they are decoded when first asked for.
_PENDING_PLANS: dict[str, bytes] = {}


def _plan_for(sql, *, tokenize=None):
    try:
        return _PLANS[sql]
    except KeyError:
        pass
    raw = _PENDING_PLANS.pop(sql, None)
    plan = None
    if raw is not None:
        try:
            plan = plan_from_json(loads(raw), sql)
        except (ValueError, TypeError, KeyError, IndexError):
            raw = None
    if raw is None:
        plan = _parse_literal_plan(sql.strip(), tokenize)
    _PLANS[sql] = plan
    return plan


def plan_to_json(plan: "LiteralPlan", text: str) -> list[Any]:
    """``plan`` as JSON, its SQL omitted when it is ``text`` itself."""
    return [None if plan.sql == text else plan.sql, plan.where_start,
            _expression_to_json(plan.expression), plan.max_literal_bytes, plan.compiles]


def plan_from_json(data: Any, text: str) -> "LiteralPlan":
    """The inverse of ``plan_to_json``, refusing anything it would not write."""
    sql, where_start, expression, longest, compiles = data
    sql = text if sql is None else sql
    if not isinstance(sql, str) or type(where_start) is not int or type(longest) is not int:
        raise ValueError("bad plan")
    if type(compiles) is not bool:
        raise ValueError("bad compile check")
    if not 0 <= where_start <= len(sql):
        raise ValueError("bad plan offset")
    return LiteralPlan(sql, where_start, _expression_from_json(expression), longest, compiles)


def _compile_check(plan: "LiteralPlan") -> str:
    """The statement that compiles ``plan``'s WHERE clause and runs nothing."""
    # Result columns cannot fail where the WHERE clause succeeds, and
    # compiling SELECT * costs one opcode per column of a wide table.
    return "EXPLAIN SELECT 1 FROM logs WHERE" + plan.sql[plan.where_start:]  # noqa: S608 -- the rule's own WHERE clause


# Half of SQLite's default limit of 2,000 columns in a table.
_CHECKED_COLUMNS = 1000


def check_compiling(texts: Iterable[str]) -> None:
    """Compile the plans of these normalized statements, and mark those SQLite accepts.

    Each is compiled against a table holding every column it names, which is
    what ``_runnable_plan`` asks of a database before trusting the answer.
    Compiling thousands of statements takes a worker a tenth of a second, so
    the answer is worth keeping with the plan.
    """
    batch: list[tuple[str, LiteralPlan]] = []
    columns: set[str] = set()
    for text in texts:
        plan = _plan_for(text)
        if plan is None or plan.compiles:
            continue
        named = _folded_columns(plan.sql)
        if batch and len(columns | named) > _CHECKED_COLUMNS:
            _mark_compiling(batch, columns)
            batch, columns = [], set()
        batch.append((text, plan))
        columns |= named
    if batch:
        _mark_compiling(batch, columns)


def _mark_compiling(batch: list[tuple[str, "LiteralPlan"]], columns: set[str]) -> None:
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as connection:
        connection.create_function("regexp", 2, lambda pattern, value: 0)
        names = [name.replace('"', '""') for name in sorted(columns - {"row_id"})]
        declared = "".join(f', "{name}" TEXT COLLATE NOCASE' for name in names)
        try:
            connection.execute(f"CREATE TABLE logs(row_id INTEGER PRIMARY KEY{declared})")
        except sqlite3.Error:
            # The database that needs these answers will ask SQLite itself.
            return
        for text, plan in batch:
            try:
                connection.execute(_compile_check(plan)).close()
            except sqlite3.Error:
                continue
            _PLANS[text] = replace(plan, compiles=True)


def _expression_to_json(expression: Any) -> Any:
    kind, value = expression
    if kind in ("literal", "equality"):
        return [kind, list(value)]
    return [kind, [_expression_to_json(node) for node in value]]


def _expression_from_json(data: Any) -> Any:
    kind, value = data
    if kind in ("literal", "equality"):
        column, literal = value
        if not isinstance(column, str) or not isinstance(literal, str):
            raise ValueError("bad leaf")
        return _leaf(sys.intern(kind), sys.intern(column), literal)
    if kind not in ("and", "or") or not isinstance(value, list) or len(value) < 2:
        raise ValueError("bad expression")
    return (sys.intern(kind), tuple(_expression_from_json(node) for node in value))


def _collect_patterns(expression: Any, patterns: dict[str, set[str]]) -> None:
    kind, value = expression
    if kind == "literal":
        column, literal = value
        patterns[column].add(literal)
    elif kind == "any":
        column, alternatives = value
        target = patterns[column]
        for _, literal in alternatives:
            target.add(literal)
    else:
        for node in value:
            _collect_patterns(node, patterns)


def _necessary(expression: Any) -> frozenset[tuple[str, str]]:
    """Fields and literals of which every row matching ``expression`` holds at least one.

    Of an AND one side is enough: the one rows are least likely to hold,
    taken to be the one whose shortest literal is longest. Nearly every row
    holds a channel some rule names.
    """
    kind, value = expression
    if kind == "literal":
        return frozenset((value,))
    if kind == "any":
        return value[1]
    sides = [_necessary(node) for node in value]
    if kind == "or":
        return frozenset().union(*sides)
    return max(sides, key=lambda side: (all(column != "channel" for column, _ in side),
                                        min(len(literal) for _, literal in side)))


def _bind_equalities(expression: Any, text_columns: set[str]) -> Any:
    """Use equality's necessary substring only where SQLite compares text.

    Numeric affinity can equate '001' with 1. Unsupported equality therefore
    means universe, including in OR branches, rather than an empty posting.
    """
    kind, value = expression
    if kind == "literal":
        return expression
    if kind == "equality":
        return ("literal", value) if value[0] in text_columns else None
    children = tuple(_bind_equalities(node, text_columns) for node in value)
    if kind == "or" and len(children) >= 16 and all(node and node[0] == "literal" for node in children):
        column = children[0][1][0]
        if all(node[1][0] == column for node in children):
            # One field, so every alternative has the same uncertain rows.
            return ("any", (column, frozenset(node[1] for node in children)))
    # Channel is often true for the entire database. Try its siblings first
    # so a missing required literal can stop the intersection immediately.
    reordered = False
    if (kind == "and" and len(children) > 1 and children[0]
            and children[0][0] == "literal" and children[0][1][0] == "channel"):
        children = (*children[1:], children[0])
        reordered = True
    if not reordered and all(new is old for new, old in zip(children, value, strict=True)):
        return expression
    return _combine(kind, children)


def _equality_columns(expression: Any) -> Iterator[str]:
    kind, value = expression
    if kind == "equality":
        yield value[0]
    elif kind != "literal":
        for node in value:
            yield from _equality_columns(node)


class _Bound(NamedTuple):
    """A plan bound to one set of column types, and what indexing it needs."""

    plan: LiteralPlan
    # Case-folded names of every column the statement reads.
    columns: frozenset[str]
    # The columns the plan's literals are looked for in, each with its literals.
    literals: tuple[tuple[str, tuple[str, ...]], ...]
    # Those columns alone.
    searched: frozenset[str]
    # A row holding none of these cannot match. None for a statement with a
    # REGEXP: whoever runs the rule reports a pattern that does not compile.
    necessary: frozenset[tuple[str, str]] | None


# A worker meets the same statements on every file or slice it is handed, so
# what one database taught about a plan is kept for the next. Nothing here
# holds rows: each entry depends on the SQL text and on the facts in its key.
#
# The columns a plan compares with ``=``; only their affinity changes its bounds.
_EQUALITIES: dict[str, frozenset[str]] = {}
# (plan SQL, its equality columns holding text) -> what binding the plan gave,
# for the plans of the last database indexed: a bound copy of every plan of a
# large ruleset weighs some 13 MiB.
_BINDINGS: dict[tuple[str, frozenset[str]], _Bound | None] = {}
# Plan SQL -> the plan SQLite compiled for it: itself is tracked in _COMPILED_AS_IS,
# and only rebalanced plans occupy _COMPILED.
_COMPILED: dict[str, LiteralPlan] = {}
_COMPILED_AS_IS: set[str] = set()
# Column -> (what was asked for, what finds it) for the last database indexed:
# the matcher type, None for an automaton, and the literals.
# Files of one kind and slices of a file often ask for the same ones again.
# Keeping automata across every kind of database would add to a worker's peak.
_AUTOMATA: dict[str, tuple[tuple[Any, frozenset[str]], Any]] = {}
# What bindings are made of, each value once: thousands of rules read the same
# few hundred column sets, and most look for the same channel.
_SHARED: dict[Any, Any] = {}


def forget_databases() -> None:
    """Drop what earlier databases taught about the plans."""
    _EQUALITIES.clear()
    _BINDINGS.clear()
    _SHARED.clear()
    _COMPILED.clear()
    _COMPILED_AS_IS.clear()
    _AUTOMATA.clear()


def _shared(value: Any) -> Any:
    return _SHARED.setdefault(value, value)


def _folded_columns(sql: str) -> frozenset[str]:
    return frozenset(name.translate(_ASCII_FOLD) for name in scan_query(sql).columns)


def _binding(plan: LiteralPlan, text_columns: set[str],
             used: set[tuple[str, frozenset[str]]]) -> _Bound | None:
    """``plan`` bound to these affinities, or None if nothing bounds it.

    ``used`` collects what a database asked for, which is all the next one finds kept.
    """
    equalities = _EQUALITIES.get(plan.sql)
    if equalities is None:
        equalities = _EQUALITIES[plan.sql] = frozenset(_equality_columns(plan.expression))
    key = (plan.sql, equalities if equalities <= text_columns else equalities & text_columns)
    used.add(key)
    try:
        return _BINDINGS[key]
    except KeyError:
        pass
    expression = _bind_equalities(plan.expression, text_columns)
    bound = None
    if expression is not None:
        bound_plan = plan if expression is plan.expression else replace(plan, expression=expression)
        patterns: dict[str, set[str]] = defaultdict(set)
        _collect_patterns(expression, patterns)
        literals = tuple(_shared((column, tuple(sorted(found)))) for column, found in patterns.items())
        necessary = None if scan_query(plan.sql).regex_patterns else _shared(_necessary(expression))
        bound = _Bound(bound_plan, _shared(_folded_columns(plan.sql)), literals,
                       _shared(frozenset(patterns)), necessary)
    _BINDINGS[key] = bound
    return bound


_HASH_PREFIX = 16


def _shared_automaton(column: str, literals: set[str], matcher_type: Any = None) -> Any:
    """What finds ``literals`` in ``column``: the last database's, when it asked for the same ones.

    A ``matcher_type`` when the kernel is compiled, else an Aho-Corasick automaton.
    """
    key = (matcher_type, frozenset(literals))
    kept = _AUTOMATA.get(column)
    if kept is not None and kept[0] == key:
        return kept[1]
    if matcher_type is not None:
        matcher = matcher_type(literals)
        _AUTOMATA[column] = (key, matcher)
        return matcher
    automaton = ahocorasick.Automaton()
    if column == "hashes":
        # Thousands of long hashes have no shared suffix nodes. Keep short
        # unique keys and verify their full values in _ValueMatches. A prefix
        # shared with even one other literal stays unabridged for both.
        counts = Counter(word[:_HASH_PREFIX] for word in literals)
        for literal in literals:
            prefix = literal[:_HASH_PREFIX]
            automaton.add_word(prefix if counts[prefix] == 1 and literal.isascii() else literal, literal)
    else:
        for literal in literals:
            automaton.add_word(literal, literal)
    automaton.make_automaton()
    _AUTOMATA[column] = (key, automaton)
    return automaton


class _ValueMatches:
    """One automaton's LRU; byte shares sum to the build's total cache budget."""

    def __init__(
        self,
        automaton: Any,
        max_bytes: int,
        *,
        verify_hashes: bool = False,
        small_literals: tuple[tuple[str, bytes], ...] | None = None,
        find: Any = None,
    ) -> None:
        self.automaton = automaton
        # A compiled matcher's search, used in place of the automaton.
        self.find = find
        self.verify_hashes = verify_hashes
        self.small_literals = small_literals
        self.max_bytes = max_bytes
        self.bytes = 0
        self.values: OrderedDict[str, tuple[tuple[str, ...], int]] = OrderedDict()

    def matches(self, value: str, *, _evicted: list[str] | None = None) -> tuple[str, ...]:
        cacheable = len(value) <= 1024 and self.max_bytes > 0
        if cacheable and value in self.values:
            self.values.move_to_end(value)
            return self.values[value][0]
        small = self.small_literals
        if small is not None:
            if value.isascii():
                folded_ascii = value.lower()
                if len(small) == 1:
                    lit = small[0][0]
                    matched: tuple[str, ...] = (lit,) if lit in folded_ascii else ()
                else:
                    matched = tuple(lit for lit, _ in small if lit in folded_ascii)
            else:
                folded_bytes = value.encode("utf-8", "surrogatepass").lower()
                if len(small) == 1:
                    lit, raw = small[0]
                    matched = (lit,) if raw in folded_bytes else ()
                else:
                    matched = tuple(lit for lit, raw in small if raw in folded_bytes)
        elif self.find is not None:
            matched = tuple(self.find(value))
        else:
            folded = _fold_ascii(value)
            hits = {literal for _, literal in self.automaton.iter(folded)}
            if self.verify_hashes and hits:
                hits = {word for word in hits if word in folded}
            matched = tuple(hits)
        if cacheable:
            # Literal strings already belong to the automaton. Count the value,
            # references and a conservative allowance for dict/LRU bookkeeping.
            size = sys.getsizeof(value) + sys.getsizeof(matched) + 256
            if size <= self.max_bytes:
                while self.values and (len(self.values) >= 512 or self.bytes + size > self.max_bytes):
                    evicted_key, (_, removed) = self.values.popitem(last=False)
                    if _evicted is not None:
                        _evicted.append(evicted_key)
                    self.bytes -= removed
                self.values[value] = (matched, size)
                self.bytes += size
        return matched


class _ColumnScan:
    """What the scan of one column carries from a batch of rows to the next."""

    __slots__ = ("adders", "bitmap_factory", "cache", "evicted", "long_bytes", "long_max_bytes",
                 "long_values", "near_bytes", "postings", "short_values", "uncertain")

    def __init__(self, cache: _ValueMatches, uncertain: Any, bitmap_factory: Any) -> None:
        self.cache = cache
        # Above this, ``cache`` may evict: values met again have to be marked as recent.
        self.near_bytes = cache.max_bytes * 3 // 4
        self.uncertain = uncertain
        self.bitmap_factory = bitmap_factory
        self.postings: dict[str, Any] = {}
        # Literal -> the ``add`` of its bitmap.
        self.adders: dict[str, Any] = {}
        # Value -> the ``add`` of each literal in it, for the values ``cache`` holds.
        self.short_values: dict[str, tuple[Any, ...]] = {}
        # Filled by ``cache`` with the values it dropped.
        self.evicted: list[str] = []
        # The same for the few last values too long for ``cache``, with their size.
        self.long_values: OrderedDict[str, tuple[tuple[Any, ...], int]] = OrderedDict()
        self.long_bytes = 0
        self.long_max_bytes = min(cache.max_bytes // 4, 64 * 1024)

    def resolve(self, matched: tuple[str, ...]) -> tuple[Any, ...]:
        """The ``add`` of each literal's bitmap, created on its first hit."""
        found = []
        for literal in matched:
            add = self.adders.get(literal)
            if add is None:
                rows = self.postings[literal] = self.bitmap_factory()
                add = self.adders[literal] = rows.add
            found.append(add)
        return tuple(found)


def _evaluate(expression, postings, uncertain, *, constant_channel=None, empty=None):
    """Rows that can satisfy ``expression``, or None for every row.

    The result may be a posting itself: read it, never change it. Most rules
    of a database have no candidate at all, so an AND stops at its first empty
    side and nothing is copied until two sets really have to be combined.
    """
    if expression[0] == "literal":
        column, literal = expression[1]
        if constant_channel is not None and column == "channel":
            return None if literal in constant_channel else empty
        found = postings.get(expression[1])
        # Every complete column has an uncertainty bitmap, even an empty one.
        # An absent literal on it can only match those rows. An absent column
        # may have exhausted its budget, in which case every row is possible.
        extra = uncertain.get(column)
        if found is None:
            return extra
        return found | extra if extra else found
    operator, nodes = expression
    if operator == "any":
        column, alternatives = nodes
        if constant_channel is not None and column == "channel":
            return None if any(literal in constant_channel for _, literal in alternatives) else empty
        rows = uncertain.get(column)
        if rows is None:
            return None
        # No posting exists for a literal with no hits. Intersect the keys
        # before touching bitmaps, even for lists of thousands of hashes.
        for key in postings.keys() & alternatives:
            rows = rows | postings[key] if rows else postings[key]
        return rows
    result = None
    for node in nodes:
        other = _evaluate(node, postings, uncertain, constant_channel=constant_channel, empty=empty)
        if other is None:
            if operator == "or":
                return None
            continue
        if result is None:
            result = other
        elif operator == "and":
            result = result & other
        elif other:
            result = other if not result else result | other
        if operator == "and" and not result:
            return result
    return result


@dataclass(frozen=True)
class PreparedRules:
    normalized: dict[str, str]


def rule_queries(rules):
    """Prepare SQL only; leave malformed rule values to the existing evaluator.

    A correlation plan never runs its ``rule`` SQL, so there is nothing to prepare.
    """
    return tuple(query for rule in rules
                 if isinstance(rule.get("rule"), (list, tuple)) and rule.get("correlation_plan") is None
                 for query in rule["rule"] if isinstance(query, str))


@lru_cache(maxsize=8)
def prepare_rules(queries):
    """Share immutable SQL normalization across files; never cache database state.

    Only statements altered by normalization are stored; unchanged ones fall
    back to ``normalize_rule_sql`` (which hits ``sqlscan._NORMALIZED``) instead
    of cloning a full ruleset-sized identity dict.
    """
    changed: dict[str, str] = {}
    for sql in queries:
        norm = normalize_rule_sql(sql)
        if norm != sql:
            changed[sql] = norm
    return PreparedRules(changed)


def clear_prepared_rules():
    _short_leaf.cache_clear()
    prepare_rules.cache_clear()
    _PLANS.clear()
    _PENDING_PLANS.clear()
    forget_databases()


class LiteralPrefilter:
    """One bounded candidate index for one ruleset execution over stable logs."""

    def __init__(self, connection, rules, *, automatic=False, automaton_factory=None, bitmap_factory=None,
                 max_postings=None, max_pattern_chars=1_000_000, prepared=None, census=None,
                 max_cache_bytes=8 * 1024 * 1024, progress=None, sources_by_shape=None, kernel=None):
        self.connection = connection
        if kernel is None:
            from . import flatten_kernel as kernel
        self._index_values = kernel.index_values
        # The kernel's matcher beats pyahocorasick compiled, and is far slower in
        # Python. Only the compiled build records what it was built from.
        self._matcher_type = kernel.LiteralMatcher if hasattr(kernel, "SOURCE_SHA256") else None
        # Called with (rows scanned, rows) as the index is built.
        self.progress = progress
        self.plans: dict[str, LiteralPlan] = {}
        # A rule's statement as written -> the SQL of the plan that stands for it.
        self._statements: dict[str, str] = {}
        self.postings: dict[tuple[str, str], Any] = defaultdict(bitmap_factory or BitMap64)
        self.uncertain: dict[str, Any] = {}
        self.skipped_columns: dict[str, str] = {}
        self.eligible_queries = 0
        self.broad_bypasses = 0
        self.unbounded_bypasses = 0
        self.prepared = prepared
        self.census = census
        self._partition_rows: dict[str, int] = {}
        self._source_fields: dict[tuple, set[str]] = {}
        self._projections: dict[Any, str | None] = {}
        self._constant_channel: str | None = None
        self._empty_bitmap: Any = None
        # Statements as written that no event can match, by one lookup for them all.
        self._settled: set[str] = set()
        # Plan SQL -> candidates, for the rule ``excludes`` was last asked about.
        self._read: dict[str, Any] = {}
        self.reason = None
        self.accelerated = 0
        self.total_rows = 0
        self.automaton_factory = automaton_factory or ahocorasick.Automaton
        self._shared_automata = automaton_factory is None
        self.bitmap_factory = bitmap_factory or BitMap64
        try:
            if automatic and len(rule_queries(rules)) < AUTO_MIN_QUERIES:
                self.reason = "too few queries for automatic filtering"
                return
            self._build(rules, max_postings, max_pattern_chars, automatic, max_cache_bytes, sources_by_shape)
        except (sqlite3.Error, ValueError, TypeError, OverflowError, MemoryError, RecursionError) as exc:
            self.reason = str(exc)
            self.close()

    def _scan_groups(self, selected: tuple[str, ...], sources_by_shape: dict[frozenset[str], set[tuple]] | None,
                     demands: dict[Any, set[str]],
                     ) -> list[tuple[tuple[str, ...], tuple]]:
        """Narrow projections only when the ingestion keys cover SQLite's indexed census."""
        wide = [(selected, ())]
        if not sources_by_shape or not self.census or len(self.census) > 128:
            return wide
        fields: dict[tuple, set[str]] = defaultdict(set)
        for shape, pairs in sources_by_shape.items():
            names = {key.translate(_ASCII_FOLD) for key in shape} | {"row_id"}
            for channel, eventid in pairs:
                # Only canonical decimal IDs group identically under INTEGER and TEXT affinity.
                if (isinstance(eventid, str) and len(eventid) <= 5 and eventid.isascii()
                        and eventid.isdecimal() and str(int(eventid)) == eventid):
                    eventid = int(eventid)
                if eventid is not None and (type(eventid) is not int or not 0 <= eventid <= 65535):
                    return wide
                if channel is not None:
                    if not isinstance(channel, str) or not channel.isascii() or "\x00" in channel:
                        return wide
                    channel = channel.lower()
                fields[channel, eventid].update(names)
        if fields.keys() != self.census.keys():
            return wide
        # A field can occur on every source but be tested on just one of
        # them. Group the plans by bounds first: thousands share a source.
        needed: dict[tuple, set[str]] = defaultdict(set)
        for bounds, columns in demands.items():
            channels, ids = bounds or (None, None)
            for pair in self.census:
                if (channels is None or pair[0] in channels) and (ids is None or pair[1] in ids):
                    needed[pair].update(columns)
        groups = [(tuple(col for col in selected if col in fields[pair] and col in needed[pair]), pair)
                  for pair in self.census]
        cells = sum(len(cols) * self.census[pair] for cols, pair in groups)
        if cells * 2 > self.total_rows * len(selected):
            return wide
        if not self.connection.execute(
            "SELECT 1 FROM pragma_index_list('logs') WHERE name='idx_channel_eventid'"
        ).fetchone():
            return wide
        self._source_fields = fields
        self._shape_version = self._projection_revision()
        return groups

    def _build(self, rules, max_postings, max_pattern_chars, automatic, max_cache_bytes, sources_by_shape):
        conn = self.connection
        with closing(conn.execute("PRAGMA table_info(logs)")) as cursor:
            columns = cursor.fetchall()
        if not any(name == "row_id" and typ.upper() == "INTEGER" and pk == 1 for _, name, typ, _, _, pk in columns):
            self.reason = "logs has no integer row_id primary key"
            return
        with closing(conn.execute("SELECT 1 FROM pragma_function_list WHERE lower(name)='like' AND builtin=0")) as cursor:
            if cursor.fetchone():
                self.reason = "LIKE has been overridden"
                return
        try:
            conn.execute("SELECT 1 FROM json_each('[]')").close()
        except sqlite3.Error:
            self.reason = "json_each is unavailable in this SQLite build"
            return
        with closing(conn.execute("SELECT count(*), min(row_id) FROM logs")) as cursor:
            self.total_rows, minimum = cursor.fetchone()
        if automatic and self.total_rows < AUTO_MIN_ROWS:
            self.reason = "too few events for automatic filtering"
            return
        if minimum is not None and minimum < 0:
            self.reason = "negative event IDs"
            return
        known = {name.translate(_ASCII_FOLD): name for _, name, *_ in columns}
        self._columns = known
        # PRAGMA table_info exposes declared types but not collations. Fail
        # closed for the whole table if an imported schema has RTRIM/custom
        # collation, while LIKE bounds remain available independently.
        text_columns = set()
        with closing(conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='logs'")) as cursor:
            schema = cursor.fetchone()
        plain_collations = bool(schema and schema[0] and census_collations_supported(schema[0]))
        if plain_collations:
            text_columns = {
                name.translate(_ASCII_FOLD) for _, name, typ, *_ in columns
                if "INT" not in typ.upper() and any(part in typ.upper() for part in ("CHAR", "CLOB", "TEXT"))
            }
        like_limit = conn.getlimit(sqlite3.SQLITE_LIMIT_LIKE_PATTERN_LENGTH)
        patterns: dict[str, set[str]] = defaultdict(set)
        queries = rule_queries(rules)
        normalized = (self.prepared or prepare_rules(queries)).normalized
        here = frozenset(known)
        bound_here: set[tuple[str, frozenset[str]]] = set()
        demands: dict[Any, set[str]] = defaultdict(set)
        bounds: dict[str, _Bound] = {}
        # Many statements look for the same literals, so they are merged once.
        wanted: set[tuple[str, tuple[str, ...]]] = set()
        for query in queries:
            text = normalized.get(query) or normalize_rule_sql(query)
            plan = _plan_for(text)
            if plan is None or plan.max_literal_bytes > like_limit:
                continue
            if plan.sql in self.plans:
                self._statements[query] = plan.sql
                continue
            # Binding is cheap and compiling the WHERE clause is not, so a plan
            # with nothing to bound it on this table never reaches SQLite.
            bound = _binding(plan, text_columns, bound_here)
            if bound is None:
                continue
            complete = bound.columns <= here
            if not complete and not bound.searched <= here:
                continue
            # A check that passed on another database stands for one here when
            # every column the statement names exists: it compiles the same.
            runnable = self._runnable_plan(plan, text, complete and plain_collations)
            if runnable is None:
                continue
            if runnable is not plan:
                bound = _binding(runnable, text_columns, bound_here)
                if bound is None or not bound.searched <= here:
                    continue
            plan = bound.plan
            self.plans[plan.sql] = plan
            self._statements[query] = plan.sql
            bounds[plan.sql] = bound
            wanted.update(bound.literals)
            if sources_by_shape and self.census and len(self.census) <= 128:
                demands[census_bounds(plan.sql)].update(bound.searched)
        for column, group in wanted:
            patterns[column].update(group)
        for stale in _BINDINGS.keys() - bound_here:
            # Thread workers share the memo; another may have dropped it.
            _BINDINGS.pop(stale, None)
        self.eligible_queries = len(self.plans)
        channel_literals: set[str] = set()
        if max_postings is None:
            max_postings = _posting_budget(self.total_rows)
        if automatic and len(self.plans) < AUTO_MIN_QUERIES:
            self.reason = "too few eligible queries for automatic filtering"
            self.plans.clear()
            return
        if (self._shared_automata and plain_collations and "channel" in text_columns
                and self.total_rows > 0 and self.census and sum(self.census.values()) == self.total_rows):
            channels = {pair[0] for pair, n in self.census.items() if n}
            if len(channels) == 1:
                only_channel = next(iter(channels))
                if isinstance(only_channel, str) and only_channel.isascii() and "\x00" not in only_channel:
                    self._constant_channel = only_channel.lower()
                    self._empty_bitmap = self.bitmap_factory()
                    channel_literals = patterns.pop("channel", channel_literals)
        # A bitmap per literal would allocate thousands of empty ones per
        # database. Only the scan creates postings, on the first hit.
        automata = {}
        column_counts: dict[str, int] = defaultdict(int)
        count = chars = 0
        for column, literals in sorted(patterns.items()):
            size = sum(map(len, literals))
            if chars + size > max_pattern_chars:
                self.skipped_columns[column] = "literal pattern budget exceeded"
                continue
            chars += size
            if self._shared_automata:
                automaton = _shared_automaton(column, literals, self._matcher_type)
            else:
                automaton = self.automaton_factory()
                for literal in literals:
                    automaton.add_word(literal, literal)
                automaton.make_automaton()
            automata[column] = automaton
            self.uncertain[column] = self.bitmap_factory()
        if self._shared_automata:
            for column in _AUTOMATA.keys() - automata.keys():
                # Thread workers share the memo; another may have dropped it.
                _AUTOMATA.pop(column, None)
        selected = tuple(automata)
        col_cache_bytes = max_cache_bytes // len(selected) if selected else 0
        scans: dict[str, _ColumnScan] = {}
        for column, automaton in automata.items():
            find = automaton.find if self._shared_automata and self._matcher_type is not None else None
            verify_hashes = column == "hashes" and self._shared_automata and find is None
            small_literals: tuple[tuple[str, bytes], ...] | None = None
            if self._shared_automata and not verify_hashes and len(patterns[column]) <= 8:
                small_literals = tuple(
                    (lit, lit.encode("utf-8", "surrogatepass"))
                    for lit in sorted(patterns[column])
                )
            scans[column] = _ColumnScan(
                _ValueMatches(automaton, col_cache_bytes, verify_hashes=verify_hashes, small_literals=small_literals,
                              find=find),
                self.uncertain[column], self.bitmap_factory,
            )
        def drop_column(column: str) -> None:
            nonlocal count
            self.skipped_columns[column] = "literal posting budget exceeded"
            del automata[column]
            del scans[column]
            del self.uncertain[column]
            count -= column_counts.pop(column)

        progress = self.progress
        index_values = self._index_values
        scanned = 0
        for scan_columns, pair in self._scan_groups(selected, sources_by_shape, demands):
            if not automata:
                break
            if not scan_columns:
                scanned += self.census[pair]
                if progress is not None:
                    progress(scanned, self.total_rows)
                continue
            ch_bms: tuple[Any, ...] = ()
            read_columns = scan_columns
            if pair and "channel" in scan_columns and "channel" in scans:
                read_columns = tuple(col for col in scan_columns if col != "channel")
                if isinstance(pair[0], str):
                    scan = scans["channel"]
                    matched = scan.cache.matches(pair[0])
                    scan.resolve(matched)
                    ch_bms = tuple(scan.postings[literal] for literal in matched)
            if read_columns:
                quoted = ', '.join('"' + known[col].replace('"', '""') + '"' for col in read_columns)
                query = f"SELECT row_id, {quoted} FROM logs"  # noqa: S608 -- quoted schema names
            else:
                query = "SELECT row_id FROM logs"
            if pair:
                query += " INDEXED BY idx_channel_eventid WHERE Channel IS ? AND EventID IS ?"
            group_start = scanned
            with closing(conn.execute(query, pair)) as cursor:
                while rows := cursor.fetchmany(256):
                    if is_shutdown_requested():
                        raise ValueError("prefilter interrupted")
                    scanned += len(rows)
                    if progress is not None:
                        progress(scanned, self.total_rows)
                    if read_columns:
                        # Transpose one bounded batch in C, then scan each column.
                        # This avoids a zip and automaton lookup for every cell,
                        # particularly useful for sparse and single-column rules.
                        column_values: Any = iter(zip(*rows, strict=True))
                        row_ids = next(column_values)
                    else:
                        row_ids = [row[0] for row in rows]
                        column_values = ()
                    if ch_bms:
                        for bm in ch_bms:
                            bm.update(row_ids)
                        added = len(row_ids) * len(ch_bms)
                        count += added
                        column_counts["channel"] += added
                        if count > max_postings:
                            drop_column("channel")
                            ch_bms = ()
                    for column, values in zip(read_columns, column_values, strict=True):
                        if column not in scans:
                            continue
                        added = index_values(scans[column], row_ids, values)
                        count += added
                        column_counts[column] += added
                        if count > max_postings:
                            drop_column(column)
                    if not automata:
                        break
            if pair and automata and scanned - group_start != self.census[pair]:
                raise ValueError("indexed group size differs from the event census")
        # Plans with no remaining necessary bound take the ordinary SQLite path.
        if self.skipped_columns:
            available = dict.fromkeys(self.uncertain, self.bitmap_factory())
            self.plans = {sql: plan for sql, plan in self.plans.items()
                          if _evaluate(plan.expression, {}, available,
                                       constant_channel=self._constant_channel,
                                       empty=self._empty_bitmap) is not None}
        if not self.plans:
            self.reason = next(iter(self.skipped_columns.values()), "no eligible queries")
            self.postings.clear()
            self.uncertain.clear()
        else:
            postings = self.postings
            for column, scan in scans.items():
                for literal, rows in scan.postings.items():
                    postings[(column, literal)] = rows
            # What some event holds, or may hold: a field over budget says
            # nothing of its literals, nor does a value that is not text.
            held = set(postings)
            for column, literals in patterns.items():
                if column not in self.uncertain or self.uncertain[column]:
                    held.update((column, literal) for literal in literals)
            only = self._constant_channel or ""
            held.update(("channel", literal) for literal in channel_literals if literal in only)
            settled = {sql for sql, bound in bounds.items()
                       if bound.necessary is not None and bound.necessary.isdisjoint(held)}
            self._settled = {query for query, sql in self._statements.items() if sql in settled}

    def _runnable_plan(self, plan: LiteralPlan, text: str, comparable: bool) -> LiteralPlan | None:
        """The plan SQLite will execute for this rule, or None if it cannot run.

        Broken rules must still take the ordinary repair/error path. A rule too
        deep to prepare is retried by the rule loop as ``rebalance_sql(text)``,
        so index that form: it is the SQL the loop will pass to rewrite().

        ``comparable`` says a check passed on another database, or on the table
        ``check_compiling`` makes, can stand for one here. A check that failed
        is always made again.
        """
        if comparable:
            if plan.compiles or plan.sql in _COMPILED_AS_IS:
                return plan
            if (compiled := _COMPILED.get(plan.sql)) is not None:
                return compiled
        runnable = plan
        try:
            self._explain(plan)
        except sqlite3.Error as exc:
            if "expression tree is too large" not in str(exc).lower():
                return None
            runnable = _plan_for(rebalance_sql(text))
            if runnable is None or runnable.sql == plan.sql:
                return None
            try:
                self._explain(runnable)
            except sqlite3.Error:
                return None
        if comparable:
            if runnable is plan:
                _COMPILED_AS_IS.add(plan.sql)
            else:
                _COMPILED[plan.sql] = runnable
        return runnable

    def _explain(self, plan):
        # execute() has already prepared the statement, which is where every
        # error is raised. Reading the opcode listing would cost one GIL
        # round trip per row, and parallel workers convoy on that.
        self.connection.execute(_compile_check(plan)).close()

    def _rows_within_bounds(self, sql):
        """Rows the statement's Channel/EventID bounds select, per the census.

        Asked only for a rule that has candidates, which most rules of a database do not.
        """
        rows = self._partition_rows.get(sql)
        if rows is None:
            admitted = None if self.census is None else admitted_pairs(sql, self.census)
            rows = self.total_rows if admitted is None else sum(self.census[pair] for pair in admitted)
            self._partition_rows[sql] = rows
        return rows

    def _projection_revision(self):
        # A callback can add a column with a default or shadow logs with a
        # temporary table. Neither DDL statement increments total_changes.
        conn = self.connection
        return (conn.total_changes, conn.execute("PRAGMA schema_version").fetchone()[0],
                conn.execute("PRAGMA temp.schema_version").fetchone()[0])

    def _projection(self, sql):
        """Only for the core's sparse result dictionaries, which already drop NULLs."""
        bounds = census_bounds(sql)
        if bounds is None or not is_per_row(sql) or self._projection_revision() != self._shape_version:
            return None
        if bounds not in self._projections:
            admitted = admitted_pairs(sql, self._source_fields)
            fields = set().union(*(self._source_fields[pair] for pair in admitted or ()))
            head = None
            if "row_id" in fields and len(fields) * 2 <= len(self._columns):
                # Schema order matters for output. Qualify names so SQLite
                # cannot interpret a missing quoted column as a string.
                names = ", ".join('logs."' + name.replace('"', '""') + '"'
                                  for folded, name in self._columns.items() if folded in fields)
                head = f"SELECT {names} FROM logs WHERE"  # noqa: S608 -- quoted names from the schema
            self._projections[bounds] = head
        return self._projections[bounds]

    def _candidates(self, plan: LiteralPlan) -> Any:
        return _evaluate(plan.expression, self.postings, self.uncertain,
                         constant_channel=self._constant_channel, empty=self._empty_bitmap)

    def settles(self, queries: Sequence[str]) -> bool:
        """Whether no event matches any of a rule's statements, for most rules where that is so.

        One set lookup, where ``excludes`` combines the rows of every literal.
        """
        if not self._settled.issuperset(queries):
            return False
        self.accelerated += len(queries)
        return True

    def excludes(self, queries: Sequence[str]) -> bool:
        """Whether the index alone settles that no event matches any of a rule's statements.

        Takes them as the rule has them. What was looked up is kept until the
        next rule, for ``rewrite_bound``.
        """
        self._read.clear()
        for query in queries:
            plan = self.plans.get(self._statements.get(query, ""))
            if plan is None:
                return False
            candidates = self._read[plan.sql] = self._candidates(plan)
            if candidates is None or candidates:
                return False
        self.accelerated += len(queries)
        return True

    def _rewrite_query(self, sql: str, *, project: bool, parameterized: bool) -> tuple[str, tuple[Any, ...]]:
        plan = self.plans.get(sql.strip().removesuffix(";").rstrip())
        if plan is None:
            return sql, ()
        candidates = self._read[plan.sql] if plan.sql in self._read else self._candidates(plan)
        if candidates is None:
            self.unbounded_bypasses += 1
            if parameterized and project and self._source_fields:
                head = self._projection(plan.sql)
                if head:
                    return head + plan.sql[plan.where_start:], ()
            return sql, ()
        if not candidates:
            # _runnable_plan compiled this WHERE clause, on this connection
            # or on one whose table had every column it names, and a plan
            # that failed there was never indexed, so compiling it again
            # would find no new error. No row holds what the rule needs
            # either way. Most rules have no candidates in most files:
            # compiling each one again would be most of the rule phase on
            # many small files.
            self.accelerated += 1
            return NO_ROWS, ()
        head = None
        if project and self._source_fields and len(candidates) >= 32:
            head = self._projection(plan.sql)
        if len(candidates) >= BROAD_FRACTION * self._rows_within_bounds(plan.sql):
            self.broad_bypasses += 1
            return (head + plan.sql[plan.where_start:] if head else sql), ()
        self.accelerated += 1
        head, body = head or plan.sql[:plan.where_start], plan.sql[plan.where_start:]
        if parameterized:
            if len(candidates) == 1:
                return f"{head} logs.row_id = ? AND ({body})", (next(iter(candidates)),)
            row_ids = dumps(list(candidates)).decode("ascii")
            return f"{head} logs.row_id IN (SELECT value FROM json_each(?)) AND ({body})", (row_ids,)  # noqa: S608 -- parameterized json_each
        # Row IDs are integers, so the JSON text needs no escaping. A literal keeps
        # rewrite() a plain statement; SQLite parses it once per execution.
        row_ids = dumps(list(candidates)).decode()
        return f"{head} logs.row_id IN (SELECT value FROM json_each('{row_ids}')) AND ({body})", ()  # noqa: S608 -- integers serialised by msgspec

    def rewrite(self, sql, *, project=False):
        return self._rewrite_query(sql, project=project, parameterized=False)[0]

    def rewrite_bound(self, sql, *, project=False) -> tuple[str, tuple[Any, ...]]:
        return self._rewrite_query(sql, project=project, parameterized=True)

    def stats(self):
        return {
            "eligible_queries": self.eligible_queries, "indexed_queries": len(self.plans),
            "applied_queries": self.accelerated, "broad_bypasses": self.broad_bypasses,
            "unbounded_bypasses": self.unbounded_bypasses, "reason": self.reason,
            "skipped_columns": dict(self.skipped_columns),
            "postings": sum(map(len, self.postings.values())) + sum(map(len, self.uncertain.values())),
        }

    def close(self):
        """Release the index, which then bounds and settles nothing."""
        self._source_fields.clear()
        self._projections.clear()
        self._constant_channel = None
        self._empty_bitmap = None
        self._settled.clear()
        self._read.clear()
        self._statements.clear()
        self.plans.clear()
        self.postings.clear()
        self.uncertain.clear()
