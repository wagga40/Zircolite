"""Quote-aware reading and repair of rule SQL.

Rule SQL arrives from ``pysigma-backend-sqlite`` and has to be inspected before
it can be trusted: which columns does it name, which eventIDs can it actually
match, and is its OR chain too deep for SQLite to parse? All three questions
need the same thing -- a scan that knows where string literals and quoted
identifiers begin and end.

A plain regex does not. It reads ``'%user=bob%'`` inside a CommandLine pattern
as a column named ``user``, and it cannot see ```event.code``` at all, because
the backend backtick-quotes every field name that is not ``^[a-zA-Z0-9_]*$`` --
which is every ECS and Winlogbeat name. Both mistakes are silent, and both end
in a rule that matches nothing while reporting no error.

Since they all want the same scan, they share one. ``scan_query`` lexes a
statement once, answers every question from that single token list and memoises
the answers; the public readers below are folds over it. Lexing is the dominant
cost of reading a ruleset -- roughly 100 ms per megabyte of SQL, against a
merged ruleset that carries several -- and per-file and parallel modes ask the
same questions of the same statements once per input file.
"""

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

# Opening delimiter -> its closer. Only ``'`` introduces a string literal; the
# rest quote identifiers, which is why they are told apart below.
_CLOSERS = {"'": "'", '"': '"', "`": "`", "[": "]"}

# Below this, the chain cannot be what breached the depth limit, and wrapping
# it in parentheses would only make the SQL harder to read in --debug output.
_MIN_OR_TERMS = 8

_TAIL_KEYWORDS = ("GROUP", "ORDER", "LIMIT", "HAVING", "WINDOW")
_COMPOUND_KEYWORDS = ("UNION", "INTERSECT", "EXCEPT")

# Words that put a column name on their left rather than being one themselves.
_COMPARISON_WORDS = frozenset({"LIKE", "IN", "BETWEEN", "IS", "GLOB", "MATCH", "REGEXP"})

# Single characters that begin a comparison operator. Two-character operators
# such as ``!=`` and ``<>`` arrive as two punctuation tokens; adding the same
# name to a set twice is harmless, so they need no special case.
_COMPARISON_PUNCT = frozenset("=<>!")

SQL_RESERVED_WORDS = frozenset({
    "select", "from", "where", "and", "or", "not", "in", "is", "null",
    "like", "between", "exists", "case", "when", "then", "else", "end",
    "as", "on", "join", "inner", "outer", "left", "right", "full",
    "order", "by", "group", "having", "limit", "offset", "asc", "desc",
    "distinct", "all", "union", "intersect", "except", "escape",
    "true", "false",
})


class _Unsupported(Exception):
    """The statement has a shape this module does not model."""


def _scan_closer(sql: str, i: int, closer: str) -> int:
    """Index just past the quoted run opened at ``i`` whose closer is ``closer``."""
    j = i + 1
    n = len(sql)
    if closer == "]":
        end = sql.find("]", j)
        if end < 0:
            raise _Unsupported("unterminated quoted run")
        return end + 1
    while j < n:
        end = sql.find(closer, j)
        if end < 0:
            raise _Unsupported("unterminated quoted run")
        # '' and "" and `` are escaped quotes; [] has no doubling rule
        if end + 1 < n and sql[end + 1] == closer:
            j = end + 2
            continue
        return end + 1
    raise _Unsupported("unterminated quoted run")


def _closing_quote(sql: str, i: int) -> int | None:
    """Index just past the quoted run starting at ``i``, or None if none starts there."""
    closer = _CLOSERS.get(sql[i])
    if closer is None:
        return None
    return _scan_closer(sql, i, closer)


def _quoted_span(sql: str, i: int) -> int | None:
    """``_closing_quote``, but refusing comments.

    The rewriter appends parentheses; one landing after a ``--`` would be
    swallowed by it, so a statement carrying comments is left alone entirely.
    """
    if sql[i] not in _CLOSERS and (sql.startswith("--", i) or sql.startswith("/*", i)):
        raise _Unsupported("comment")
    return _closing_quote(sql, i)


def _is_word(sql: str, i: int, word: str) -> bool:
    """True when ``word`` sits at ``i`` as a whole token, case-insensitively."""
    if sql[i : i + len(word)].upper() != word:
        return False
    before = sql[i - 1] if i else " "
    after = sql[i + len(word)] if i + len(word) < len(sql) else " "
    return not (before.isalnum() or before == "_") and not (
        after.isalnum() or after == "_"
    )


def _unquote(text: str) -> str:
    """Strip an identifier's quotes, undoubling any escaped closer inside."""
    closer = _CLOSERS[text[0]]
    inner = text[1:-1]
    return inner if closer == "]" else inner.replace(closer * 2, closer)


TokenSpan = tuple[str, int, int]
Tokenizer = Callable[[str], Iterable[TokenSpan]]


def iter_tokens(sql: str) -> Iterator[TokenSpan]:
    """Yield ``(kind, start, end)`` across ``sql``.

    ``kind`` is ``literal`` for ``'...'``, ``identifier`` for a quoted name,
    ``word`` for a bare name or keyword, ``number`` for a numeric literal,
    ``comment`` for either comment form, and ``punct`` for a single character of
    anything else. Quoted runs are never split, so nothing inside a string
    literal can be mistaken for a name.
    """
    i, n = 0, len(sql)
    closers = _CLOSERS
    while i < n:
        char = sql[i]
        if char == " " or char == "\t" or char == "\n" or char == "\r":
            yield ("punct", i, i + 1)
            i += 1
            continue
        closer = closers.get(char)
        if closer is not None:
            quoted_end = _scan_closer(sql, i, closer)
            yield ("literal" if char == "'" else "identifier", i, quoted_end)
            i = quoted_end
            continue
        if char == "-" and i + 1 < n and sql[i + 1] == "-":
            end = sql.find("\n", i)
            end = n if end < 0 else end
            yield ("comment", i, end)
            i = end
            continue
        if char == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            end = n if end < 0 else end + 2
            yield ("comment", i, end)
            i = end
            continue
        if char.isalpha() or char == "_":
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "_"):
                j += 1
            yield ("word", i, j)
            i = j
            continue
        if char.isdigit():
            j = i + 1
            while j < n and (sql[j].isdigit() or sql[j] == "."):
                j += 1
            # 1e999, the backend's bound on finite numbers, is one number:
            # split, its "e999" would read as a name.
            if j < n and sql[j] in "eE":
                k = j + 1 + (j + 1 < n and sql[j + 1] in "+-")
                if k < n and sql[k].isdigit():
                    j = k + 1
                    while j < n and sql[j].isdigit():
                        j += 1
            yield ("number", i, j)
            i = j
            continue
        yield ("punct", i, i + 1)
        i += 1


@lru_cache(maxsize=1024)
def quote_sql_identifiers(sql: str) -> str:
    """Prevent SQLite from interpreting missing double-quoted names as strings.

    Also works on Python 3.11, which cannot disable DQS via setconfig.
    String literals and comments are preserved byte for byte.
    """
    try:
        return _apply_edits(sql, _identifier_edits(sql, iter_tokens(sql)))
    except _Unsupported:
        return sql


def _identifier_edits(sql: str, tokens: Iterable[tuple[str, int, int]]) -> list[tuple[int, int, int, str]]:
    return [(start, 2, end, "`" + _unquote(sql[start:end]).replace("`", "``") + "`")
            for kind, start, end in tokens if kind == "identifier" and sql[start] == '"']


# A NOT opens an operand only where an operand can start. Anywhere else it is
# part of NOT LIKE, NOT IN, IS NOT NULL and the like, which compare rather than
# negate a condition.
_PREFIX_NOT_AFTER = frozenset({"WHERE", "AND", "OR", "NOT"})
_STOPS_OPERAND = frozenset({"AND", "OR", *_TAIL_KEYWORDS})


def _negation_edits(sql: str, tokens: list[tuple[str, int, int]]) -> list[tuple[int, int, int, str]]:
    """Edits wrapping every prefix NOT's operand in ``COALESCE((...), 0)``.

    NOT binds tighter than AND and OR and looser than every comparison, so its
    operand runs to the next AND/OR, closing parenthesis or tail clause at its
    own depth. A BETWEEN or CASE there carries an AND of its own, which would
    end the operand too early; that NOT is left as written.
    """
    edits: list[tuple[int, int, int, str]] = []
    for i, (kind, start, end) in enumerate(tokens):
        if kind != "word" or sql[start:end].upper() != "NOT" or i + 1 == len(tokens):
            continue
        if i:
            before_kind, before_start, before_end = tokens[i - 1]
            before = sql[before_start:before_end]
            if not ((before_kind == "word" and before.upper() in _PREFIX_NOT_AFTER)
                    or (before_kind == "punct" and before == "(")):
                continue
        after_kind, after_start, after_end = tokens[i + 1]
        if after_kind == "word" and sql[after_start:after_end].upper() == "COALESCE":
            continue
        depth, j, last = 0, i + 1, i
        while j < len(tokens):
            kind_j, start_j, end_j = tokens[j]
            text = sql[start_j:end_j]
            if kind_j == "punct" and text == "(":
                depth += 1
            elif kind_j == "punct" and text == ")":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and kind_j == "punct" and text == ";":
                break
            elif depth == 0 and kind_j == "word":
                word = text.upper()
                if word in _STOPS_OPERAND:
                    break
                if word in ("BETWEEN", "CASE"):
                    last = i
                    break
            last = j
            j += 1
        if last == i or depth:
            continue
        first_start = tokens[i + 1][1]
        last_end = tokens[last][2]
        group = sql[first_start] == "(" and _closes_at(sql, tokens, i + 1) == last
        edits.append((first_start, 1, first_start, "COALESCE(" if group else "COALESCE(("))
        edits.append((last_end, 0, last_end, ", 0)" if group else "), 0)"))
    return edits


def _closes_at(sql: str, tokens: list[tuple[str, int, int]], opening: int) -> int:
    """Index of the token closing the parenthesis at ``opening``."""
    depth = 0
    for j in range(opening, len(tokens)):
        if tokens[j][0] == "punct":
            char = sql[tokens[j][1]]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    return j
    return -1


def _apply_edits(sql: str, edits: list[tuple[int, int, int, str]]) -> str:
    """Apply ``(start, order, end, text)`` edits: ``text`` replaces ``sql[start:end]``.

    Insertions (start == end) sharing a position go in ``order``: a closing
    wrapper before an opening one, both before a replaced token starting there.
    """
    if not edits:
        return sql
    parts: list[str] = []
    previous = 0
    for start, _, end, text in sorted(edits):
        parts.extend((sql[previous:start], text))
        previous = end
    parts.append(sql[previous:])
    return "".join(parts)


def _significant(sql: str, tokens: Iterable[tuple[str, int, int]]) -> list[tuple[str, int, int]]:
    return [(kind, start, end) for kind, start, end in tokens
            if kind != "comment" and not (kind == "punct" and sql[start:end].isspace())]


def null_safe_negation(sql: str) -> str:
    """Make every negated condition read a missing field as a non-match.

    Sigma reads a condition on a field the event does not carry as false, so
    ``selection and not filter`` holds when the filter names such a field.
    SQLite evaluates the comparison to NULL instead, and ``NOT NULL`` is NULL,
    so the row was dropped: Sysmon network events have no CommandLine, and a
    network rule whose filters mention one matched nothing. Each negated
    operand becomes ``COALESCE((operand), 0)``, turning that NULL back into the
    false Sigma means. Nested negations are rewritten too, so what reaches a
    COALESCE is AND/OR over comparisons, and reading its NULL as false is
    exactly Sigma's answer.
    """
    try:
        tokens = _significant(sql, iter_tokens(sql))
    except _Unsupported:
        return sql
    return _apply_edits(sql, _negation_edits(sql, tokens))


# Keyed by statement text like _SCANS below, and unbounded for the same reason:
# a ruleset holds thousands of statements, and an LRU smaller than that would
# normalise each of them again on every pass.
_NORMALIZED: dict[str, str] = {}


def normalize_rule_sql(sql: str, *, tokenize: Tokenizer | None = None) -> str:
    """The text a rule statement is run, planned and repaired as.

    Double-quoted names become backtick-quoted (see ``quote_sql_identifiers``)
    and negation becomes null-safe (see ``null_safe_negation``), from one lex.
    """
    cached = _NORMALIZED.get(sql)
    if cached is None:
        try:
            read_tokens = tokenize or iter_tokens
            tokens = _significant(sql, read_tokens(sql))
        except _Unsupported:
            cached = sql
        else:
            cached = _apply_edits(sql, _negation_edits(sql, tokens) + _identifier_edits(sql, tokens))
        _NORMALIZED[sql] = cached
    return cached


def _typed_tokens(sql: str, tokenize: Tokenizer | None = None) -> list[tuple[str, str]]:
    """``iter_tokens`` as ``(kind, text)``, ready for the readers below.

    Identifiers arrive unquoted, and whitespace and comments are dropped: both
    readers work on adjacency, so a space between ``NOT`` and ``(`` must not
    look like a token.
    """
    out: list[tuple[str, str]] = []
    read_tokens = tokenize or iter_tokens
    for kind, start, end in read_tokens(sql):
        if kind == "comment":
            continue
        text = sql[start:end]
        if kind == "punct" and text.isspace():
            continue
        out.append(("name", _unquote(text)) if kind == "identifier" else (kind, text))
    return out


@lru_cache(maxsize=128)
def census_collations_supported(schema: str) -> bool:
    """Whether Python's census bounds safely overestimate this table's equality.

    Imported tables may use RTRIM or application collations. Their equality
    cannot be inferred by folding case, so let SQLite evaluate every rule.
    """
    try:
        tokens = _typed_tokens(schema)
    except _Unsupported:
        return False
    return all(
        _peek(tokens, i + 1)[1].upper() in ("BINARY", "NOCASE")
        for i in range(len(tokens)) if _peek_word(tokens, i) == "COLLATE"
    )


def _peek(tokens: list[tuple[str, str]], pos: int) -> tuple[str, str]:
    return tokens[pos] if pos < len(tokens) else ("end", "")


def _peek_word(tokens: list[tuple[str, str]], pos: int) -> str:
    kind, text = _peek(tokens, pos)
    return text.upper() if kind == "word" else ""


def _regex_patterns(tokens: list[tuple[str, str]]) -> tuple[str, ...]:
    """The patterns ``tokens`` hands to REGEXP, stripped of their SQL quoting."""
    patterns: list[str] = []
    for i, (kind, text) in enumerate(tokens):
        if kind == "word" and text.upper() == "REGEXP":
            kind_, text_ = _peek(tokens, i + 1)
            if kind_ == "literal":
                patterns.append(text_[1:-1].replace("''", "'"))
    return tuple(patterns)


def regex_literals(sql: str) -> list[str]:
    """The patterns ``sql`` hands to REGEXP, stripped of their SQL quoting.

    A pattern Python cannot compile has to be reported before the rule runs.
    Left to the UDF, it raises once per row and is swallowed once per row, and
    the rule ends up indistinguishable from one that simply matched nothing.
    """
    return list(scan_query(sql).regex_patterns)


_EMPTY = ("literal", "''")


def empty_value_columns(sql: str) -> frozenset[str]:
    """The columns whose test a configured "" in ``useless`` defeats.

    With empty strings dropped at ingestion, ``col = ''`` and an IN list
    holding ``''`` can never be true, and ``col IS NOT NULL`` (Sigma's
    ``exists``) misses a field that is present but empty.
    """
    if "''" not in sql and "NULL" not in sql.upper():
        return frozenset()
    try:
        tokens = _typed_tokens(sql)
    except _Unsupported:
        return frozenset()
    found: set[str] = set()
    for i, (kind, text) in enumerate(tokens):
        if kind not in ("word", "name"):
            continue
        if (_peek(tokens, i + 1) == ("punct", "=") and _peek(tokens, i + 2) == _EMPTY) or (
            [_peek_word(tokens, i + n) for n in (1, 2, 3)] == ["IS", "NOT", "NULL"]
        ):
            found.add(text.lower())
        elif _peek_word(tokens, i + 1) == "IN" and _peek(tokens, i + 2) == ("punct", "("):
            end = next(
                (j for j in range(i + 3, len(tokens)) if tokens[j] == ("punct", ")")),
                len(tokens),
            )
            if _EMPTY in tokens[i + 3:end]:
                found.add(text.lower())
    return frozenset(found)


def _column_names(tokens: list[tuple[str, str]]) -> frozenset[str]:
    """Column names ``tokens`` compares against, minus SQL keywords and aliases.

    A name bound by ``AS`` belongs to the statement, not to logs:
    ``HAVING event_count >= 3`` compares the aggregate ``COUNT(*) AS
    event_count``. Widening the table with it adds a NULL column that the
    correlation subquery's ``SELECT *`` then exposes, shadowing the aggregate,
    so the rule returns nothing and records no error -- and so does every later
    rule using the same alias. SQLite names are case-insensitive, and so is the
    comparison.

    A name followed by ``(`` calls a function: ``x = CAST(x AS NUMERIC)`` and
    ``instr(x, char(0)) = 0`` compare no column called CAST or char. The
    arguments are still read, and the last name before a comparison still
    counts, so ``lower(Image) = 'a'`` keeps pointing at Image.
    """
    names: set[str] = set()
    aliases: set[str] = set()
    previous: str | None = None
    expect_operand = False
    after_as = False
    for i, (kind, text) in enumerate(tokens):
        if after_as and (
            kind == "name" or (kind == "word" and text.lower() not in SQL_RESERVED_WORDS)
        ):
            aliases.add(text.lower())
        after_as = kind == "word" and text.upper() == "AS"
        calls = tokens[i + 1:i + 2] == [("punct", "(")]
        if kind == "name" and calls:
            continue
        if kind == "name":
            if expect_operand:
                names.add(text)
                expect_operand = False
            previous = text
        elif kind == "word":
            upper = text.upper()
            if upper in _COMPARISON_WORDS:
                if previous is not None:
                    names.add(previous)
                expect_operand = True
            elif upper == "NOT":
                # Keeps ``x NOT LIKE y`` and ``x IS NOT NULL`` pointing at x
                continue
            elif text.lower() in SQL_RESERVED_WORDS:
                previous = None
                expect_operand = False
            elif calls:
                continue
            else:
                if expect_operand:
                    names.add(text)
                    expect_operand = False
                previous = text
        elif kind == "punct" and text in _COMPARISON_PUNCT:
            if previous is not None:
                names.add(previous)
            expect_operand = True
        else:
            expect_operand = False
    return frozenset(name for name in names if name.lower() not in aliases)


def column_refs(sql: str) -> set[str]:
    """Column names ``sql`` compares against, minus SQL keywords.

    Quoted names count -- ```event.code``` is a column, and the backend quotes
    every field name carrying a dot, ``@``, bracket or space. Text inside a
    string literal never does: ``CommandLine LIKE '%user=bob%'`` names one
    column, not two.

    Both sides of a comparison count. Sigma's ``|fieldref`` compares two fields,
    and a right-hand name the caller never hears about is one it cannot widen
    the table for -- leaving the query to keep failing on ``no such column``.
    Only a bare identifier qualifies: literals and numbers are values.
    """
    return set(scan_query(sql).columns)


# ---------------------------------------------------------------------------
# Which values of a field can a rule actually match?
#
# ``None`` means unbounded: any value might match, so the caller must not narrow
# anything. That is the answer whenever the SQL does not constrain the field,
# constrains it under a NOT (where the listed values are the ones the rule
# *excludes*), or has a shape this cannot read. Every uncertainty fails open,
# because a wrong bound drops events at ingest and the rule then finds nothing
# while looking perfectly healthy.
#
# The algebra is the same whichever field is being read: AND intersects (an
# unconstrained side narrows nothing), OR unions (one free branch frees the
# whole disjunction), and NOT surrenders.
# ---------------------------------------------------------------------------

_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _as_int(kind: str, text: str) -> int | None:
    """The integer a value token denotes, or None if it denotes none."""
    if kind == "number":
        raw = text
    elif kind == "literal":
        raw = text[1:-1]
    else:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _as_text(kind: str, text: str) -> str | None:
    """The string a value token denotes, or None if it denotes none."""
    if kind == "literal":
        return text[1:-1].replace("''", "'")
    return text if kind == "number" else None


def _paren_matches(tokens: list[tuple[str, str]]) -> list[int]:
    """For each opening ``(`` token index, the index of its matching ``)``, else -1."""
    matches = [-1] * len(tokens)
    stack: list[int] = []
    for i, token in enumerate(tokens):
        if token == ("punct", "("):
            stack.append(i)
        elif token == ("punct", ")") and stack:
            matches[stack.pop()] = i
    return matches


class _FieldReader:
    """Reads the values one field is pinned to across a WHERE clause."""

    def __init__(self, field: str, coerce):
        self.field = field.lower()
        self.coerce = coerce
        self._close_pos: list[int] | None = None
        self._uppers: list[str] | None = None

    def read(
        self,
        tokens: list[tuple[str, str]],
        start: int,
        close_pos: list[int] | None = None,
        uppers: list[str] | None = None,
    ) -> set | None:
        self._close_pos = _paren_matches(tokens) if close_pos is None else close_pos
        self._uppers = (
            [text.upper() if kind == "word" else "" for kind, text in tokens]
            if uppers is None
            else uppers
        )
        value, end = self._or(tokens, start)
        return value if end == len(tokens) else None

    def _word_at(self, pos: int) -> str:
        uppers = self._uppers
        return uppers[pos] if uppers is not None and pos < len(uppers) else ""

    def _atom_values(self, tokens: list[tuple[str, str]], start: int, stop: int) -> set | None:
        # Only complete, direct comparisons prove a bound. Searching inside
        # arbitrary expressions mistook EventID=1+1 for EventID=1, for example.
        length = stop - start
        if length == 0:
            return None
        kind, name = tokens[start]
        if kind not in ("word", "name") or name.lower() != self.field:
            return None
        if length == 5 and self._word_at(start + 3) == "COLLATE" and self._word_at(start + 4) == "NOCASE":
            # Every logs column is declared NOCASE, so a ruleset that spells the
            # collation out compares exactly as the bare equality does. Any other
            # collation changes what matches, and stays unread.
            stop = start + 3
            length = 3
        if length == 3 and tokens[start + 1] == ("punct", "="):
            value = self.coerce(*tokens[start + 2])
            return None if value is None else {value}
        if (length >= 5 and self._word_at(start + 1) == "IN"
                and tokens[start + 2] == ("punct", "(") and tokens[stop - 1] == ("punct", ")")):
            values = set()
            inner_len = length - 4
            for i in range(inner_len):
                token = tokens[start + 3 + i]
                if i % 2:
                    if token != ("punct", ","):
                        return None
                else:
                    value = self.coerce(*token)
                    if value is None:
                        return None
                    values.add(value)
            if inner_len % 2:
                return values or None
        return None

    def _atom(self, tokens: list[tuple[str, str]], pos: int) -> tuple[set | None, int]:
        """Consume one comparison, up to the next connective at this depth.

        ``x BETWEEN a AND b`` is cut at its AND, leaving two atoms that each pin
        down nothing. The answer is then None, which is the safe one.

        ``CASE ... END`` nests like a parenthesis: the ANDs and ORs of its WHEN
        clauses belong to the expression, so the whole CASE stays in one atom
        and nothing inside it is read as a bound.
        """
        start, depth = pos, 0
        n = len(tokens)
        uppers = self._uppers
        while pos < n:
            kind, text = tokens[pos]
            if kind == "punct":
                if text == "(":
                    depth += 1
                elif text == ")":
                    if depth == 0:
                        break
                    depth -= 1
            elif kind == "word":
                upper = uppers[pos] if uppers is not None else text.upper()
                if upper == "CASE":
                    depth += 1
                elif upper == "END" and depth:
                    depth -= 1
                elif depth == 0 and (upper == "AND" or upper == "OR"):
                    break
            pos += 1
        return self._atom_values(tokens, start, pos), pos

    def _operand_group(self, tokens: list[tuple[str, str]], pos: int) -> bool:
        """Whether the group opening at ``pos`` is an operand rather than a condition.

        ``(1 + (CAST(...) - 1) / 7)=5``, the backend's ISO-week test, and
        ``(CASE ... END) >= 3``, its numeric comparison, are compared after
        they close; a condition group is followed by a connective or nothing.
        """
        close_pos = self._close_pos
        if close_pos is not None:
            close_idx = close_pos[pos]
            if close_idx < 0:
                return False
            after_idx = close_idx + 1
            after = tokens[after_idx] if after_idx < len(tokens) else ("end", "")
            return not (after in (("end", ""), ("punct", ")"))
                        or self._word_at(after_idx) in ("AND", "OR"))
        depth = 0
        for i in range(pos, len(tokens)):
            if tokens[i] == ("punct", "("):
                depth += 1
            elif tokens[i] == ("punct", ")"):
                depth -= 1
                if depth == 0:
                    after = _peek(tokens, i + 1)
                    return not (after in (("end", ""), ("punct", ")"))
                                or _peek_word(tokens, i + 1) in ("AND", "OR"))
        return False

    def _primary(
        self, tokens: list[tuple[str, str]], pos: int
    ) -> tuple[set | None, int]:
        if pos < len(tokens) and tokens[pos] == ("punct", "("):
            if self._operand_group(tokens, pos):
                return self._atom(tokens, pos)
            value, pos = self._or(tokens, pos + 1)
            if pos >= len(tokens) or tokens[pos] != ("punct", ")"):
                raise _Unsupported("unbalanced parentheses")
            return value, pos + 1
        return self._atom(tokens, pos)

    def _not(self, tokens: list[tuple[str, str]], pos: int) -> tuple[set | None, int]:
        if self._word_at(pos) == "NOT":
            # The values under a NOT are the ones the rule refuses. Reading them
            # as the ones it wants inverts the rule; see EventFilter in rules.py.
            _, pos = self._not(tokens, pos + 1)
            return None, pos
        return self._primary(tokens, pos)

    def _and(self, tokens: list[tuple[str, str]], pos: int) -> tuple[set | None, int]:
        value, pos = self._not(tokens, pos)
        while self._word_at(pos) == "AND":
            right, pos = self._not(tokens, pos + 1)
            if value is None:
                value = right
            elif right is not None:
                if self.field == "channel":
                    # SQLite NOCASE folds ASCII only. Keep the original literal
                    # spelling while comparing bounds with the column's collation.
                    folded = {item.translate(_ASCII_LOWER) for item in right}
                    value = {item for item in value if item.translate(_ASCII_LOWER) in folded}
                else:
                    value &= right
        return value, pos

    def _or(self, tokens: list[tuple[str, str]], pos: int) -> tuple[set | None, int]:
        value, pos = self._and(tokens, pos)
        while self._word_at(pos) == "OR":
            right, pos = self._and(tokens, pos + 1)
            value = None if value is None or right is None else value | right
        return value, pos


@dataclass(frozen=True, slots=True)
class QueryScan:
    """Everything one statement can be asked about, read in a single pass.

    ``channels`` and ``eventids`` follow the convention above: ``None`` is
    unbounded, and an empty frozenset is the rarer "provably matches nothing".
    """

    channels: frozenset[str] | None
    eventids: frozenset[int] | None
    columns: frozenset[str]
    regex_patterns: tuple[str, ...]
    # Only a direct SELECT * can be skipped solely because its input is empty.
    # An aggregate projection can still emit one row, including COUNT(*) = 0.
    row_preserving: bool = False
    # Each row is selected on its own merits (see ``is_per_row``).
    per_row: bool = False


_UNSCANNABLE = QueryScan(None, None, frozenset(), ())

# Keyed by the statement text, which is what every fact here is a pure function
# of -- no schema, no database, no config, no file. Nothing can invalidate an
# entry, so per-file and parallel modes reuse one warm cache for the whole run
# instead of re-lexing the ruleset once per input file. Values are immutable, so
# two threads racing on the same statement can only write equal answers; that is
# why this is a plain dict and not a lock-taking ``lru_cache``.
_SCANS: dict[str, QueryScan] = {}


def scan_query(sql: str, *, tokenize: Tokenizer | None = None) -> QueryScan:
    """Read ``sql`` once, answering every question this module supports."""
    cached = _SCANS.get(sql)
    if cached is not None:
        return cached

    try:
        tokens = _typed_tokens(sql, tokenize)
    except _Unsupported:
        # Unscannable SQL cannot be repaired here, and will fail loudly when run.
        _SCANS[sql] = _UNSCANNABLE
        return _UNSCANNABLE

    upper_words = [text.upper() if kind == "word" else "" for kind, text in tokens]
    words = [word for word in upper_words if word]
    where = next(
        (i + 1 for i, word in enumerate(upper_words) if word == "WHERE"),
        None,
    )

    predicate: list[tuple[str, str]] | None = None
    predicate_uppers: list[str] | None = None
    close_pos: list[int] | None = None
    if where is not None and not any(
        word in words for word in (*_COMPOUND_KEYWORDS, "WITH", "JOIN", "BETWEEN")
    ):
        # GROUP/ORDER/etc. do not constrain the input. Stop at the first tail
        # clause; require the boolean reader to consume the entire predicate.
        end = next(
            (i for i in range(where, len(tokens)) if upper_words[i] in _TAIL_KEYWORDS),
            len(tokens),
        )
        select_count = words.count("SELECT")
        valid_shape = True
        if select_count == 2:
            # Recognize only the backend's single-input aggregation wrapper:
            # SELECT ... FROM (SELECT ... FROM logs WHERE ...) AS name GROUP ...
            # Arbitrary subqueries can negate or otherwise change the meaning
            # of their inner predicate and must remain unbounded.
            froms = [i for i, word in enumerate(upper_words) if word == "FROM"]
            if (len(froms) != 2 or words.count("WHERE") != 1
                    or _peek(tokens, froms[0] + 1) != ("punct", "(")
                    or (froms[0] + 2 >= len(upper_words) or upper_words[froms[0] + 2] != "SELECT")
                    or _peek(tokens, froms[1] + 1)[1].lower() != "logs"
                    or froms[1] + 3 != where):
                valid_shape = False
            else:
                depth = 0
                closing = None
                for i in range(where, end):
                    if tokens[i] == ("punct", "("):
                        depth += 1
                    elif tokens[i] == ("punct", ")"):
                        if depth == 0:
                            closing = i
                            break
                        depth -= 1
                if closing is None:
                    valid_shape = False
                else:
                    alias = tokens[closing + 1:end]
                    alias_offset = closing + 1
                    if alias and alias[-1] == ("punct", ";"):
                        alias = alias[:-1]
                    if alias and alias_offset < len(upper_words) and upper_words[alias_offset] == "AS":
                        alias = alias[1:]
                    if len(alias) > 1 or (alias and alias[0][0] not in ("word", "name")):
                        valid_shape = False
                    else:
                        end = closing
        elif select_count != 1:
            valid_shape = False
        if valid_shape:
            predicate = tokens[where:end]
            predicate_uppers = upper_words[where:end]
            if predicate and predicate[-1] == ("punct", ";"):
                predicate = predicate[:-1]
                predicate_uppers = predicate_uppers[:-1]
            close_pos = _paren_matches(predicate)

    def bounds(reader: _FieldReader) -> frozenset | None:
        # One try per reader on purpose: they recurse identically, so a shared
        # one would let the channel reader's blow-up decide the eventID answer.
        if predicate is None:
            return None
        try:
            value = reader.read(predicate, 0, close_pos, predicate_uppers)
        except (_Unsupported, RecursionError):
            return None
        return None if value is None else frozenset(value)

    row_preserving = (
        len(upper_words) > 4
        and upper_words[0] == "SELECT"
        and tokens[1] == ("punct", "*")
        and upper_words[2] == "FROM"
        and tokens[3][1].lower() == "logs"
        and upper_words[4] == "WHERE"
    )
    scan = QueryScan(
        channels=bounds(_FieldReader("channel", _as_text)),
        eventids=bounds(_FieldReader("eventid", _as_int)),
        columns=_column_names(tokens),
        regex_patterns=_regex_patterns(tokens),
        row_preserving=row_preserving,
        per_row=row_preserving and words.count("SELECT") == 1 and _CROSS_ROW_WORDS.isdisjoint(words),
    )
    _SCANS[sql] = scan
    return scan


def clear_scan_cache() -> None:
    """Drop every memoised scan and normalisation. For tests and long-lived library callers."""
    _SCANS.clear()
    _NORMALIZED.clear()
    _CENSUS_BOUNDS.clear()


def _constraints(queries: list[str], field: str) -> set | None:
    """Union of one field's bounds across a rule's statements, or None.

    A rule matches when any one of its statements does, so a single unbounded
    statement leaves the whole rule unbounded.
    """
    total: set = set()
    for query in queries:
        if not isinstance(query, str):
            return None
        value = getattr(scan_query(query), field)
        if value is None:
            return None
        total |= value
    return total or None


def admitted_pairs(sql: str, pairs: Iterable[tuple]) -> list[tuple] | None:
    """The ``(channel, eventid)`` pairs ``sql``'s bounds admit, or None if unbounded.

    Channels in ``pairs`` must already be lower-cased: the Channel column is
    NOCASE, so the bounds are folded the same way before comparing.
    """
    scan = scan_query(sql)
    if scan.channels is None and scan.eventids is None:
        return None
    channels = None if scan.channels is None else {channel.lower() for channel in scan.channels}
    eventids = scan.eventids
    return [pair for pair in pairs
            if (channels is None or pair[0] in channels) and (eventids is None or pair[1] in eventids)]


# Keyed by statement text like _SCANS. Per-file runs ask for every rule on
# every file, so the folded form is kept rather than rebuilt each time.
_CENSUS_BOUNDS: dict[str, tuple[frozenset | None, frozenset | None] | None] = {}


def census_bounds(sql: str) -> tuple[frozenset | None, frozenset | None] | None:
    """``sql``'s ``(channels, eventids)`` bounds, channels lower-cased, for ``CensusIndex``.

    None when the statement must run whatever the census holds: it is not a
    plain row-preserving SELECT, or neither field bounds it.
    """
    try:
        return _CENSUS_BOUNDS[sql]
    except KeyError:
        pass
    scan = scan_query(sql)
    bounds = None
    if scan.row_preserving and (scan.channels is not None or scan.eventids is not None):
        bounds = (None if scan.channels is None else frozenset(channel.lower() for channel in scan.channels),
                  scan.eventids)
    _CENSUS_BOUNDS[sql] = bounds
    return bounds


# Words that make a statement's answer depend on rows other than the one tested.
_CROSS_ROW_WORDS = frozenset({"GROUP", "HAVING", "LIMIT", "OFFSET", "DISTINCT", "OVER", "WINDOW",
                              "ORDER", "WITH", "JOIN", "UNION", "INTERSECT", "EXCEPT"})


def is_per_row(sql: str) -> bool:
    """Whether ``sql`` selects rows each on its own merits, whatever else the table holds.

    A plain ``SELECT * FROM logs WHERE ...`` qualifies; anything grouping,
    limiting, ordering or reading the table again does not, nor does SQL the
    lexer cannot read. Split the table in two and a per-row statement returns
    exactly the rows it returned on the whole, which ``row_preserving`` (a
    statement's input being empty) does not promise.

    Part of the statement's scan, so a run that asks it of every rule before
    cutting files into slices reads no SQL a second time.
    """
    return scan_query(sql).per_row


class CensusIndex:
    """``(channel, eventid)`` pairs arranged so bounds are checked with set operations.

    ``admits(census_bounds(sql))`` is true exactly when ``admitted_pairs(sql, pairs)``
    returns a non-empty list. Channels must already be lower-cased.
    """

    __slots__ = ("by_channel", "eventids")

    def __init__(self, pairs: Iterable[tuple]) -> None:
        self.by_channel: dict[Any, set] = {}
        for channel, eventid in pairs:
            self.by_channel.setdefault(channel, set()).add(eventid)
        self.eventids: set = set().union(*self.by_channel.values())

    def admits(self, bounds: tuple[frozenset | None, frozenset | None]) -> bool:
        channels, eventids = bounds
        if channels is None:
            return eventids is not None and not eventids.isdisjoint(self.eventids)
        present = channels & self.by_channel.keys()
        if eventids is None:
            return bool(present)
        return any(not eventids.isdisjoint(self.by_channel[channel]) for channel in present)


def eventid_constraints(queries: list[str]) -> set[int] | None:
    """The eventIDs a rule's SQL can match, or None when it cannot be bounded."""
    return _constraints(queries, "eventids")


def channel_constraints(queries: list[str]) -> set[str] | None:
    """The channels a rule's SQL can match, or None when it cannot be bounded."""
    return _constraints(queries, "channels")


def _balance(parts: list) -> str:
    if len(parts) == 1:
        return parts[0]
    mid = len(parts) // 2
    return f"({_balance(parts[:mid])} OR {_balance(parts[mid:])})"


def _rewrite(sql: str, lo: int, hi: int) -> str:
    """Rewrite ``sql[lo:hi]``, recursing into parenthesised groups.

    Only OR is re-associated. AND is reproduced exactly as written: the AND in
    ``x BETWEEN a AND b`` is syntax rather than a boolean operator, and
    re-associating it changes the result without raising an error.
    """
    out: list = []
    operands: list = []
    i = lo
    while i < hi:
        after_quote = _quoted_span(sql, i)
        if after_quote is not None:
            out.append(sql[i:after_quote])
            i = after_quote
            continue
        char = sql[i]
        if char == "(":
            depth, j = 1, i + 1
            while j < hi and depth:
                span = _quoted_span(sql, j)
                if span is not None:
                    j = span
                    continue
                if sql[j] == "(":
                    depth += 1
                elif sql[j] == ")":
                    depth -= 1
                j += 1
            if depth:
                raise _Unsupported("unbalanced parentheses")
            out.append("(" + _rewrite(sql, i + 1, j - 1) + ")")
            i = j
            continue
        if char == ")":
            raise _Unsupported("unbalanced parentheses")
        # A parenthesised group holding a SELECT is a subquery, not a boolean
        # expression. Re-associating the ORs inside ``x IN (SELECT ... OR ...)``
        # turns the subquery into a truth value: it still parses, and the rule
        # then matches the wrong rows.
        if _is_word(sql, i, "SELECT"):
            raise _Unsupported("subquery")
        # CASE ... END is opaque: an OR inside it is bounded by WHEN/THEN/ELSE,
        # so splitting there would cut the expression in the wrong place.
        if _is_word(sql, i, "CASE"):
            depth, j = 1, i + 4
            while j < hi and depth:
                span = _quoted_span(sql, j)
                if span is not None:
                    j = span
                    continue
                if _is_word(sql, j, "CASE"):
                    depth += 1
                elif _is_word(sql, j, "END"):
                    depth -= 1
                j += 1
            if depth:
                raise _Unsupported("unterminated CASE")
            out.append(sql[i:j])
            i = j
            continue
        if _is_word(sql, i, "OR"):
            operands.append("".join(out))
            out = []
            i += 2
            continue
        out.append(char)
        i += 1
    operands.append("".join(out))
    if len(operands) < _MIN_OR_TERMS:
        # Operands carry the whitespace that surrounded each OR, so joining on
        # the bare keyword reproduces the input byte for byte.
        return "OR".join(operands)
    if any(not part.strip() for part in operands):
        # A tail keyword used as a bare identifier can cut the span short.
        raise _Unsupported("empty OR operand")
    return _balance([part.strip() for part in operands])


# Rebalancing a 350 KB rule takes ~100 ms, and per-file and parallel modes run the
# same ruleset once per input file -- through both the rule loop and the literal
# prefilter. Only a handful of rules ever need it.
@lru_cache(maxsize=32)
def rebalance_sql(sql: str) -> str:
    """Return ``sql`` with deep OR chains re-associated into a balanced tree.

    ``pysigma-backend-sqlite`` emits value lists as a left-deep chain
    (``a OR b OR c OR ...``), whose parse-tree depth equals the number of terms.
    SQLite refuses anything past ``SQLITE_MAX_EXPR_DEPTH`` (1000 by default), so
    a rule listing a few thousand hashes never runs at all. The limit cannot be
    raised from Python: ``sqlite3_limit`` clamps to the compile-time bound.
    Re-emitting the same terms as a balanced binary tree brings the depth down
    to O(log n) without touching the meaning of the expression.

    Returns ``sql`` unchanged whenever the statement's shape is not one this can
    rewrite safely. Emitting subtly wrong SQL would be far worse than leaving a
    rule reported as broken, so every uncertainty bails out.
    """
    try:
        i, depth, where, end = 0, 0, -1, len(sql)
        while i < len(sql):
            after_quote = _quoted_span(sql, i)
            if after_quote is not None:
                i = after_quote
                continue
            char = sql[i]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth < 0:
                    return sql
            elif depth == 0:
                if any(_is_word(sql, i, kw) for kw in _COMPOUND_KEYWORDS):
                    return sql
                if where < 0 and _is_word(sql, i, "WHERE"):
                    where = i + 5
                elif (
                    where >= 0
                    and end == len(sql)
                    and (
                        char == ";"
                        or any(_is_word(sql, i, kw) for kw in _TAIL_KEYWORDS)
                    )
                ):
                    end = i
            i += 1
        if where < 0 or depth != 0:
            return sql
        return sql[:where] + _rewrite(sql, where, end) + sql[end:]
    except (_Unsupported, RecursionError):
        return sql
