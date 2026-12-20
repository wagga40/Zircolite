"""Tests for the quote-aware SQL scanner and the OR-chain rebalancer."""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

from zircolite import ProcessingConfig, ZircoliteCore
from zircolite.sqlscan import (
    _SCANS,
    QueryScan,
    channel_constraints,
    clear_scan_cache,
    column_refs,
    empty_value_columns,
    eventid_constraints,
    normalize_rule_sql,
    null_safe_negation,
    rebalance_sql,
    regex_literals,
    scan_query,
)


def _depth(sql: str) -> int:
    """Maximum parenthesis nesting depth of a SQL string."""
    depth = best = 0
    for char in sql:
        if char == "(":
            depth += 1
            best = max(best, depth)
        elif char == ")":
            depth -= 1
    return best


def _chain(terms: int, column: str = "CommandLine") -> str:
    body = " OR ".join(f"{column} LIKE '%v{i}%' ESCAPE '\\'" for i in range(terms))
    return f"SELECT * FROM logs WHERE Channel='Security' AND (EventID=4688 AND ({body}))"


class TestRebalanceFixesDepthLimit:
    """The rebalancer must make over-deep statements parseable."""

    def test_oversized_chain_compiles_after_rebalance(self):
        with closing(sqlite3.connect(":memory:")) as conn:
            conn.execute(
                "CREATE TABLE logs (Channel TEXT, EventID TEXT, CommandLine TEXT)"
            )
            query = _chain(2000)

            with pytest.raises(
                sqlite3.OperationalError, match="Expression tree is too large"
            ):
                conn.execute(query)

            conn.execute(f"EXPLAIN {rebalance_sql(query)}")

    def test_depth_becomes_logarithmic(self):
        rewritten = rebalance_sql(_chain(1024))
        # A left-deep chain nests once per term; a balanced tree nests log2(n).
        assert _depth(rewritten) < 32

    def test_nested_chain_is_reached(self):
        """The chain sits under two ANDs, so a top-level split alone finds nothing."""
        assert rebalance_sql(_chain(64)) != _chain(64)

    def test_rebalance_is_idempotent(self):
        once = rebalance_sql(_chain(512))
        assert rebalance_sql(once) == once


class TestRebalancePreservesMeaning:
    """Rewritten SQL must return exactly what the original returned."""

    @pytest.fixture
    def conn(self):
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE logs (a, b, c)")
        conn.executemany(
            "INSERT INTO logs VALUES (?, ?, ?)", [(3, 9, 1), (7, 2, 1), (3, 2, 1)]
        )
        yield conn
        conn.close()

    @pytest.mark.parametrize(
        "query",
        [
            "SELECT * FROM logs WHERE a=3 OR b=2 OR c=1",
            "SELECT * FROM logs WHERE (a=3 AND b=9) OR (a=7 AND (b=2 OR c=1))",
            "SELECT * FROM logs WHERE NOT (a=3 OR b=2) OR c=1",
            "SELECT * FROM logs WHERE a IN (SELECT b FROM logs WHERE c=1 OR c=2) OR b=9",
            "SELECT c FROM logs WHERE a=3 OR b=2 GROUP BY c HAVING COUNT(*) > 0",
            "SELECT * FROM logs WHERE a=3 OR b=2 ORDER BY a LIMIT 2",
        ],
    )
    def test_results_are_identical(self, conn, query):
        assert conn.execute(query).fetchall() == conn.execute(
            rebalance_sql(query)
        ).fetchall()

    @pytest.mark.parametrize(
        "query",
        [
            # The AND in BETWEEN is syntax, not a boolean operator: re-associating
            # it compiles cleanly and silently returns the wrong rows.
            "SELECT * FROM logs WHERE a BETWEEN 1 AND 5 AND b=2",
            "SELECT * FROM logs WHERE a NOT BETWEEN 1 AND 5 AND b=9",
        ],
    )
    def test_between_is_never_reassociated(self, conn, query):
        assert conn.execute(query).fetchall() == conn.execute(
            rebalance_sql(query)
        ).fetchall()

    def test_case_expression_is_not_split(self, conn):
        query = "SELECT * FROM logs WHERE CASE WHEN a=3 THEN b=9 ELSE c=1 END OR a=7"
        assert conn.execute(query).fetchall() == conn.execute(
            rebalance_sql(query)
        ).fetchall()


class TestRebalanceBailsOut:
    """Unmodelled shapes must come back untouched rather than half-rewritten."""

    @pytest.mark.parametrize(
        "query",
        [
            "SELECT * FROM logs",  # no WHERE
            "SELECT * FROM logs WHERE a=1 -- OR b=2\n OR c=3",  # line comment
            "SELECT * FROM logs WHERE a=1 OR b=2 UNION SELECT * FROM logs WHERE c=3",
            "SELECT * FROM logs WHERE a=1 OR b=2 EXCEPT SELECT * FROM logs WHERE c=3",
            "SELECT * FROM logs WHERE (a=1 OR b=2",  # unbalanced parenthesis
            "SELECT * FROM logs WHERE a='unterminated OR b=2",
        ],
    )
    def test_returns_input_unchanged(self, query):
        assert rebalance_sql(query) == query

    def test_short_chain_is_left_alone(self):
        query = "SELECT * FROM logs WHERE a=1 OR b=2 OR c=3"
        assert rebalance_sql(query) == query


class TestRebalanceLexing:
    """`OR` inside a quoted run is data, not an operator."""

    def test_or_inside_string_literal_is_not_split(self):
        query = "SELECT * FROM logs WHERE a='x OR y' OR b='p OR q' OR c=1"
        assert "'x OR y'" in rebalance_sql(query)
        assert "'p OR q'" in rebalance_sql(query)

    @pytest.mark.parametrize("quoted", ['"we OR ird"', "`we OR ird`", "[we OR ird]"])
    def test_or_inside_quoted_identifier_is_not_split(self, quoted):
        query = f"SELECT * FROM logs WHERE {quoted}=1 OR a=2"
        assert quoted in rebalance_sql(query)

    def test_doubled_quote_inside_literal(self):
        query = "SELECT * FROM logs WHERE a='it''s OR fine' OR b=1"
        assert "'it''s OR fine'" in rebalance_sql(query)

    def test_tail_keyword_inside_literal_is_not_the_tail(self):
        query = "SELECT * FROM logs WHERE a='x ORDER BY y' OR b=1"
        assert "'x ORDER BY y'" in rebalance_sql(query)


class TestRebalanceRefusesNonBooleanParens:
    """A parenthesised group holding a SELECT is a subquery, not an expression."""

    def test_or_chain_inside_a_subquery_is_left_alone(self):
        """Re-associating it turns the subquery into a truth value.

        The result still prepares cleanly, which is what makes it dangerous:
        ``x IN (SELECT ...)`` silently becomes ``x IN (0 or 1)``.
        """
        body = " OR ".join(f"a={i}" for i in range(12))
        query = f"SELECT * FROM logs WHERE a IN (SELECT a FROM t WHERE {body})"

        assert rebalance_sql(query) == query

    def test_a_plain_deep_chain_is_still_rebalanced(self):
        """The guard must not disarm the repair it sits next to."""
        assert rebalance_sql(_chain(512)) != _chain(512)


# pySigma-backend-sqlite 2.2.0 output for DestinationPort|gte: 30000 and SystemTime|week: 5
NUMERIC_GTE = (
    "(CASE WHEN (typeof(DestinationPort) != 'text' OR instr(DestinationPort, char(0)) = 0) AND "
    "+DestinationPort = CAST(DestinationPort AS NUMERIC) AND "
    "CAST(DestinationPort AS NUMERIC) > -1e999 AND CAST(DestinationPort AS NUMERIC) < 1e999 "
    "THEN CAST(DestinationPort AS NUMERIC) END) >= 30000"
)
ISO_WEEK = "(1 + (CAST(strftime('%j', SystemTime, '-3 days', 'weekday 4') AS INTEGER) - 1) / 7)=5"


class TestColumnRefs:
    """Column extraction has to respect SQL quoting."""

    def test_backtick_quoted_names_are_found(self):
        query = (
            "SELECT * FROM logs WHERE Channel='Security' "
            "AND (`event.code`='4688' OR `winlog.event_data.Image` LIKE '%x%')"
        )

        assert column_refs(query) == {
            "Channel", "event.code", "winlog.event_data.Image"
        }

    def test_text_inside_string_literals_is_ignored(self):
        query = "SELECT * FROM logs WHERE CommandLine LIKE '%user=bob%' OR Image='x'"

        assert column_refs(query) == {"CommandLine", "Image"}

    def test_negated_comparisons_still_name_their_column(self):
        query = "SELECT * FROM logs WHERE CommandLine NOT LIKE '%a%' AND Image IS NOT NULL"

        assert column_refs(query) == {"CommandLine", "Image"}

    def test_double_quoted_and_bracketed_names_are_found(self):
        query = 'SELECT * FROM logs WHERE "odd name"=\'x\' AND [Data]=\'y\''

        assert column_refs(query) == {"odd name", "Data"}

    def test_select_aliases_are_not_columns(self):
        """``HAVING event_count >= 3`` compares an aggregate, not a logs column.

        Returned as a column, the alias was widened into logs as NULL, and the
        correlation subquery's ``SELECT *`` then shadowed the aggregate with it.
        """
        query = (
            "SELECT Image, COUNT(*) AS event_count FROM (SELECT * FROM logs "
            "WHERE EventID=1 AND (Image LIKE '%evil%' OR OriginalFileName='evil.exe')) "
            "AS subquery GROUP BY Image HAVING EVENT_COUNT >= 3"
        )

        assert column_refs(query) == {"EventID", "Image", "OriginalFileName"}

    def test_quoted_select_alias_is_not_a_column(self):
        query = (
            'SELECT u, COUNT(DISTINCT h) AS "value count" FROM logs '
            'WHERE EventID=4625 GROUP BY u HAVING "value count" > 2'
        )

        assert column_refs(query) == {"EventID"}

    @pytest.mark.parametrize("where,expected", [
        # pySigma-backend-sqlite 2.2 numeric comparison (|gte)
        (f"Channel='S' AND {NUMERIC_GTE}", {"Channel", "DestinationPort"}),
        # 2.2 ISO week (|week)
        (f"Channel='S' AND {ISO_WEEK}", {"Channel"}),
        # |fieldref|startswith escapes the second field with REPLACE
        ("TargetUserName LIKE REPLACE(REPLACE(REPLACE(SubjectUserName, '\\', '\\\\'), "
         "'%', '\\%'), '_', '\\_') || '%' ESCAPE '\\'", {"TargetUserName"}),
        ("lower(Image) = 'a'", {"Image"}),
        ('"AND"(n) = 1', {"n"}),
    ])
    def test_function_names_are_not_columns(self, where, expected):
        """CAST, char and REPLACE were widened into logs and printed in CSV headers."""
        assert column_refs(f"SELECT * FROM logs WHERE {where}") == expected

    def test_exponent_numbers_are_one_token(self):
        """Split, 1e999 left a word "e999" that read as a name."""
        assert column_refs("SELECT * FROM logs WHERE 1e999 > x AND y < 1E+5") == {"x", "y"}
        assert column_refs("SELECT * FROM logs WHERE 1e AND e999 = 2") == {"e999"}


class TestNullSafeNegation:
    """``not filter`` must hold when the filter names a field the event lacks."""

    def test_a_negated_group_reads_null_as_no_match(self):
        query = "SELECT * FROM logs WHERE Image='x' AND NOT (CommandLine LIKE '%a%' OR User='b')"

        assert null_safe_negation(query) == (
            "SELECT * FROM logs WHERE Image='x' AND NOT COALESCE((CommandLine LIKE '%a%' OR User='b'), 0)"
        )

    @pytest.mark.parametrize("query", [
        "SELECT * FROM logs WHERE EventID NOT IN (1, 2)",
        "SELECT * FROM logs WHERE CommandLine NOT LIKE '%a%'",
        "SELECT * FROM logs WHERE Image IS NOT NULL",
        "SELECT * FROM logs WHERE CommandLine LIKE '%NOT (x)%'",
        "SELECT * FROM logs WHERE `NOT (a)`='b'",
    ])
    def test_other_uses_of_not_are_left_alone(self, query):
        assert null_safe_negation(query) == query

    def test_nested_groups_are_each_rewritten_once(self):
        query = "SELECT * FROM logs WHERE NOT (a='1' AND NOT (b='2'))"
        rewritten = null_safe_negation(query)

        assert rewritten == "SELECT * FROM logs WHERE NOT COALESCE((a='1' AND NOT COALESCE((b='2'), 0)), 0)"
        assert null_safe_negation(rewritten) == rewritten

    def test_rows_missing_the_filtered_field_are_kept(self):
        query = "SELECT id FROM logs WHERE Image='x' AND NOT (CommandLine LIKE '%evil%' OR User='bad')"
        with closing(sqlite3.connect(":memory:")) as conn:
            conn.execute("CREATE TABLE logs (id INTEGER, Image TEXT, CommandLine TEXT, User TEXT)")
            conn.executemany("INSERT INTO logs VALUES (?, ?, ?, ?)", [
                (1, "x", None, None),
                (2, "x", "evil", None),
                (3, "x", None, "bad"),
                (4, "x", "fine", "good"),
                (5, "y", None, None),
            ])
            matched = sorted(row[0] for row in conn.execute(null_safe_negation(query)))

        assert matched == [1, 4]

    def test_unscannable_sql_is_returned_unchanged(self):
        query = "SELECT * FROM logs WHERE NOT (CommandLine LIKE 'unterminated"

        assert null_safe_negation(query) == query

    @pytest.mark.parametrize("query,expected", [
        ("SELECT * FROM logs WHERE a='1' AND NOT Image LIKE '%x%' ESCAPE '\\'",
         "SELECT * FROM logs WHERE a='1' AND NOT COALESCE((Image LIKE '%x%' ESCAPE '\\'), 0)"),
        ("SELECT * FROM logs WHERE (NOT NewValue='DWORD' AND b=2) OR c=3",
         "SELECT * FROM logs WHERE (NOT COALESCE((NewValue='DWORD'), 0) AND b=2) OR c=3"),
        ("SELECT * FROM logs WHERE NOT User=ParentUser",
         "SELECT * FROM logs WHERE NOT COALESCE((User=ParentUser), 0)"),
        ("SELECT * FROM logs WHERE NOT `event.code`='4688' GROUP BY Computer",
         "SELECT * FROM logs WHERE NOT COALESCE((`event.code`='4688'), 0) GROUP BY Computer"),
    ])
    def test_a_negated_comparison_is_wrapped_up_to_the_next_connective(self, query, expected):
        assert null_safe_negation(query) == expected

    def test_a_negated_between_is_left_alone(self):
        """Its AND is syntax, not a connective, so the operand's end is unknowable here."""
        query = "SELECT * FROM logs WHERE NOT n BETWEEN 1 AND 5 AND a='x'"

        assert null_safe_negation(query) == query

    def test_rows_missing_a_bare_negated_field_are_kept(self):
        query = "SELECT id FROM logs WHERE Image='x' AND NOT CommandLine LIKE '%evil%' AND NOT User='bad'"
        with closing(sqlite3.connect(":memory:")) as conn:
            conn.execute("CREATE TABLE logs (id INTEGER, Image TEXT, CommandLine TEXT, User TEXT)")
            conn.executemany("INSERT INTO logs VALUES (?, ?, ?, ?)", [
                (1, "x", None, None),
                (2, "x", "evil", None),
                (3, "x", None, "bad"),
                (4, "x", "fine", "good"),
            ])
            matched = sorted(row[0] for row in conn.execute(null_safe_negation(query)))

        assert matched == [1, 4]


class TestNormalizeRuleSql:
    """The one text every consumer of a rule runs, plans and scans."""

    def test_quotes_identifiers_and_makes_negation_null_safe(self):
        query = 'SELECT * FROM logs WHERE "odd name"=\'x\' AND NOT ("other name"=\'y\')'

        assert normalize_rule_sql(query) == (
            "SELECT * FROM logs WHERE `odd name`='x' AND NOT COALESCE((`other name`='y'), 0)"
        )

    def test_scanned_facts_do_not_change(self):
        query = (
            "SELECT * FROM logs WHERE Channel='Microsoft-Windows-Sysmon/Operational' "
            "AND (EventID=3 AND (Image LIKE '%rundll32.exe' AND NOT (CommandLine LIKE '%a%' "
            "OR DestinationIp LIKE '10.%')))"
        )
        raw, normalized = scan_query(query), scan_query(normalize_rule_sql(query))

        assert normalized.columns == raw.columns
        assert "COALESCE" not in {column.upper() for column in column_refs(normalize_rule_sql(query))}
        assert (normalized.channels, normalized.eventids) == (raw.channels, raw.eventids)

    def test_deep_negated_chains_still_rebalance(self):
        body = " OR ".join(f"Hashes LIKE '%h{i}%'" for i in range(1500))
        query = f"SELECT * FROM logs WHERE Image LIKE '%x%' AND NOT ({body})"
        rebalanced = rebalance_sql(normalize_rule_sql(query))

        assert _depth(rebalanced) < 30
        with closing(sqlite3.connect(":memory:")) as conn:
            conn.execute("CREATE TABLE logs (Image TEXT, Hashes TEXT)")
            conn.execute("INSERT INTO logs VALUES ('x', NULL)")
            assert len(conn.execute(rebalanced).fetchall()) == 1


class TestEventIdConstraints:
    """What a rule can match, read from the SQL that actually runs."""

    @pytest.mark.parametrize(
        "where,expected",
        [
            ("Channel='S' AND EventID=4688", {4688}),
            ("Channel='S' AND (EventID=4688 AND CommandLine LIKE '%a%')", {4688}),
            ("Channel='S' AND EventID IN (1,3,5)", {1, 3, 5}),
            ("Channel='S' AND (EventID=1 OR EventID=2)", {1, 2}),
            ("EventID='4688'", {4688}),
            ("`EventID`=4688", {4688}),
            # Unbounded: the rule may match an eventID this cannot name
            ("Channel='S' AND NOT (EventID=4624)", None),
            ("Channel='S' AND (EventID=4688 OR CommandLine LIKE '%m%')", None),
            ("Channel='S'", None),
            ("EventID BETWEEN 1 AND 5", None),
            ("EventID > 100", None),
            # Backend 2.2 numeric and ISO-week tests are operands, not conditions
            (f"Channel='S' AND EventID=3 AND {NUMERIC_GTE}", {3}),
            (f"Channel='S' AND EventID=3 AND {ISO_WEEK}", {3}),
            # Nothing inside a CASE is a bound
            ("CASE WHEN EventID=1 THEN 1 ELSE 0 END", None),
            ("Channel='S' AND CASE WHEN EventID=1 THEN 1 END", None),
            ("EventID=2 AND (CASE WHEN EventID=1 OR x=1 THEN 1 END)", {2}),
            ("EventID=2 OR (CASE WHEN x=1 THEN 1 END) >= 3", None),
            # A group compared afterwards is a value: (EventID=1) = 0 excludes 1
            ("(EventID=1) = 0", None),
            ("(EventID=1) = 0 AND EventID=4", {4}),
        ],
    )
    def test_reads_the_bound_or_gives_up(self, where, expected):
        assert eventid_constraints([f"SELECT * FROM logs WHERE {where}"]) == expected

    def test_channel_is_read_beside_backend_numeric_tests(self):
        query = f"SELECT * FROM logs WHERE Channel='Security' AND EventID=5156 AND {NUMERIC_GTE}"

        assert channel_constraints([query]) == {"Security"}
        assert channel_constraints([f"SELECT * FROM logs WHERE (Channel='A') = 0 AND {ISO_WEEK}"]) is None

    def test_one_unbounded_statement_unbounds_the_rule(self):
        queries = [
            "SELECT * FROM logs WHERE EventID=1",
            "SELECT * FROM logs WHERE Channel='S'",
        ]

        assert eventid_constraints(queries) is None

    def test_statements_union_their_bounds(self):
        queries = [
            "SELECT * FROM logs WHERE EventID=1",
            "SELECT * FROM logs WHERE EventID=2",
        ]

        assert eventid_constraints(queries) == {1, 2}


class TestChannelConstraints:
    """Correlation rules carry no metadata, so their channel comes from SQL."""

    def test_channels_are_read_from_a_correlation_subquery(self):
        query = (
            "SELECT u, COUNT(*) AS c FROM (SELECT * FROM logs WHERE "
            "Channel='Security' AND EventID=4625) AS subquery "
            "GROUP BY u HAVING c >= 5"
        )

        assert channel_constraints([query]) == {"Security"}

    def test_an_unconstrained_channel_reads_as_unknown(self):
        query = (
            "SELECT u, COUNT(*) AS c FROM (SELECT * FROM logs WHERE "
            "EventID=4625) AS subquery GROUP BY u HAVING c >= 5"
        )

        assert channel_constraints([query]) is None


class TestExplicitNocaseCollation:
    """Rulesets built with the backend's ``collate_nocase`` spell the collation out.

    Every logs column is already NOCASE, so the bound is the same one the bare
    equality gives. Reading it as unbounded switched the channel filter off for
    every Windows rule in such a ruleset.
    """

    @pytest.mark.parametrize(
        "where,channels,eventids",
        [
            ("Channel='Security' COLLATE NOCASE AND EventID=4624", {"Security"}, {4624}),
            ("Channel='Security' collate nocase AND EventID='4624' COLLATE NOCASE", {"Security"}, {4624}),
            ("(Channel='A' COLLATE NOCASE OR Channel='B' COLLATE NOCASE) AND EventID=1", {"A", "B"}, {1}),
            # Other collations change what matches
            ("Channel='Security' COLLATE BINARY AND EventID=4624", None, {4624}),
            ("Channel='Security' COLLATE RTRIM AND EventID=4624", None, {4624}),
            # The collation binds to the last list member, not the IN
            ("Channel IN ('A', 'B') COLLATE NOCASE AND EventID=1", None, {1}),
            ("NOT (Channel='Security' COLLATE NOCASE) AND EventID=1", None, {1}),
        ],
    )
    def test_nocase_equality_is_a_bound(self, where, channels, eventids):
        query = f"SELECT * FROM logs WHERE {where}"

        assert channel_constraints([query]) == channels
        assert eventid_constraints([query]) == eventids

    def test_collation_words_are_not_columns(self):
        refs = column_refs(
            "SELECT * FROM logs WHERE Channel='Security' COLLATE NOCASE AND Image='a' COLLATE NOCASE"
        )

        assert refs == {"Channel", "Image"}


class TestColumnRefsRightHandOperand:
    """A field-to-field comparison names a column on both sides.

    Sigma's ``|fieldref`` produces exactly this shape. Missing the right-hand
    name meant _widen_logs_table found nothing to widen, so the query kept
    failing on `no such column` and the rule returned no matches without ever
    being recorded as broken.
    """

    def test_bare_column_after_equals_is_a_column(self):
        refs = column_refs(
            "SELECT * FROM logs WHERE EventID = 23 AND TargetFilename = Image"
        )
        assert "TargetFilename" in refs
        assert "Image" in refs

    def test_literal_and_number_operands_are_not_columns(self):
        refs = column_refs(
            "SELECT * FROM logs WHERE Channel = 'Security' AND EventID = 4624"
        )
        assert refs == {"Channel", "EventID"}

    def test_null_after_is_not_is_not_a_column(self):
        refs = column_refs("SELECT * FROM logs WHERE Image IS NOT NULL")
        assert refs == {"Image"}

    def test_like_pattern_is_not_a_column(self):
        refs = column_refs("SELECT * FROM logs WHERE CommandLine LIKE '%user=bob%'")
        assert refs == {"CommandLine"}


class TestQueryScan:
    """One lex per statement, answering every question, memoised by content."""

    def setup_method(self):
        clear_scan_cache()

    def test_it_agrees_with_reading_each_fact_separately(self):
        """The contract: folding the four readers over one scan changes nothing.

        Anything that only ``scan_query`` can see is a semantic change, not an
        optimisation.
        """
        queries = [
            "SELECT * FROM logs WHERE Channel = 'Security' AND EventID IN (4624, 4625)",
            "SELECT * FROM logs WHERE `event.code` = 1 AND Image REGEXP 'a+b'",
            "SELECT * FROM logs WHERE NOT (EventID = 4624)",
            "SELECT * FROM logs WHERE CommandLine LIKE '%user=bob%'",
            "SELECT * FROM logs WHERE TargetFilename = Image",
        ]
        for query in queries:
            scan = scan_query(query)
            assert set(scan.columns) == column_refs(query)
            assert list(scan.regex_patterns) == regex_literals(query)
            assert (
                None if scan.channels is None else set(scan.channels)
            ) == channel_constraints([query])
            assert (
                None if scan.eventids is None else set(scan.eventids)
            ) == eventid_constraints([query])

    def test_unscannable_sql_answers_nothing_rather_than_guessing(self):
        scan = scan_query("SELECT * FROM logs WHERE Image = 'unterminated")
        assert scan == QueryScan(None, None, frozenset(), ())

    def test_a_statement_with_no_where_is_unbounded_but_still_names_columns(self):
        scan = scan_query("SELECT Channel, EventID FROM logs")
        assert scan.channels is None
        assert scan.eventids is None

    def test_a_field_pinned_to_nothing_stays_empty_rather_than_unbounded(self):
        """``frozenset()`` and ``None`` are different answers.

        An empty set is "this statement can match no eventID"; ``None`` is "any
        eventID might match". Collapsing the first into the second would widen
        the ingest filter and quietly re-admit events the rules cannot use.
        """
        scan = scan_query("SELECT * FROM logs WHERE EventID = 1 AND EventID = 2")
        assert scan.eventids == frozenset()
        assert scan.eventids is not None

    def test_one_reader_failing_does_not_decide_the_other_answer(self):
        """The two readers recurse identically, so they must fail independently."""
        scan = scan_query(
            "SELECT * FROM logs WHERE Channel = 'Security' AND EventID > 4000"
        )
        assert scan.channels == frozenset({"Security"})
        assert scan.eventids is None

    def test_the_same_statement_is_scanned_once(self):
        query = "SELECT * FROM logs WHERE Channel = 'Security' AND EventID = 4624"
        assert scan_query(query) is scan_query(query)

    def test_rescanning_a_ruleset_adds_no_entries(self):
        """The regression test for the cache that never hit.

        ``_uncompilable_regex`` was an LRU of 256 over thousands of statements
        read in a fixed order, so every lookup evicted the entry it would need
        next and every pass re-lexed the whole ruleset.
        """
        queries = [
            f"SELECT * FROM logs WHERE Channel = 'C{i}' AND EventID = {i}"
            for i in range(300)
        ]
        for query in queries:
            scan_query(query)
        after_first = len(_SCANS)
        for query in queries:
            scan_query(query)

        assert len(_SCANS) == after_first == 300

    def test_clearing_the_cache_reproduces_identical_answers(self):
        query = "SELECT * FROM logs WHERE Channel = 'Security' AND EventID IN (1, 2)"
        before = scan_query(query)
        clear_scan_cache()
        assert _SCANS == {}
        assert scan_query(query) == before

    def test_concurrent_scans_agree_and_store_one_entry_per_statement(self):
        """No lock, so the only tolerable race is writing equal answers."""
        queries = [
            f"SELECT * FROM logs WHERE Channel = 'C{i}' AND EventID = {i}"
            for i in range(200)
        ]
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: [scan_query(q) for q in queries], range(8)))

        assert all(run == results[0] for run in results)
        assert len(_SCANS) == len(queries)


@pytest.mark.slow
class TestQueryScanAgainstShippedRulesets:
    """The equivalence that matters is on the SQL Zircolite actually ships."""

    @pytest.mark.parametrize(
        "ruleset", ["rules_windows_sysmon.json", "rules_linux.json"]
    )
    def test_every_shipped_statement_scans_the_same_four_facts(self, ruleset):
        path = Path(__file__).resolve().parent.parent / "rules" / ruleset
        if not path.exists():
            pytest.skip(f"{ruleset} not present")
        rules = json.loads(path.read_text(encoding="utf-8"))

        for rule in rules:
            for query in rule.get("rule", []):
                if not isinstance(query, str):
                    continue
                clear_scan_cache()
                scan = scan_query(query)
                clear_scan_cache()
                assert set(scan.columns) == column_refs(query)
                clear_scan_cache()
                assert list(scan.regex_patterns) == regex_literals(query)
                clear_scan_cache()
                assert (
                    None if scan.channels is None else set(scan.channels)
                ) == channel_constraints([query])
                clear_scan_cache()
                assert (
                    None if scan.eventids is None else set(scan.eventids)
                ) == eventid_constraints([query])


# ---------------------------------------------------------------------------
# Channel bounds follow SQLite's NOCASE collation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "predicate, channels",
    [
        ("Channel='Security' AND Channel='SECURITY'", {"Security"}),
        ("Channel='SECURITY' AND Channel='Security'", {"SECURITY"}),
        (
            "Channel IN ('Security', 'System') "
            "AND Channel IN ('SECURITY', 'Application')",
            {"Security"},
        ),
        (
            "Channel='Security' COLLATE NOCASE "
            "AND Channel='SECURITY' COLLATE NOCASE",
            {"Security"},
        ),
        (
            "(Channel='Security' OR Channel='System') "
            "AND (Channel='SECURITY' OR Channel='SYSTEM')",
            {"Security", "System"},
        ),
        ("Channel='Security' AND Channel='System'", set()),
        ("Channel='Sécurity' AND Channel='SÉCURITY'", set()),
        ("Channel='Straße' AND Channel='STRASSE'", set()),
    ],
)
def test_channel_intersections_follow_ascii_nocase(predicate, channels):
    assert scan_query(f"SELECT * FROM logs WHERE {predicate}").channels == channels


@pytest.mark.parametrize("collation", ["BINARY", "RTRIM"])
def test_unsupported_collations_do_not_prove_channel_contradictions(collation):
    query = (
        f"SELECT * FROM logs WHERE Channel='Security' COLLATE {collation} "
        f"AND Channel='Security ' COLLATE {collation}"
    )
    assert scan_query(query).channels is None


@pytest.mark.parametrize(
    "predicate",
    [
        "Channel='Security' AND Channel='SECURITY'",
        "Channel IN ('Security', 'System') AND Channel IN ('SECURITY', 'Application')",
        "Channel='Security' COLLATE NOCASE AND Channel='SECURITY' COLLATE NOCASE",
    ],
)
def test_channel_case_intersections_keep_matching_rules(
    predicate, field_mappings_file, test_logger
):
    core = ZircoliteCore(
        field_mappings_file, ProcessingConfig(no_output=True), logger=test_logger
    )
    try:
        core.create_db("Channel TEXT COLLATE NOCASE, EventID INTEGER")
        core.insert_data_to_db([{"Channel": "Security", "EventID": 4688}])
        query = f"SELECT * FROM logs WHERE {predicate}"
        # The same matching SQL must also survive the ruleset's census pruning.
        assert len(core.execute_select_query(query)) == 1
        core.load_ruleset_from_var([{"title": "channel case", "rule": [query]}], None)
        core.execute_ruleset(
            "unused.json", keep_results=True, disable_progress=True, show_table=False
        )
        assert [(result["title"], result["count"]) for result in core.full_results] == [
            ("channel case", 1)
        ]
        assert core.metrics.data["pruned_rules"] == 0
    finally:
        core.close()


class TestEmptyValueColumns:
    """Columns whose test the useless "" drop defeats."""

    def test_equality_with_the_empty_literal(self):
        sql = ("SELECT * FROM logs WHERE Channel='Microsoft-Windows-Sysmon/Operational' AND "
               "(EventID=8 AND (TargetImage LIKE '%\\\\lsass.exe' ESCAPE '\\' AND StartModule=''))")
        assert empty_value_columns(sql) == {"startmodule"}

    def test_negated_filter(self):
        sql = ("SELECT * FROM logs WHERE Image LIKE '%.exe' ESCAPE '\\' "
               "AND (NOT COALESCE((ParentCommandLine=''), 0))")
        assert empty_value_columns(sql) == {"parentcommandline"}

    def test_in_list_with_an_empty_member(self):
        assert empty_value_columns("SELECT * FROM logs WHERE \"Field A\" IN ('x', '')") == {"field a"}

    def test_exists(self):
        assert empty_value_columns("SELECT * FROM logs WHERE User IS NOT NULL") == {"user"}

    @pytest.mark.parametrize("sql", [
        "SELECT * FROM logs WHERE Image IS NULL",
        "SELECT * FROM logs WHERE CommandLine LIKE '%''x''%' ESCAPE '\\'",
        "SELECT * FROM logs WHERE CommandLine = 'it''s'",
        "SELECT * FROM logs WHERE CommandLine IN ('a', 'b')",
    ])
    def test_other_tests_are_not_empty_value_tests(self, sql):
        assert empty_value_columns(sql) == frozenset()


def test_deeply_nested_parenthesized_predicates():
    clear_scan_cache()
    depth = 200
    inner = "Channel='Security' AND EventID=4688 AND (1 + (2)) = 3"
    query = "SELECT * FROM logs WHERE " + ("(" * depth) + inner + (")" * depth)

    scan = scan_query(query)

    assert scan.channels == frozenset({"Security"})
    assert scan.eventids == frozenset({4688})
    assert scan.columns == frozenset({"Channel", "EventID"})
    assert scan.row_preserving is True
    assert scan.per_row is True
