"""The on-disk rule analysis must answer exactly what recomputing would."""

import hashlib
import os
import sqlite3
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path

import pytest

from zircolite import analysis_cache, assets, prefilter, sqlscan
from zircolite._json import dumps, loads

RULESET = Path(__file__).resolve().parent.parent / "rules" / "rules_windows_merged.json"


def forget():
    sqlscan.clear_scan_cache()
    prefilter.clear_prepared_rules()


@pytest.fixture
def cache_dir(tmp_path, monkeypatch):
    monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
    monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(tmp_path))
    monkeypatch.delenv(analysis_cache.ENV_DIRECTORY, raising=False)
    analysis_cache.enable()
    yield tmp_path
    forget()


def snapshot(queries):
    texts = {query: sqlscan.normalize_rule_sql(query) for query in queries}
    plans = {text: prefilter._plan_for(text) for text in texts.values()}
    scans = {sql: sqlscan.scan_query(sql) for sql in (*queries, *texts.values(),
                                                      *(plan.sql for plan in plans.values() if plan))}
    return texts, plans, scans


def write_checksummed_payload(path, payload):
    """Exercise the format checks independently of the byte-integrity check."""
    header = loads(path.read_bytes().split(b"\n", 1)[0])
    header["sha256"] = hashlib.sha256(payload).hexdigest()
    path.write_bytes(dumps(header) + b"\n" + payload)


def test_cold_analysis_shares_tokens_and_preserves_independent_readers(cache_dir, monkeypatch):
    queries = (
        "SELECT * FROM logs WHERE EventID=1 AND Image LIKE '%editor.exe'",
        """  SELECT * FROM logs WHERE NOT "Image" LIKE '%editor.exe' AND EventID=2;  """,
        "SELECT * FROM logs /* keep comments */ WHERE Channel='a''b'",
        "SELECT * FROM logs WHERE Image='unterminated",
    )
    forget()
    expected = snapshot(queries)
    forget()
    calls = Counter()
    tokenize = sqlscan.iter_tokens

    def counted(sql):
        calls[sql] += 1
        return tokenize(sql)

    monkeypatch.setattr(sqlscan, "iter_tokens", counted)
    monkeypatch.setattr(prefilter, "iter_tokens", counted)
    analysis_cache.warm([{"rule": list(queries)}])
    assert snapshot(queries) == expected
    assert calls[queries[0]] == 1
    assert max(calls.values()) == 1
    analysis_cache.enable(cache_dir / "empty")
    calls.clear()
    analysis_cache.warm([{"rule": list(queries)}])
    assert not calls, "a disk miss can still find the entire analysis in memory"


def test_a_reloaded_ruleset_analysis_equals_a_fresh_one(cache_dir):
    rules = loads(RULESET.read_bytes())
    queries = prefilter.rule_queries(rules)
    forget()
    assert analysis_cache.warm(rules) is False
    assert len(list(cache_dir.glob("analysis-*.json"))) == 1
    fresh = snapshot(queries)
    forget()
    assert analysis_cache.warm(rules) is True
    assert snapshot(queries) == fresh
    # Nothing was recomputed: every answer came from the file.
    assert len(sqlscan._SCANS) == len(fresh[2])


def test_a_reloaded_analysis_says_which_statements_are_per_row(cache_dir, monkeypatch):
    """Slicing asks it of every statement before any worker starts; it must not read the SQL again."""
    rules = [{"rule": ["SELECT * FROM logs WHERE EventID=1 AND x LIKE '%group by%'",
                       "SELECT * FROM logs WHERE EventID=1 LIMIT 5",
                       "SELECT User, count(*) AS n FROM logs GROUP BY User"]}]
    queries = prefilter.rule_queries(rules)
    forget()
    analysis_cache.warm(rules)
    assert [sqlscan.is_per_row(query) for query in queries] == [True, False, False]
    forget()
    assert analysis_cache.warm(rules) is True

    def lexed_again(*_args, **_kwargs):
        raise AssertionError("the statement was read again")

    monkeypatch.setattr(sqlscan, "_typed_tokens", lexed_again)
    assert [sqlscan.is_per_row(query) for query in queries] == [True, False, False]


def test_overlap_reuses_only_matching_statements_and_saves_the_new_selection(cache_dir, monkeypatch):
    first = "  SELECT * FROM logs WHERE Image LIKE '%editor.exe'; "
    second = "SELECT * FROM logs WHERE EventID=2"
    new = "SELECT * FROM logs WHERE EventID=3"
    expected = snapshot((first, second, new))
    forget()
    analysis_cache.warm([{"rule": [first, second]}])
    forget()
    analysed = []
    analyse = analysis_cache._analyse

    def counted(queries):
        analysed.extend(queries)
        return analyse(queries)

    monkeypatch.setattr(analysis_cache, "_analyse", counted)
    assert analysis_cache.warm([{"rule": [new, second, first, first]}]) is False
    assert analysed == [new]
    assert snapshot((first, second, new)) == expected
    forget()
    analysed.clear()
    assert analysis_cache.warm([{"rule": [first]}]) is True
    assert len(list(cache_dir.glob("analysis-*.json"))) == 3
    forget()
    assert analysis_cache.warm([{"rule": [first]}]) is True
    assert not analysed
    assert prefilter._plan_for(first).sql == first.strip().rstrip(";")


@pytest.mark.parametrize("damage", ["index", "entry", "analyzer"])
def test_overlap_recomputes_incompatible_or_damaged_entries(cache_dir, monkeypatch, damage):
    a, b = (f"SELECT * FROM logs WHERE EventID={i}" for i in (1, 2))
    analysis_cache.warm([{"rule": [a, b]}])
    path = next(cache_dir.glob("analysis-*.json"))
    lines = path.read_bytes().split(b"\n")
    if damage == "index":
        header = loads(lines[0])
        header["queries"].reverse()
        lines[0] = dumps(header)
    elif damage == "entry":
        lines[1] = b"{}"
    else:
        monkeypatch.setattr(analysis_cache, "_code_fingerprint", lambda: b"another build")
    path.write_bytes(b"\n".join(lines))
    forget()
    assert analysis_cache.warm([{"rule": [a]}]) is False
    assert sqlscan.scan_query(a).eventids == {1}


@pytest.mark.parametrize("subset", [False, True])
def test_changed_bounds_in_valid_json_cannot_seed_a_cache_hit(cache_dir, subset):
    queries = [f"SELECT * FROM logs WHERE EventID={i}" for i in (1, 2)]
    analysis_cache.warm([{"rule": queries}])
    path = next(cache_dir.glob("analysis-*.json"))
    lines = path.read_bytes().split(b"\n")
    meta = loads(lines[1])
    meta[1][1] = [9]
    lines[1] = dumps(meta)
    path.write_bytes(b"\n".join(lines))
    forget()
    assert analysis_cache.warm([{"rule": queries[:1] if subset else queries}]) is False
    assert sqlscan.scan_query(queries[0]).eventids == {1}


@pytest.mark.parametrize("damage", [
    b"", b"{", b'{"format": 99}', b'{"format": 4, "count": 0}', b'{"format": 4, "count": 1}',
    b'\n[null, [null, ["1"], [], [], false], null, null]\nnull',
    b'\n[null, [null, null, [], [], "no"], null, null]\nnull',
    b'\n[null, null]\nnull',
])
def test_a_damaged_file_is_ignored_and_rewritten(cache_dir, damage):
    rules = [{"title": "t", "rule": ["SELECT * FROM logs WHERE Image LIKE '%\\\\cmd.exe' AND EventID=1"]}]
    forget()
    analysis_cache.warm(rules)
    path = next(cache_dir.glob("analysis-*.json"))
    expected = snapshot(prefilter.rule_queries(rules))
    if damage.startswith(b"\n"):
        write_checksummed_payload(path, damage[1:])
    else:
        path.write_bytes(damage)
    forget()
    assert analysis_cache.warm(rules) is False
    assert snapshot(prefilter.rule_queries(rules)) == expected
    forget()
    assert analysis_cache.warm(rules) is True


def test_the_key_follows_the_queries_and_the_cache_can_be_turned_off(cache_dir, monkeypatch):
    one = analysis_cache.cache_key(("SELECT * FROM logs WHERE a='x'",))
    assert one != analysis_cache.cache_key(("SELECT * FROM logs WHERE a='y'",))
    assert one == analysis_cache.cache_key(("SELECT * FROM logs WHERE a='x'",))
    monkeypatch.setenv("ZIRCOLITE_NO_CACHE", "1")
    assert analysis_cache.enable() is None
    assert analysis_cache.ENV_DIRECTORY not in os.environ
    assert analysis_cache.warm([{"rule": ["SELECT * FROM logs WHERE a='x'"]}]) is False
    assert not list(cache_dir.glob("analysis-*.json"))


def test_a_library_caller_never_touches_the_disk(tmp_path, monkeypatch):
    monkeypatch.delenv(analysis_cache.ENV_DIRECTORY, raising=False)
    monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(tmp_path))
    assert analysis_cache.warm([{"rule": ["SELECT * FROM logs WHERE a='x'"]}]) is False
    assert not list(tmp_path.iterdir())


def test_a_damaged_plan_is_recomputed_when_first_asked_for(cache_dir):
    rules = [{"title": "t", "rule": ["SELECT * FROM logs WHERE Image LIKE '%\\\\cmd.exe' AND EventID=1"]}]
    forget()
    analysis_cache.warm(rules)
    text = sqlscan.normalize_rule_sql(rules[0]["rule"][0])
    expected = prefilter._plan_for(text)
    path = next(cache_dir.glob("analysis-*.json"))
    _, meta, _plan = path.read_bytes().split(b"\n")
    write_checksummed_payload(path, meta + b'\n[null, 99999, ["literal", ["image", "cmd"]], 0]')
    forget()
    assert analysis_cache.warm(rules) is True
    assert text in prefilter._PENDING_PLANS
    assert prefilter._plan_for(text) == expected
    assert text not in prefilter._PENDING_PLANS


def write_ruleset(path, statements):
    path.write_bytes(dumps([{"title": f"r{i}", "rule": [sql]} for i, sql in enumerate(statements)]))
    return path


def test_a_seeded_file_serves_every_selection_of_its_rulesets(cache_dir, tmp_path_factory, monkeypatch):
    a = "SELECT * FROM logs WHERE Image LIKE '%editor.exe'"
    b = "SELECT * FROM logs WHERE EventID=2"
    c = "  SELECT * FROM logs WHERE Channel='x'; "
    expected = snapshot((a, b, c))
    forget()
    rules = tmp_path_factory.mktemp("rules")
    one = write_ruleset(rules / "rules_one.json", [a, b])
    two = write_ruleset(rules / "rules_two.json", [c, b])
    seeded = analysis_cache.seed([two, one])
    assert seeded.parent == cache_dir
    assert analysis_cache.seed([one, two]) == seeded
    forget()

    def refuse(queries):
        raise AssertionError(f"analysed {queries}")

    monkeypatch.setattr(analysis_cache, "_analyse", refuse)
    # Whole rulesets, a filtered rule and a mix of both: none is the seeded selection.
    for selection in ([{"rule": [a]}, {"rule": [b]}], [{"rule": [c]}], [{"rule": [b]}, {"rule": [c]}]):
        assert analysis_cache.warm(selection) is True
        assert snapshot((a, b, c)) == expected
        forget()


@pytest.mark.parametrize("problem", ["no statements", "not a ruleset", "unwritable", "cache off"])
def test_seeding_raises_instead_of_shipping_no_file(cache_dir, tmp_path_factory, monkeypatch, problem):
    rules = tmp_path_factory.mktemp("rules")
    ruleset = write_ruleset(rules / "rules_one.json", ["SELECT * FROM logs WHERE EventID=1"])
    directory = None
    if problem == "no statements":
        ruleset = write_ruleset(ruleset, [])
    elif problem == "not a ruleset":
        ruleset.write_bytes(b'{"rule": []}')
    elif problem == "unwritable":
        directory = rules / "taken"
        directory.write_bytes(b"")
    else:
        monkeypatch.setenv("ZIRCOLITE_NO_CACHE", "1")
    with pytest.raises((ValueError, OSError)):
        analysis_cache.seed([ruleset], directory)
    assert not list(cache_dir.glob("analysis-*.json"))


def test_bundled_source_digest_matches_source_fingerprint(tmp_path, monkeypatch):
    expected = analysis_cache._code_fingerprint()
    digest = analysis_cache.source_digest()
    assert len(digest) == 64
    assert all(char in "0123456789abcdef" for char in digest)

    (tmp_path / analysis_cache.FINGERPRINT_FILENAME).write_text(digest + "\n", encoding="utf-8")
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    monkeypatch.setattr(analysis_cache, "source_digest", lambda: (_ for _ in ()).throw(OSError("frozen")))

    assert analysis_cache._code_fingerprint() == expected


@pytest.mark.parametrize("content", [None, "", "not-hex", "A" * 64, "0" * 63])
def test_missing_or_corrupt_bundled_fingerprint_falls_back_to_executable(tmp_path, monkeypatch, content):
    source_fp = analysis_cache._code_fingerprint()
    if content is not None:
        (tmp_path / analysis_cache.FINGERPRINT_FILENAME).write_text(content, encoding="utf-8")
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    monkeypatch.setattr(analysis_cache, "source_digest", lambda: (_ for _ in ()).throw(OSError("frozen")))

    assert analysis_cache._bundled_source_digest() is None
    fallback = analysis_cache._code_fingerprint()
    assert len(fallback) == 32
    assert fallback != source_fp


def test_warm_recovers_from_readonly_fallback_without_mutating_it(cache_dir, tmp_path_factory, monkeypatch):
    a = "SELECT * FROM logs WHERE Image LIKE '%editor.exe'"
    b = "SELECT * FROM logs WHERE EventID=2"
    shipped_root = tmp_path_factory.mktemp("shipped")
    shipped_cache = shipped_root / "cache"
    ruleset = write_ruleset(tmp_path_factory.mktemp("rules") / "rules_one.json", [a, b])
    seeded = analysis_cache.seed([ruleset], shipped_cache)
    before_bytes = seeded.read_bytes()
    before_mtime = seeded.stat().st_mtime_ns
    forget()

    monkeypatch.setattr(assets, "asset_roots", lambda: [shipped_root])
    monkeypatch.setattr(analysis_cache, "_analyse", lambda q: (_ for _ in ()).throw(AssertionError(f"analysed {q}")))

    assert analysis_cache.warm([{"rule": [a]}]) is True
    assert len(list(cache_dir.glob("analysis-*.json"))) == 1
    assert list(shipped_cache.iterdir()) == [seeded]
    assert seeded.read_bytes() == before_bytes
    assert seeded.stat().st_mtime_ns == before_mtime


def test_warm_recovers_from_fallback_when_active_cache_is_unwritable(tmp_path_factory, monkeypatch):
    a = "SELECT * FROM logs WHERE EventID=1"
    shipped_root = tmp_path_factory.mktemp("shipped")
    ruleset = write_ruleset(tmp_path_factory.mktemp("rules") / "rules_one.json", [a])
    analysis_cache.seed([ruleset], shipped_root / "cache")
    forget()

    blocked = tmp_path_factory.mktemp("blocked") / "not-a-dir"
    blocked.write_bytes(b"")
    monkeypatch.delenv("ZIRCOLITE_NO_CACHE", raising=False)
    monkeypatch.setenv("ZIRCOLITE_CACHE_DIR", str(blocked))
    analysis_cache.enable()
    monkeypatch.setattr(assets, "asset_roots", lambda: [shipped_root])
    monkeypatch.setattr(analysis_cache, "_analyse", lambda q: (_ for _ in ()).throw(AssertionError(f"analysed {q}")))

    assert analysis_cache.warm([{"rule": [a]}]) is True
    assert sqlscan.scan_query(a).eventids == {1}


def test_warm_ignores_damaged_fallback_file_and_recomputes(cache_dir, tmp_path_factory, monkeypatch):
    shipped_root = tmp_path_factory.mktemp("shipped")
    shipped_cache = shipped_root / "cache"
    shipped_cache.mkdir()
    (shipped_cache / "analysis-0000.json").write_bytes(b"corrupt")
    forget()

    monkeypatch.setattr(assets, "asset_roots", lambda: [shipped_root])
    query = "SELECT * FROM logs WHERE EventID=1"

    assert analysis_cache.warm([{"rule": [query]}]) is False
    assert sqlscan.scan_query(query).eventids == {1}


def test_warm_respects_no_cache_and_library_mode_even_with_fallback(tmp_path_factory, monkeypatch):
    a = "SELECT * FROM logs WHERE EventID=1"
    shipped_root = tmp_path_factory.mktemp("shipped")
    ruleset = write_ruleset(tmp_path_factory.mktemp("rules") / "rules_one.json", [a])
    analysis_cache.seed([ruleset], shipped_root / "cache")
    forget()
    monkeypatch.setattr(assets, "asset_roots", lambda: [shipped_root])

    monkeypatch.delenv(analysis_cache.ENV_DIRECTORY, raising=False)
    assert analysis_cache.warm([{"rule": [a]}]) is False
    assert not sqlscan._SCANS

    monkeypatch.setenv("ZIRCOLITE_NO_CACHE", "1")
    assert analysis_cache.enable() is None
    assert analysis_cache.warm([{"rule": [a]}]) is False
    assert not sqlscan._SCANS


def test_seed_is_idempotent_and_incremental(cache_dir, tmp_path_factory, monkeypatch):
    a = "SELECT * FROM logs WHERE EventID=1"
    b = "SELECT * FROM logs WHERE EventID=2"
    c = "SELECT * FROM logs WHERE EventID=3"
    rules_dir = tmp_path_factory.mktemp("rules")
    one = write_ruleset(rules_dir / "rules_one.json", [a, b])
    two = write_ruleset(rules_dir / "rules_two.json", [c])

    first_path = analysis_cache.seed([one])
    forget()

    analysed = []
    real_analyse = analysis_cache._analyse

    def counted(queries):
        analysed.extend(queries)
        return real_analyse(queries)

    monkeypatch.setattr(analysis_cache, "_analyse", counted)
    assert analysis_cache.seed([one]) == first_path
    assert analysed == []

    forget()
    second_path = analysis_cache.seed([one, two])
    assert second_path != first_path
    assert analysed == [c]
    forget()
    assert analysis_cache.warm([{"rule": [a, b, c]}]) is True


def test_seed_rules_accepts_rule_dicts_and_validates(cache_dir):
    query = "SELECT * FROM logs WHERE EventID=7"
    path = analysis_cache.seed_rules([{"title": "t", "rule": [query]}])
    assert path.parent == cache_dir
    forget()
    assert analysis_cache.warm([{"rule": [query]}]) is True
    assert sqlscan.scan_query(query).eventids == {7}

    with pytest.raises(ValueError, match="no rule statements"):
        analysis_cache.seed_rules([])


class _CountsCompileChecks:
    """A connection that counts the compile checks sent through it."""

    def __init__(self, conn):
        self.conn = conn
        self.checks = 0

    def execute(self, sql, *args):
        self.checks += sql.startswith("EXPLAIN ")
        return self.conn.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self.conn, name)


def _index(rules, columns):
    """The prefilter over a small table with ``columns``, and the checks it made."""
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as conn:
        conn.create_function("regexp", 2, lambda pattern, value: 0)
        conn.execute(f"CREATE TABLE logs(row_id INTEGER PRIMARY KEY, {columns})")
        conn.execute("INSERT INTO logs DEFAULT VALUES")
        counting = _CountsCompileChecks(conn)
        with closing(prefilter.LiteralPrefilter(counting, rules)) as index:
            return sorted(index.plans), counting.checks


COMPILED = [{"rule": [
    "SELECT * FROM logs WHERE Image LIKE '%editor.exe' AND EventID=1",
    "SELECT * FROM logs WHERE NOT User LIKE '%system%' AND Image LIKE '%shell%'",
    "SELECT * FROM logs WHERE Image REGEXP 'needle[0-9]+'",
]}]
COLUMNS = "Image TEXT COLLATE NOCASE, User TEXT COLLATE NOCASE, EventID INTEGER"


def test_a_cached_analysis_spares_the_first_database_its_compile_checks(cache_dir):
    forget()
    expected, checks = _index(COMPILED, COLUMNS)
    assert len(expected) == checks == 3
    for source in ("analysed", "read from disk"):
        forget()
        assert analysis_cache.warm(COMPILED) is (source == "read from disk")
        assert _index(COMPILED, COLUMNS) == (expected, 0), source


@pytest.mark.parametrize("columns, plans", [
    # Nothing to look the user up in: the statement cannot run here as it is.
    ("Image TEXT COLLATE NOCASE, EventID INTEGER", 2),
    # A collation the cached answer says nothing about.
    ("Image TEXT COLLATE RTRIM, User TEXT, EventID INTEGER", 3),
])
def test_a_table_the_cached_check_does_not_cover_is_checked_again(cache_dir, columns, plans):
    analysis_cache.warm(COMPILED)
    kept, checks = _index(COMPILED, columns)
    assert len(kept) == plans
    assert checks == (3 if "RTRIM" in columns else 1)


def test_a_statement_sqlite_refuses_is_never_cached_as_compiling(cache_dir):
    too_deep = "SELECT * FROM logs WHERE Image LIKE '%needle%'" + "".join(f" AND Image != {i}" for i in range(1100))
    rules = [{"rule": [too_deep, *COMPILED[0]["rule"]]}]
    for _ in range(2):
        analysis_cache.warm(rules)
        assert not prefilter._plan_for(sqlscan.normalize_rule_sql(too_deep)).compiles
        plans, checks = _index(rules, COLUMNS)
        assert len(plans) == 3 and checks == 1
        forget()


def test_every_shipped_plan_is_cached_as_compiling(cache_dir):
    rules = loads(RULESET.read_bytes())
    analysis_cache.warm(rules)
    texts = {sqlscan.normalize_rule_sql(query) for query in prefilter.rule_queries(rules)}
    plans = [plan for text in texts if (plan := prefilter._plan_for(text))]
    assert len(plans) > 3000 and all(plan.compiles for plan in plans)


def test_more_columns_than_a_table_holds_are_checked_in_parts(cache_dir):
    rules = [{"rule": [f"SELECT * FROM logs WHERE Field{i} LIKE '%needle%'" for i in range(2500)]}]
    analysis_cache.warm(rules)
    assert all(prefilter._plan_for(query).compiles for query in rules[0]["rule"])


@pytest.mark.parametrize("flag", ["1", "null", '"yes"'])
def test_a_plan_with_a_damaged_compile_answer_is_recomputed(cache_dir, flag):
    rules = [{"rule": COMPILED[0]["rule"][:1]}]
    analysis_cache.warm(rules)
    path = next(cache_dir.glob("analysis-*.json"))
    _, meta, plan = path.read_bytes().split(b"\n")
    assert plan.endswith(b",true]")
    write_checksummed_payload(path, meta + b"\n" + plan[:-len(b"true]")] + flag.encode() + b"]")
    forget()
    assert analysis_cache.warm(rules) is True
    assert prefilter._plan_for(sqlscan.normalize_rule_sql(rules[0]["rule"][0])).compiles is False


def test_another_sqlite_build_reads_none_of_these_answers(cache_dir, monkeypatch):
    analysis_cache.warm(COMPILED)
    forget()
    assert analysis_cache.warm(COMPILED) is True
    forget()
    monkeypatch.setattr(analysis_cache, "_sqlite_build", lambda: b"3.99.0")
    assert analysis_cache.warm(COMPILED) is False
