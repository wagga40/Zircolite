"""How long a value a rule regex may search without a time limit."""

import json
import random
import re
import time
from pathlib import Path

import pytest
import regex

import zircolite.core as core_module
from zircolite import ZircoliteCore
from zircolite.core import _compile_regex, search_form
from zircolite.prefilter import (
    _UNCLOCKED_STEPS,
    _regex_tree,
    _search_steps,
    _Unbounded,
    unclocked_length,
)
from zircolite.sqlscan import scan_query


@pytest.fixture(scope="module")
def shipped_patterns():
    root = Path(__file__).resolve().parent.parent / "rules"
    return sorted({
        pattern
        for path in [*root.glob("rules_*.json"), *root.glob("experimental/*.json")]
        for rule in json.loads(path.read_text(encoding="utf-8"))
        for query in rule.get("rule") or [] if isinstance(query, str)
        for pattern in scan_query(query).regex_patterns
    })


class _Backtracker:
    """Tries every path a backtracking matcher can take, and counts the characters it tests."""

    def __init__(self, value):
        self.value = value
        self.tested = 0

    def _one(self, node, at):
        if isinstance(node, str):
            self.tested += 1
            if at < len(self.value) and (node == "." or self.value[at] == node):
                yield at + 1
        else:
            for branch in node:
                yield from self._sequence(branch, at)

    def _repeat(self, node, least, most, done, at):
        if most is None or done < most:
            for after in self._one(node, at):
                if after > at or done < least:
                    yield from self._repeat(node, least, most, done + 1, after)
        if done >= least:
            yield at

    def _sequence(self, atoms, at):
        if not atoms:
            yield at
            return
        node, least, most = atoms[0]
        for after in self._repeat(node, least, most, 0, at):
            yield from self._sequence(atoms[1:], after)

    def search_everything(self, branches):
        for start in range(len(self.value) + 1):
            for _ in self._one(branches, start):
                pass
        return self.tested


def _random_pattern(rng, depth=2):
    """Alternatives as ``_Backtracker`` walks them, and the same as a pattern."""
    branches, texts = [], []
    for _ in range(rng.choice((1, 1, 1, 2, 3))):
        atoms, text = [], ""
        for _ in range(rng.randint(1, 3)):
            if depth and rng.random() < 0.35:
                node, inner = _random_pattern(rng, depth - 1)
                text += rng.choice(("(", "(?:")) + inner + ")"
            else:
                node = rng.choice("ab.")
                text += node
            least, most, repeat = rng.choice(
                [(1, 1, "")] * 3 + [(0, None, "*"), (1, None, "+"), (0, 1, "?"), (2, 2, "{2}"), (1, 3, "{1,3}"),
                                    (0, 2, "{,2}"), (3, None, "{3,}")])
            atoms.append((node, least, most))
            text += repeat + (rng.choice(("", "?")) if repeat else "")
        branches.append(atoms)
        texts.append(text)
    return branches, "|".join(texts)


def test_the_bound_covers_every_path_a_backtracking_search_takes():
    rng = random.Random(19)  # noqa: S311 -- reproducible test inputs
    bounded = unbounded = tight = 0
    while bounded < 1500:
        branches, pattern = _random_pattern(rng)
        value = "".join(rng.choice("aab") for _ in range(rng.randint(0, 7)))
        try:
            steps = _search_steps(_regex_tree(pattern), len(value))
        except _Unbounded:
            unbounded += 1
            continue
        if steps > 200_000:
            continue
        bounded += 1
        tested = _Backtracker(value).search_everything(branches)
        assert tested <= steps, (pattern, value)
        tight += tested * 20 > steps
    assert unbounded > 50 and tight > 300


@pytest.mark.parametrize("pattern", [
    r"(?:a|aa)+$", r"(a+)+$", r"(a*)*b", r"(?:.*\)){1,}", r"(x+x+)+y", r"(\w+\s?)*$", r"(a|b)*c", r"([a-z]+)*\d",
    r"(?:a?){40}a{40}", r"(a{1,50}){1,30}b", r"((a|b){1,9}){1,9}c", r"(?:(?:ab)*)*c", r"(?:a?b?)+c",
    r'-f(?:.*\)){1,}.*"',
])
def test_a_pattern_that_can_run_away_is_always_timed(pattern):
    regex.compile(pattern)
    assert unclocked_length(pattern) == 0


@pytest.mark.parametrize("pattern", [
    r"(a)\1", r"(?=a+)b", r"(?!a)b", r"(?<=a)b", r"(?<!a)b", r"(?P<x>a)(?P=x)", r"a{e<=1}b", r"(?r)ab", r"(?V1)ab",
    r"(?x)a b", r"(?i-s:a)", r"\p{L}", r"[[a-z]--[b]]x", r"a(*SKIP)b", r"(?R)?a", r"a\Kb", r"\Gab", r"(?>a+)b", r"a{}",
    r"(?#note)a", r"(?|a|b)", "a" * 5000, "(" * 2000 + "a" + ")" * 2000,
])
def test_a_pattern_the_reader_does_not_model_is_always_timed(pattern):
    assert unclocked_length(pattern) == 0


def test_the_longer_the_value_the_fewer_the_repeats_it_may_meet():
    lengths = [unclocked_length(pattern) for pattern in
               (r"\.exe$", r"a.*b", r"a.*b.*c", r"a.*b.*c.*d", r"a.*b.*c.*d.*e.*f")]
    assert lengths == sorted(lengths, reverse=True) and lengths[0] >= 32768 and lengths[-1] < 32
    assert unclocked_length(r"(?i)\.(docx?|pdf|xlsx?)\.(exe|zip)$") > 1000


def test_a_large_class_and_a_high_minimum_count_for_what_they_cost():
    small, large = r"a[bc]d", "a[" + "".join(chr(0x4E00 + 2 * i) for i in range(3000)) + "]d"
    assert unclocked_length(large) * 20 < unclocked_length(small)
    steps = _search_steps(_regex_tree(r"(?:\b){500,}a"), 1)
    assert steps >= 500


def test_shipped_patterns_finish_quickly_on_hostile_values_within_their_length(shipped_patterns):
    """The longest value searched without a limit must cost next to nothing of the second it could have had."""
    rng = random.Random(3)  # noqa: S311 -- reproducible test inputs
    lengths = {pattern: unclocked_length(search_form(pattern)) for pattern in shipped_patterns}
    assert sum(length > 0 for length in lengths.values()) > len(lengths) / 2 > 100
    slowest = 0.0
    for pattern, length in lengths.items():
        if not length:
            continue
        compiled, length = _compile_regex(pattern), min(length, 50_000)
        pieces = [piece for piece in re.split(r"[^\w .,/:%$-]+", re.sub(r"\\[dDwWsSbB]", "a", pattern).replace("\\", ""))
                  if piece] + list("a0 `)('\"-\\.{}") + ["{0}", "`a", "set&&set"]
        repeated = [rng.choice(pieces) for _ in range(3)] + ["".join(rng.sample(pieces, 2)) for _ in range(3)]
        values = [(piece * (length // len(piece) + 1))[:length] for piece in repeated]
        values.append("".join(rng.choices(pieces, k=length))[:length])
        for value in values:
            began = time.process_time()
            compiled.search(value)
            slowest = max(slowest, time.process_time() - began)
    # Some 4 ms on a laptop; the limit is one second.
    assert slowest < 0.25


class _Recording:
    """Stands for a compiled pattern and notes the limit each search was given."""

    def __init__(self, pattern):
        self.compiled = regex.compile(pattern)

    def search(self, value, timeout=None):
        self.limits.append((len(value), timeout))
        return self.compiled.search(value, timeout=timeout)


def test_only_longer_values_are_searched_under_the_time_limit(field_mappings_file, test_logger, monkeypatch):
    pattern = r"needle.*thread.*pin"
    length = unclocked_length(pattern)
    assert 32 <= length < 1000
    monkeypatch.setattr(_Recording, "limits", [], raising=False)
    monkeypatch.setattr(core_module, "_compile_regex", _Recording)
    core_module._rule_search.cache_clear()
    zircore = ZircoliteCore(config=field_mappings_file, logger=test_logger)
    try:
        zircore.execute_query("CREATE TABLE logs (v TEXT)")
        head = "needle thread pin"
        zircore.db_connection.executemany(
            "INSERT INTO logs VALUES (?)", [(head.ljust(size),) for size in (20, length, length + 1, 5000)])
        found = zircore.execute_select_query(f"SELECT * FROM logs WHERE v REGEXP '{pattern}'", rule_title="Rule")
    finally:
        zircore.close()
        core_module._rule_search.cache_clear()
    assert len(found) == 4
    budget = core_module.REGEX_TIMEOUT_SECONDS
    assert _Recording.limits == [(20, None), (length, None), (length + 1, budget), (5000, budget)]


def test_a_long_value_still_runs_out_of_time_on_a_harmless_looking_pattern(
    field_mappings_file, test_logger, monkeypatch
):
    monkeypatch.setattr(core_module, "REGEX_TIMEOUT_SECONDS", 0.05)
    zircore = ZircoliteCore(config=field_mappings_file, logger=test_logger)
    try:
        zircore.execute_query("CREATE TABLE logs (v TEXT)")
        zircore.db_connection.executemany("INSERT INTO logs VALUES (?)", [("abc" * 4000,), ("a b c d",)])
        found = zircore.execute_select_query(
            "SELECT * FROM logs WHERE v REGEXP 'a.*b.*c.*d'", rule_title="Cubic Rule")
        assert [row["v"] for row in found] == ["a b c d"]
        assert zircore.regex_timeouts == {"Cubic Rule": 1}
    finally:
        zircore.close()


def test_the_step_budget_leaves_a_wide_margin():
    """At a slow 100 ns a step, still a tenth of the limit."""
    assert _UNCLOCKED_STEPS * 100e-9 <= core_module.REGEX_TIMEOUT_SECONDS / 10
