"""Flattening kernel, also compiled as ``zircolite._flatten_native``.

The Python module is the reference implementation. Both builds use the same
scalar rules and keep transforms in the existing RestrictedPython sandbox.

Annotations are C types in the compiled build, which takes no subclass for them.
Only containers this package makes carry one; whatever comes from an event is
``Any``, or a reader's OrderedDict would fail in one build and not the other.
``flatten_kernel.pxd`` types what annotations cannot: ``LiteralMatcher``, whose
loops run on every byte of the values it reads.
"""

import sys
from array import array
from typing import Any

from .utils import (
    _EXCLUDED_SENTINEL,
    _NON_ALNUM_RE,
    _normalize_scalar,
    is_oversized_integer,
    parse_timestamp,
)

# Path trie entries kept before starting over, as the lru_cache it replaced did.
_MAX_PATH_TRIE_ENTRIES = 10000


def batch_runs(batch: list[Any]) -> tuple[frozenset[str], list[tuple[frozenset[str], list[Any]]]]:
    """Discover the schema and consecutive runs of like fields together.

    The nonempty batch is already bounded. Its order determines both row IDs
    and spelling positions, so a returning shape starts a new run.
    """
    first = frozenset(batch[0])
    keys = batch[0].keys()
    run = [batch[0]]
    runs = [(first, run)]
    columns: set[str] | None = None
    for i in range(1, len(batch)):
        event = batch[i]
        event_keys = event.keys()
        if event_keys == keys:
            run.append(event)
            continue
        keys = event_keys
        shape = frozenset(event)
        if columns is None:
            columns = set(first)
        columns.update(shape)
        run = [event]
        runs.append((shape, run))
    return first if columns is None else frozenset(columns), runs


def join_unnamed_event_data(event_dict: Any) -> None:
    """Store an event's unnamed ``<Data>`` values as one string, in place.

    Application-log sources such as MsiInstaller, MSSQL or classic
    PowerShell write their payload as unnamed ``<Data>`` elements, which
    pyevtx-rs reads as ``{"#text": [...]}`` and the XML reader as a list.
    Flattened as they are, either would become the repr of a Python list,
    with every backslash doubled, which rules on ``Data`` cannot match
    reliably. The values are joined with newlines instead: every such rule
    tests ``Data|contains``, which then holds when any one value does.
    Message gets the same text unless the event has one of its own, for the
    rules that read it there.
    """
    event = event_dict.get("Event") if isinstance(event_dict, dict) else None
    section = event.get("EventData") if isinstance(event, dict) else None
    if not isinstance(section, dict):
        return
    data = section.get("Data")
    if isinstance(data, dict) and data.keys() == {"#text"}:
        data = data["#text"]
        values = data if isinstance(data, list) else [data]
    elif isinstance(data, list):
        values = data
    else:
        return
    joined = "\n".join(["" if value is None else str(value) for value in values])
    section["Data"] = joined
    section.setdefault("Message", joined)


def _process_leaf(
    self,
    cached: Any,
    last_part: Any,
    obj: Any,
    json_line: dict[str, Any],
    split_fields: dict[str, Any] | None,
    useless_values: frozenset,
    aliases_get: Any,
    field_split_list_get: Any,
    transforms_baked: dict,
    transforms_get: Any,
    transforms_enabled: bool,
    enabled_transforms_set: frozenset | None,
    chosen_input: str,
    ignore_source_condition: bool,
    discovered_fields: dict,
    field_types: dict,
    transform_value: Any,
    seen_leaf_keys: set,
    seen_real_keys: set,
    real_fields_lower: set,
) -> dict[str, Any] | None:
    """Handle a field with an alias, split rule or transform; plain leaves bypass this."""
    raw_field_name, mapped_key = cached
    value: Any
    if type(obj) is str:
        value = obj
    elif isinstance(obj, list):
        value = str(obj)
    elif obj is True or obj is False:
        value = "true" if obj else "false"
    else:
        value = obj
    if value in useless_values:
        return split_fields
    key = mapped_key

    alias_key = aliases_get(key)
    alias_raw = aliases_get(raw_field_name)
    split_config = field_split_list_get(
        raw_field_name
    ) or field_split_list_get(key)
    keys = [key]
    if alias_key is not None:
        keys.append(alias_key)
    if alias_raw is not None:
        keys.append(alias_raw)
    transformed_keys: set | None = None
    transformed_values: dict[str, Any] = {}
    # An empty value has nothing to transform, and some transforms would
    # turn it into a score or a label that no event carried.
    if transforms_baked and transforms_enabled and value != "":
        transform_fields = (key,) if key == raw_field_name else (key, raw_field_name)
        for field_name in transform_fields:
            field_transforms = transforms_get(field_name)
            if field_transforms:
                for transform in field_transforms:
                    alias_name = transform.alias_name
                    if enabled_transforms_set is not None:
                        # Non-alias transforms have an empty alias_name;
                        # enabled_transforms and categories name them by field
                        if (alias_name or field_name) not in enabled_transforms_set:
                            continue
                    else:
                        if not transform.enabled:
                            continue
                    if (
                        not ignore_source_condition
                        and chosen_input not in transform.source_condition
                    ):
                        continue
                    transform_code = transform.code
                    if transform.alias:
                        keys.append(alias_name)
                        if transformed_keys is None:
                            transformed_keys = set()
                        transformed_keys.add(alias_name)
                        transformed_values[alias_name] = transform_value(
                            transform_code, value
                        )
                    else:
                        value = transform_value(transform_code, value)
    if split_config:
        try:
            separator = split_config["separator"]
            equal_sign = split_config["equal"]
            # One malformed pair must not cost the remaining ones: split
            # on the first separator only and skip pairs that have none.
            for split_field in value.split(separator):
                k, found, v = split_field.partition(equal_sign)
                if not found:
                    continue
                # The pair names a column from log content, so it gets
                # the same treatment as any other field name.
                if not (k.isascii() and k.isalnum()):
                    k = _NON_ALNUM_RE.sub("", k)
                if k:
                    if split_fields is None:
                        split_fields = {}
                    split_fields[k] = v
        except (KeyError, AttributeError) as exc:
            # A missing separator/equal key or a non-string value drops
            # every derived column, and every hash-based IOC rule then
            # matches nothing. Say so once per field rather than never.
            if last_part not in self._failed_splits:
                self._failed_splits.add(last_part)
                self.logger.warning(
                    f"[yellow]   [!] Cannot split field "
                    f"[cyan]{last_part}[/]: {exc}; no derived field "
                    f"will be created for it[/]"
                )
    for k in keys:
        if transformed_keys is not None and k in transformed_keys:
            final_value = transformed_values[k]
        else:
            final_value = value
        if type(final_value) is not str:
            if is_oversized_integer(final_value):
                self.rounded_integer_fields.add(k)
            final_value = _normalize_scalar(final_value)
        json_line[k] = final_value
        if k not in seen_real_keys:
            key_lower = k.lower()
            real_fields_lower.add(key_lower)
            seen_real_keys.add(k)
            if k not in seen_leaf_keys:
                if key_lower not in discovered_fields:
                    discovered_fields[key_lower] = k
                    field_types[k] = (
                        "INTEGER COLLATE NOCASE" if isinstance(final_value, int) else
                        "NUMERIC COLLATE NOCASE" if isinstance(final_value, float) else
                        "TEXT COLLATE NOCASE"
                    )
                seen_leaf_keys.add(k)
    return split_fields


def flatten_event(self, event_dict: Any, filename: str) -> dict | None:
    """
    Flatten a single event dictionary and track discovered fields.
    Returns flattened dict or None if filtered out.
    """
    join_unnamed_event_data(event_dict)
    # Add metadata
    event_dict["OriginalLogfile"] = filename

    # Cache references for hot loop (local vars are faster than attribute access)
    useless_values = self.useless_values
    # Looking a value up in the set hashes it, and a rendered message runs to
    # kilobytes. With the default configuration only null is useless, which a
    # plain leaf can tell without hashing anything.
    useless_null = None in useless_values
    useless_others = len(useless_values) > useless_null
    aliases_get = self.aliases.get
    field_split_list_get = self.field_split_list.get
    transforms_baked = self._transforms_baked
    transforms_get = transforms_baked.get
    transforms_enabled = self.transforms_enabled
    enabled_transforms_set = self.enabled_transforms_set
    chosen_input = self.chosen_input
    ignore_source_condition = self._ignore_source_condition
    discovered_fields = self.discovered_fields
    field_types = self.field_types
    transform_value = self._transform_value
    resolve_path = self._resolve_path
    if self._path_trie_entries > _MAX_PATH_TRIE_ENTRIES:
        self._path_trie.clear()
        self._path_trie_entries = 0
    trie = self._path_trie
    special_fields = self._special_fields
    seen_leaf_keys = self._seen_leaf_keys
    seen_real_keys = self._seen_real_keys
    real_fields_lower = self._real_fields_lower
    _sentinel = _EXCLUDED_SENTINEL

    # Result dict
    json_line: dict[str, Any] = {}
    # Allocated lazily when a split rule actually emits a pair
    split_fields: dict[str, Any] | None = None

    # Descend through the event tree beside the path trie. A trie node maps
    # each key to [dotted path, resolved leaf, nested node, plain column, seen],
    # filled the first time the key is met there, so a field seen before costs
    # dict lookups rather than a new path string and a cache lookup keyed by it.
    # The plain column is the leaf's name when nothing but storing its value is
    # asked of it: no alias, split rule or transform. Nearly every leaf is one,
    # and is stored here rather than through a call. The fifth slot remembers
    # that schema and real-field bookkeeping already ran for that trie entry.
    # Only dicts are ever pushed, so every popped node is one.
    node: dict
    entry: list | None
    stack: list[tuple[Any, dict, str]] = [(event_dict, trie, "")]
    while stack:
        obj, node, raw_path = stack.pop()
        for k, v in obj.items():
            entry = node.get(k)
            if entry is None:
                entry = [f"{raw_path}.{k}" if raw_path else k, None, None, None, False]
                node[k] = entry
                self._path_trie_entries += 1
            if type(v) is not str and isinstance(v, dict):
                child = entry[2]
                if child is None:
                    child = entry[2] = {}
                stack.append((v, child, entry[0]))
                continue
            cached = entry[1]
            if cached is None:
                cached = entry[1] = resolve_path(entry[0], k)
                if cached is not _sentinel and cached[1] not in special_fields and cached[0] not in special_fields:
                    entry[3] = cached[1]
            key = entry[3]
            if key is None:
                if cached is not _sentinel:
                    split_fields = _process_leaf(
                        self,
                        cached,
                        k,
                        v,
                        json_line,
                        split_fields,
                        useless_values,
                        aliases_get,
                        field_split_list_get,
                        transforms_baked,
                        transforms_get,
                        transforms_enabled,
                        enabled_transforms_set,
                        chosen_input,
                        ignore_source_condition,
                        discovered_fields,
                        field_types,
                        transform_value,
                        seen_leaf_keys,
                        seen_real_keys,
                        real_fields_lower,
                    )
                continue
            value: Any
            if type(v) is str:
                value = v
                if useless_others and value in useless_values:
                    continue
                is_int = False
            else:
                if isinstance(v, list):
                    value = str(v)
                elif v is True or v is False:
                    # SQLite has no boolean type and Sigma rules compare against the
                    # lowercase JSON spelling, so storing 1/0 makes them unmatchable.
                    value = "true" if v else "false"
                else:
                    value = v
                if value is None:
                    if useless_null:
                        continue
                elif useless_others and value in useless_values:
                    continue
                is_int = isinstance(value, int)
                if is_int and not -(1 << 63) <= value < (1 << 63):
                    # Past SQLite's INTEGER range; stored as REAL
                    self.rounded_integer_fields.add(key)
                    value = float(value)
                    is_int = False
            json_line[key] = value
            if not entry[4]:
                if key not in seen_leaf_keys:
                    key_lower = key.lower()
                    if key_lower not in discovered_fields:
                        discovered_fields[key_lower] = key
                        # NUMERIC keeps floats numeric without forcing later
                        # 64-bit integers through REAL's lossy float conversion.
                        field_types[key] = (
                            "INTEGER COLLATE NOCASE" if is_int else
                            "NUMERIC COLLATE NOCASE" if isinstance(value, float) else
                            "TEXT COLLATE NOCASE"
                        )
                    seen_leaf_keys.add(key)
                if key not in seen_real_keys:
                    real_fields_lower.add(key.lower())
                    seen_real_keys.add(key)
                entry[4] = True

    if split_fields:
        # A pair inside a field value must not stand in for a field the event
        # really carries: a Hashes of "MD5=x,Image=benign.exe" would otherwise
        # replace Image. SQLite column names ignore case, so neither may a
        # different spelling of one.
        taken: set[str] | None = None
        for k, v in split_fields.items():
            key_lower = k.lower()
            if key_lower in real_fields_lower:
                if taken is None:
                    taken = {jk.lower() for jk in json_line}
                if key_lower in taken:
                    continue
            json_line[k] = v
            if k not in seen_leaf_keys:
                if key_lower not in discovered_fields:
                    discovered_fields[key_lower] = k
                    field_types[k] = "TEXT COLLATE NOCASE"
                seen_leaf_keys.add(k)

    # Time filtering (with pre-parsed bounds)
    if self._has_time_filter:
        # Use configured time_field or auto-detect
        effective_time_field = self.time_field

        # Auto-detect timestamp field if not found or not set
        if not effective_time_field or effective_time_field not in json_line:
            if effective_time_field and not self._timefield_warned:
                self._timefield_warned = True
                self.logger.warning(
                    f"[yellow]Configured time field '{effective_time_field}' not found in event; "
                    f"falling back to auto-detection. Time filters (--after/--before) "
                    f"may not apply as expected.[/]"
                )
            if self._detected_time_field and self._detected_time_field in json_line:
                effective_time_field = self._detected_time_field
            elif self._timestamp_auto_detect:
                detected = self._detect_timestamp_field(json_line)
                if detected is not None:
                    self._detected_time_field = detected
                    effective_time_field = detected
                    self.logger.debug(f"Auto-detected timestamp field: {detected}")

        if effective_time_field:
            ts_value = json_line.get(effective_time_field)
            if ts_value is not None:
                # Bounds are inclusive. An unparsable timestamp keeps the
                # event: dropping it would hide data behind a format quirk.
                moment = parse_timestamp(ts_value)
                if (
                    moment is not None
                    and self._time_after is not None
                    and self._time_before is not None
                    and not (self._time_after <= moment <= self._time_before)
                ):
                    self._events_time_filtered_count += 1
                    return None

    return json_line


def source_values(event: Any) -> str:
    """Keyword search text: every decoded scalar, keys in order, one per line.

    The backend's ``source-values-v1`` representation, built before mapping or
    flattening. Iterative, and indifferent to key names: what an event contains
    must never be a reason to drop it.
    """
    values: list[str] = []
    stack: list[Any] = [event]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key in sorted(node, reverse=True):
                stack.append(node[key])
        elif isinstance(node, (list, tuple)):
            stack.extend(reversed(node))
        elif isinstance(node, str):
            values.append(node)
        elif isinstance(node, bool):
            values.append("true" if node else "false")
        elif node is not None and isinstance(node, (int, float)):
            values.append(str(node))
    return "\n".join(values)


def event_filter_values(event_dict: Any, channel_plan: dict, channel_hint: Any,
                        eventid_plan: dict, eventid_hint: Any) -> tuple:
    """Channel and EventID of a raw event for the event filter, failing open.

    Returns ``(channel, channel_hint, eventid, eventid_hint)``: a non-empty
    string or None, an int or None, and for each the path that produced it
    (the hint passed in when none did). See ``_filter_value``.
    """
    if not isinstance(event_dict, dict):
        # A JSON line can hold any value; it is not this filter's to drop
        return None, channel_hint, None, eventid_hint
    channel, channel_hint = _filter_value(event_dict, channel_plan, channel_hint, False)
    eventid, eventid_hint = _filter_value(event_dict, eventid_plan, eventid_hint, True)
    return channel, channel_hint, eventid, eventid_hint


def event_is_wanted(event_dict: Any, evtx_paths: bool, channel_plan: dict, eventid_plan: dict,
                    bounds: tuple) -> bool:
    """``EventFilter.should_process_event`` for a raw event, read and decided in one call.

    ``bounds`` is ``EventFilter.bounds``. ``evtx_paths`` says that below
    ``Event`` only the usual ``System`` paths are configured, so an event with
    no other top-level key can be read there directly. Anything but a plain
    Channel and EventID takes the general reader.
    """
    channel: Any = None
    eventid: Any = None
    if evtx_paths and type(event_dict) is dict and len(event_dict) == 1:
        event = event_dict.get("Event")
        system = event.get("System") if type(event) is dict else None
        if type(system) is dict:
            channel = system.get("Channel")
            eventid = system.get("EventID")
            if type(eventid) is dict:
                eventid = eventid.get("#text")
            if type(eventid) is str:
                try:
                    eventid = int(eventid)
                except ValueError:
                    eventid = None
    if type(channel) is not str or not channel or type(eventid) is not int:
        channel, _, eventid, _ = event_filter_values(event_dict, channel_plan, None, eventid_plan, None)
    channels, eventids = bounds
    if channels:
        if channel is None:
            return True
        allowed = channels.get(channel)
        if allowed is None:
            allowed = channels.get(channel.lower())
            if allowed is None:
                return False
        return allowed is True or eventid is None or eventid in allowed
    return eventids is None or eventid is None or eventid in eventids


def _filter_value(event_dict: Any, field_plan: dict, hint: Any, eventid: bool) -> tuple:
    """A value read from every configured path, failing open.

    ``field_plan`` holds the configured paths grouped by top-level key. The
    filter runs before flattening, so it cannot read the column the rules
    query: when an event carries several of these paths, which one ends up in
    that column is decided by the flattener's traversal order and the field
    mappings, not by the configured order. So every path is read, and if two
    present paths disagree, or one holds an unusable value, the result is
    None and the filter keeps the event rather than discard it on a value no
    rule would have seen. An empty value does not count as found, and a
    previous winner (the hint) never changes the result on mixed-schema
    inputs; it is only kept for callers.

    XML-derived events carry values as {"#text": ...}. A channel must be a
    non-empty string and an EventID must convert to an int, the types the
    filter's set membership test needs.
    """
    found = None
    winner = hint
    # Most paths are absent at their top-level key: walk whichever is shorter,
    # the event's top-level keys (one for EVTX) or the configured ones.
    keys = event_dict if len(event_dict) < len(field_plan) else field_plan
    for key in keys:
        entries = field_plan.get(key)
        if entries is None:
            continue
        node = event_dict.get(key)
        if node is None:
            continue
        for rest, path in entries:
            raw = node
            for part in rest:
                if not isinstance(raw, dict):
                    raw = None
                    break
                raw = raw.get(part)
                if raw is None:
                    break
            if raw is None or raw == "":
                continue
            if isinstance(raw, dict):
                raw = raw.get("#text")
            value: Any
            if eventid:
                if type(raw) is int:
                    value = raw
                else:
                    try:
                        value = int(raw) if raw is not None else None
                    except (ValueError, TypeError):
                        value = None
            else:
                value = raw if isinstance(raw, str) and raw else None
            if value is None or (found is not None and value != found):
                return None, winner
            if found is None:
                found = value
                winner = path
    return found, winner


def index_values(scan: Any, row_ids: tuple, values: tuple) -> int:
    """Add the literals in one batch of a column's values to the prefilter's index.

    ``scan`` is the column's ``prefilter._ColumnScan``. Returns how many rows
    were added to its bitmaps, one per literal found. A value that is not text
    can match a rule through SQLite's conversions, so its row stays uncertain.
    """
    cache = scan.cache
    matches = cache.matches
    recent = cache.values
    touch = recent.move_to_end
    short_values: dict = scan.short_values
    long_values = scan.long_values
    evicted: list = scan.evicted
    resolve = scan.resolve
    uncertain = scan.uncertain.add
    near_bytes = scan.near_bytes
    long_max_bytes = scan.long_max_bytes
    added = 0
    previous: Any = None
    adders: tuple = ()
    for i, value in enumerate(values):
        if value is None:
            continue
        if type(value) is not str:
            uncertain(row_ids[i])
            added += 1
            continue
        if previous is None or value != previous:
            size = len(value)
            kept = False
            if size <= 1024:
                found = short_values.get(value)
                if found is not None:
                    adders = found
                    kept = True
                    if len(recent) >= 384 or cache.bytes >= near_bytes:
                        touch(value)
                else:
                    adders = resolve(matches(value, _evicted=evicted))
                    if evicted:
                        for old in evicted:
                            short_values.pop(old, None)
                        evicted.clear()
                    if value in recent:
                        short_values[value] = adders
                        kept = True
            elif size <= 16384 and long_max_bytes > 0:
                found = long_values.get(value)
                if found is not None:
                    long_values.move_to_end(value)
                    adders = found[0]
                    kept = True
                else:
                    adders = resolve(matches(value))
                    cost = sys.getsizeof(value) + sys.getsizeof(adders) + 256
                    if cost <= long_max_bytes:
                        while long_values and (len(long_values) >= 8 or scan.long_bytes + cost > long_max_bytes):
                            _, (_, freed) = long_values.popitem(last=False)
                            scan.long_bytes -= freed
                        long_values[value] = (adders, cost)
                        scan.long_bytes += cost
                        kept = True
            else:
                adders = resolve(matches(value))
            previous = value if kept else None
        for add in adders:
            add(row_ids[i])
        added += len(adders)
    return added


# The last three bytes, five bits apart, so that shifting drops the fourth.
_ROLL_MASK = 0x7FFF
# Knuth's multiplicative hash, for the four bytes looked up behind them.
_MIX = 0x9E3779B1
_UINT32 = 0xFFFFFFFF


class LiteralMatcher:
    """Finds which of many literals a value holds, ignoring ASCII case.

    Each literal is filed under one run of four of its bytes, the one that
    looks rarest. The scan hashes the last three bytes at every position, and
    only where a filed run ends that way does it look the four bytes up and
    compare the literal itself. UTF-8 never matches inside a character, so
    comparing bytes compares text.

    ``words`` must be folded already. Nothing in a search calls back into
    Python, so the GIL keeps it whole when thread workers share a matcher.
    Worth it compiled only: uncompiled installs search with pyahocorasick.
    """

    def __init__(self, words: Any) -> None:
        self.words = []
        raws = []
        self.tiny = []
        self.tiny_ascii = False
        for word in words:
            raw = word.encode("utf-8", "surrogatepass")
            if len(raw) < 3:
                self.tiny.append((word, raw))
                self.tiny_ascii = self.tiny_ascii or word.isascii()
            else:
                self.words.append(word)
                raws.append(raw)
        count = len(raws)
        bits = 8
        while bits < 16 and (1 << bits) < 4 * count:
            bits += 1
        self.shift = 32 - bits
        # Bit 1: a three-byte literal ends here. Bit 2: a longer one's run does.
        self.near = bytearray(_ROLL_MASK + 1)
        self.heads3 = array("i", bytes(4 << bits))
        self.heads4 = array("i", bytes(4 << bits))
        # Per literal: the next one filed under the same hash, where its run
        # ends, where its bytes start in ``text``, how many, and the last
        # search that found it.
        self.following = array("i", bytes(4 * count + 4))
        self.run_end = array("i", bytes(4 * count + 4))
        self.start = array("i", bytes(4 * count + 4))
        self.length = array("i", bytes(4 * count + 4))
        self.found_in = array("q", bytes(8 * count + 8))
        self.search = 0
        self.text = b"".join(raws) + b"\0"
        self._file(count, raws)

    def _file(self, count: Any, raws: list) -> int:
        # Typed copies: a module constant is a Python object to the compiled loops.
        mask = _ROLL_MASK
        mix = _MIX
        uint32 = _UINT32
        text = self.text
        common = array("i", bytes(4 * 256))
        for i in range(len(text)):
            common[text[i]] += 1
        # The bits of each byte's count: added up, a run's rarity on a log scale.
        for i in range(256):
            seen = common[i]
            common[i] = 0
            while seen:
                common[i] += 1
                seen >>= 1
        filed = array("i", bytes(4 * (_ROLL_MASK + 1)))
        start = 0
        for e in range(count):
            size = len(raws[e])
            self.start[e] = start
            self.length[e] = size
            roll = 0
            for i in range(size):
                roll = ((roll << 5) ^ text[start + i]) & mask
                if i > 2:
                    filed[roll] += 1
            start += size
        for e in range(count):
            size = self.length[e]
            start = self.start[e]
            first = 3 if size > 3 else 2
            lowest = -1
            roll = run = best_roll = best_run = 0
            for i in range(size):
                byte = text[start + i]
                roll = ((roll << 5) ^ byte) & mask
                run = ((run << 8) | byte) & uint32
                if i < first:
                    continue
                score = (4 * filed[roll] + common[byte] + common[(run >> 8) & 255] + common[(run >> 16) & 255])
                if self.near[roll]:
                    # The scan already stops here for another literal.
                    score >>= 1
                if lowest < 0 or score < lowest:
                    lowest = score
                    best_roll = roll
                    best_run = run
                    self.run_end[e] = i
            slot = ((best_run * mix) & uint32) >> self.shift
            if size == 3:
                self.near[best_roll] |= 1
                self.following[e] = self.heads3[slot]
                self.heads3[slot] = e + 1
            else:
                self.near[best_roll] |= 2
                self.following[e] = self.heads4[slot]
                self.heads4[slot] = e + 1
        return 0

    def find(self, value: Any) -> list:
        """The literals ``value`` holds, each once, in no particular order."""
        raw = value.encode("utf-8", "surrogatepass")
        found: list = []
        self._scan(raw, self.near, found)
        if self.tiny and (self.tiny_ascii or not value.isascii()):
            folded = raw.lower()
            for word, tiny in self.tiny:
                if tiny in folded:
                    found.append(word)
        return found

    def _scan(self, data: Any, near: Any, found: list) -> int:
        self.search += 1
        mask = _ROLL_MASK
        mix = _MIX
        uint32 = _UINT32
        shift = self.shift
        roll = run = 0
        for i in range(len(data)):
            byte = data[i]
            if 65 <= byte <= 90:
                byte += 32
            roll = ((roll << 5) ^ byte) & mask
            run = ((run << 8) | byte) & uint32
            kinds = near[roll]
            if kinds and i > 1:
                if kinds & 1:
                    entry = self.heads3[(((run & 0xFFFFFF) * mix) & uint32) >> shift]
                    if entry:
                        self._compare(data, i, entry, found)
                if kinds & 2:
                    entry = self.heads4[((run * mix) & uint32) >> shift]
                    if entry:
                        self._compare(data, i, entry, found)
        return 0

    def _compare(self, data: Any, i: Any, entry: Any, found: list) -> int:
        """Check the literals filed from ``entry`` on against the bytes around position ``i``."""
        while entry:
            e = entry - 1
            entry = self.following[e]
            begin = i - self.run_end[e]
            size = self.length[e]
            if self.found_in[e] == self.search or begin < 0 or begin + size > len(data):
                continue
            start = self.start[e]
            for k in range(size):
                byte = data[begin + k]
                if 65 <= byte <= 90:
                    byte += 32
                if byte != self.text[start + k]:
                    break
            else:
                self.found_in[e] = self.search
                found.append(self.words[e])
        return 0
