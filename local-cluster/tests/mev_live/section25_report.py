#!/usr/bin/env python3
"""Section 25.3 lock-metrics report of a `mev_live` capture (stdlib only).

Inputs, all from one capture (see the docs of `../mev_live.rs`):
  --run-log      test stdout and stderr in one file: the `mev-feed`
                 datapoints the metrics agent logs (`mev-feed-slot` ignored)
  --harness-log  the test's harness.log: `ADMIN-SNAPSHOT label=...` lines
                 and each runner's reaped exit, matched to its log by basename
  runner logs    every per-attempt runner-*.log, rate-limited ones included

Writes JSON to stdout. Missing evidence (an absent field, an unknown
snapshot, a generation without an intact interval, a runner without an
orderly final stats line) is an error, exit 2: it is never read as zero.

Semantics carried into the JSON, not recomputed here:
- Datapoint fields are per-period values of the host; a point covers the
  period ending at it. A period is `within-gen` only if both its endpoints
  are attached with the same nonzero generation, `detached` if both are
  detached with the same generation, `unknown-start` for the first point,
  else `boundary`. Only `within-gen` maxima belong to a generation.
- Hold maxima bracket a successful try-lock through unlock, before the
  wake, scheduling included. `*_hold_over_1us` counts holds strictly over
  1000 ns, as the host counts them. Zeros (ring 2 service too) are
  measured values.
- `ring3_try_lock_misses` and `dropped_events_contention` (interval), and
  the admin `events_contention` (lifetime) are reported side by side and
  never added; reentry is only in the combined wire count.
- Admin lifetime maxima are never subtracted: pre and post are reported.
- Runner cause-3 (events contention, ring 3) lost records are exact only
  when the causes on ring 3 can be told apart; otherwise `known_lost` is
  null and the raw counts are shown.

Section 25.4 (integration contract; not yet checked against a producer):
`*_hold_count` is the number of successful holds of any duration per ring
lock and holder kind, a per-period delta in a datapoint and a lifetime
count in an admin snapshot. The four are optional as a group: an
observation carries all four or none (pre-25.4, unavailable, never zero);
an admin Debug of all four `None` is unavailable too. A partial group, a
non-integer or a negative value, or a lifetime count that goes down is an
error. Per holder, `hold_fractions` gives over-1us holds (numerator) out of
all holds (denominator) in the same window: a datapoint, the sums of a
generation's intact periods (a ratio of sums), or the difference of the
bracketing admin snapshots. The denominator is given only if every
datapoint of the window (`covered` of `of`), or both admin endpoints, carry
it. Separate counters are not read as one snapshot, so a numerator above
its denominator is kept as `inconsistent-counts` with a null ratio.
"""

import argparse
import json
import re
import sys
from pathlib import Path

LEGACY_LOCK_FIELDS = (
    "ring2_try_lock_misses",
    "ring3_try_lock_misses",
    "ring2_validator_hold_max_ns",
    "ring2_service_hold_max_ns",
    "ring3_validator_hold_max_ns",
    "ring3_service_hold_max_ns",
    "ring2_validator_hold_over_1us",
    "ring2_service_hold_over_1us",
    "ring3_validator_hold_over_1us",
    "ring3_service_hold_over_1us",
)
# Section 25.4, optional as a group: the denominators of `*_hold_over_1us`.
HOLD_COUNT_FIELDS = (
    "ring2_validator_hold_count",
    "ring2_service_hold_count",
    "ring3_validator_hold_count",
    "ring3_service_hold_count",
)
HOLDERS = tuple(f[:-len("_hold_count")] for f in HOLD_COUNT_FIELDS)
LOCK_FIELDS = LEGACY_LOCK_FIELDS + HOLD_COUNT_FIELDS
MAX_FIELDS = tuple(f for f in LOCK_FIELDS if f.endswith("_hold_max_ns"))
COUNT_FIELDS = tuple(f for f in LOCK_FIELDS if f not in MAX_FIELDS)
LEGACY_COUNT_FIELDS = tuple(f for f in COUNT_FIELDS if f not in HOLD_COUNT_FIELDS)
POINT_FIELDS = ("attached", "generation", "dropped_events_contention") + LOCK_FIELDS
# The fields every datapoint and snapshot must carry.
LEGACY_POINT_FIELDS = tuple(f for f in POINT_FIELDS if f not in HOLD_COUNT_FIELDS)
LEGACY_ADMIN_COUNTS = LEGACY_COUNT_FIELDS + ("events_contention",)
ADMIN_COUNTS = LEGACY_ADMIN_COUNTS + HOLD_COUNT_FIELDS
LEGACY_ADMIN_FIELDS = ("attached", "generation") + LEGACY_ADMIN_COUNTS + MAX_FIELDS
ADMIN_FIELDS = LEGACY_ADMIN_FIELDS + HOLD_COUNT_FIELDS
# The admin RPC names (serde camelCase) of the Rust Debug field names.
ADMIN_RPC_NAMES = {
    f: re.sub(r"_([a-z0-9])", lambda m: m.group(1).upper(), f) for f in ADMIN_FIELDS
}
# (before, after) snapshot labels bracketing each attachment.
BRACKETS = {1: ("pre-gen1-attach", "after-gen1-detach"), 2: ("detached-end", "after-gen2-sigterm")}
# Exit of each attachment: admin detach (2), then SIGTERM (0).
EXPECTED_EXIT = {1: 2, 2: 0}
# Period sums of the intact (within-gen) intervals, always present; the
# hold counts are added when every intact period carries them.
SUM_FIELDS = LEGACY_COUNT_FIELDS + ("dropped_events_contention",)
CAUSES = ("gap", "no_ring", "contention", "overrun", "other")


class Evidence(Exception):
    """Missing or inconsistent evidence."""


def is_count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def has_hold_counts(fields):
    """Whether parsed fields carry the (all-or-none) hold count group."""
    return HOLD_COUNT_FIELDS[0] in fields


def fraction(numerator, denominator, covered, of, why):
    """Holds over 1 us out of all holds of one holder in one window; `why`
    says why the denominator is missing, if it is."""
    out = {"numerator": numerator, "denominator": denominator, "ratio": None,
           "covered": covered, "of": of}
    if denominator is None:
        return {**out, "status": "unavailable", "reason": why}
    if numerator > denominator:
        return {**out, "status": "inconsistent-counts",
                "reason": "numerator above denominator: the counters are not read as one "
                          "snapshot"}
    if denominator == 0:
        return {**out, "status": "zero-denominator", "reason": "no successful hold"}
    return {**out, "ratio": numerator / denominator, "status": "exact", "reason": None}


def lines_of(path):
    return Path(path).read_text(errors="replace").splitlines()


# ----------------------------------------------------------- datapoints


def datapoint_value(text):
    if text in ("true", "false"):
        return text == "true"
    if re.fullmatch(r"-?\d+i", text):
        return int(text[:-1])
    return text


def datapoints(path):
    points = []
    for number, line in enumerate(lines_of(path), 1):
        at = line.find("datapoint: mev-feed")
        if at < 0:
            continue
        rest = line[at + len("datapoint: mev-feed"):]
        if not rest.startswith((" ", ",")):
            continue  # another measurement, e.g. mev-feed-slot
        source = f"{path}:{number}"
        fields = {}
        for token in rest.split(" ")[1:]:
            key, sep, value = token.partition("=")
            if not sep or key in fields:
                raise Evidence(f"{source}: malformed or repeated field {token!r}")
            fields[key] = datapoint_value(value)
        for name in LEGACY_POINT_FIELDS:
            if not isinstance(fields.get(name), int) or isinstance(fields[name], bool):
                raise Evidence(f"{source}: mev-feed without integer {name}")
        present = tuple(name for name in HOLD_COUNT_FIELDS if name in fields)
        if present and present != HOLD_COUNT_FIELDS:
            raise Evidence(f"{source}: partial hold_count group {list(present)}")
        for name in present:
            if not is_count(fields[name]):
                raise Evidence(f"{source}: malformed {name}={fields[name]!r}")
        if fields["attached"] not in (0, 1):
            raise Evidence(f"{source}: attached={fields['attached']}")
        # Period deltas of session changes, where the point carries them.
        lifecycle = {k: v for k, v in fields.items()
                     if k == "attaches" or k.startswith("detach_")}
        if any(not isinstance(v, int) or isinstance(v, bool) for v in lifecycle.values()):
            raise Evidence(f"{source}: non-integer attaches/detach_* field")
        points.append({"source": source, "line": line, "lifecycle": lifecycle,
                       "fields": {name: fields[name] for name in LEGACY_POINT_FIELDS + present}})
    return points


def point_fractions(point):
    fields = point["fields"]
    covered = int(has_hold_counts(fields))
    return {h: {"max_ns": fields[f"{h}_hold_max_ns"],
                **fraction(fields[f"{h}_hold_over_1us"], fields.get(f"{h}_hold_count"),
                           covered, 1, "no hold_count in this datapoint (pre-25.4)")}
            for h in HOLDERS}


def classify(points):
    """Endpoints are separate reads of the status thread; a period with an
    attach or detach inside it is a boundary even if its endpoints agree."""
    previous = None
    for point in points:
        attached, generation = point["fields"]["attached"], point["fields"]["generation"]
        point["generation"], point["reason"] = None, None
        if previous is None:
            point["interval"], point["reason"] = "unknown-start", "no previous endpoint"
        else:
            was_attached = previous["fields"]["attached"]
            same = generation == previous["fields"]["generation"]
            changed = sorted(k for k, v in point["lifecycle"].items() if v > 0)
            if changed:
                point["interval"], point["reason"] = "boundary", f"session change: {changed}"
            elif attached == 1 and was_attached == 1 and same and generation > 0:
                point["interval"], point["generation"] = "within-gen", generation
            elif attached == 0 and was_attached == 0 and same:
                point["interval"] = "detached"
            else:
                point["interval"], point["reason"] = "boundary", "endpoints differ"
        previous = point
    return points


def intact_summary(points, generation):
    intact = [p for p in points
              if p["interval"] == "within-gen" and p["generation"] == generation]
    if not intact:
        raise Evidence(f"generation {generation}: no intact within-gen mev-feed interval")
    sums = {f: sum(p["fields"][f] for p in intact) for f in SUM_FIELDS}
    maxima = {f: max(p["fields"][f] for p in intact) for f in MAX_FIELDS}
    covered = sum(has_hold_counts(p["fields"]) for p in intact)
    if covered == len(intact):
        sums.update({f: sum(p["fields"][f] for p in intact) for f in HOLD_COUNT_FIELDS})
    why = f"hold_count in {covered} of {len(intact)} intact periods"
    return {
        "coverage": "intact periods only: both endpoints attached with this generation and "
                    "no attach or detach inside; boundary, detached and unknown-start periods "
                    "(listed under intervals) are excluded, so this is a lower bound of the "
                    "attachment's activity",
        "intervals": len(intact),
        "points": [p["source"] for p in intact],
        "sums": sums,
        "max_of_period_maxima": maxima,
        "hold_fractions": {
            h: {"max_of_period_maxima": maxima[f"{h}_hold_max_ns"],
                **fraction(sums[f"{h}_hold_over_1us"], sums.get(f"{h}_hold_count"),
                           covered, len(intact), why)}
            for h in HOLDERS
        },
    }


# -------------------------------------------------------- admin snapshots


def top_level(body):
    """The comma-separated items of a Debug struct body, nesting skipped."""
    items, depth, current = [], 0, ""
    for ch in body:
        depth += (ch in "{[(") - (ch in "}])")
        if ch == "," and depth == 0:
            items.append(current)
            current = ""
        else:
            current += ch
    items.append(current)
    return [item.strip() for item in items if item.strip()]


def debug_value(text):
    if text in ("true", "false"):
        return text == "true"
    match = re.fullmatch(r"(?:Some\()?(-?\d+)\)?", text)
    if match and text.startswith("Some(") == text.endswith(")"):
        return int(match.group(1))
    return text


def admin_snapshots(path):
    snapshots = {}
    for number, line in enumerate(lines_of(path), 1):
        match = re.search(r"ADMIN-SNAPSHOT label=(\S+) ", line)
        if not match:
            continue
        label, source = match.group(1), f"{path}:{number}"
        if label in snapshots:
            raise Evidence(f"{source}: second snapshot {label}")
        text = line[match.end():]
        if "{" not in text or not text.endswith("}"):
            raise Evidence(f"{source}: not a Debug struct")
        fields = {}
        for item in top_level(text[text.index("{") + 1:-1]):
            key, sep, value = item.partition(": ")
            if not sep or key not in ADMIN_FIELDS:
                continue
            if key in fields:
                raise Evidence(f"{source}: repeated {key}")
            fields[key] = debug_value(value.strip())
        present = tuple(key for key in HOLD_COUNT_FIELDS if key in fields)
        if present == HOLD_COUNT_FIELDS and all(fields[k] == "None" for k in present):
            for key in present:
                del fields[key]  # unavailable, not zero
        elif present and (present != HOLD_COUNT_FIELDS
                          or not all(is_count(fields[k]) for k in present)):
            raise Evidence(f"{source}: {label} partial or malformed hold_count group "
                           f"{ {k: fields[k] for k in present} }")
        for key in LEGACY_ADMIN_FIELDS:
            want = bool if key == "attached" else int
            value = fields.get(key)
            if not isinstance(value, want) or (want is int and isinstance(value, bool)):
                raise Evidence(f"{source}: {label} without {want.__name__} {key}")
        snapshots[label] = {"source": source, "line": line, "fields": fields}
    return snapshots


def admin_window(snapshots, generation):
    labels = BRACKETS[generation]
    for label in labels:
        if label not in snapshots:
            raise Evidence(f"no admin snapshot {label}")
    pre, post = (snapshots[label]["fields"] for label in labels)
    if pre["attached"] or post["attached"]:
        raise Evidence(f"generation {generation}: a bracket snapshot is attached")
    if (pre["generation"], post["generation"]) != (generation - 1, generation):
        raise Evidence(f"generation {generation}: bracket generations "
                       f"{pre['generation']} -> {post['generation']}")
    covered = has_hold_counts(pre) + has_hold_counts(post)
    counts = LEGACY_ADMIN_COUNTS + (HOLD_COUNT_FIELDS if covered == 2 else ())
    for key in counts + MAX_FIELDS:
        if post[key] < pre[key]:
            raise Evidence(f"generation {generation}: admin {key} went down")
    deltas = {key: post[key] - pre[key] for key in counts}
    maxima = {
        key: {"pre": pre[key], "post": post[key],
              "window_max": "= post" if post[key] > pre[key] else "unknown, <= pre"}
        for key in MAX_FIELDS
    }
    why = f"hold_count in {covered} of 2 bracketing snapshots"
    return {
        "labels": labels,
        "sources": [snapshots[label]["source"] for label in labels],
        "scope": "one attachment plus the detached time around it",
        "counter_deltas": deltas,
        "lifetime_maxima": maxima,
        "hold_fractions": {
            h: {"lifetime_max_ns": maxima[f"{h}_hold_max_ns"],
                **fraction(deltas[f"{h}_hold_over_1us"], deltas.get(f"{h}_hold_count"),
                           covered, 2, why)}
            for h in HOLDERS
        },
    }


# ---------------------------------------------------------- runner logs


def runner_stats(line, source):
    stats = {}
    for key in ("accepted", "dropped", "loss_unknown", "undelivered",
                "completed_records", "completed_losses"):
        match = re.search(rf" {key}=(\d+)", line)
        if not match:
            raise Evidence(f"{source}: runner stats without {key}")
        stats[key] = int(match.group(1))
    match = re.search(r"losses=\[gap:(\d+) no_ring:(\d+) contention:(\d+) overrun:(\d+) "
                      r"other:(\d+)\]", line)
    rings = re.search(r"ring_losses=\[([^\]]*)\]", line)
    if not match or not rings:
        raise Evidence(f"{source}: runner stats without losses or ring_losses")
    stats["loss_events_by_cause"] = dict(zip(CAUSES, map(int, match.groups())))
    stats["ring_losses"] = {}
    for item in rings.group(1).split():
        entry = re.fullmatch(r"(\d+|no_ring):events=(\d+),lost=(\d+),unknown=(\d+)", item)
        if not entry or entry.group(1) in stats["ring_losses"]:
            raise Evidence(f"{source}: malformed or repeated ring_losses entry {item!r}")
        stats["ring_losses"][entry.group(1)] = dict(
            zip(("events", "lost", "unknown"), map(int, entry.groups()[1:])))
    on_ring3 = ring3(stats)
    if stats["loss_events_by_cause"]["contention"] > on_ring3["events"]:
        raise Evidence(f"{source}: more cause-3 events than ring-3 loss events")
    if on_ring3["unknown"] > on_ring3["events"]:
        raise Evidence(f"{source}: more unknown-size than ring-3 loss events")
    return stats


def ring3(stats):
    # The map is sparse: no entry means no loss event on ring 3.
    return stats["ring_losses"].get("3", {"events": 0, "lost": 0, "unknown": 0})


def loss_key(stats):
    """The cumulative counts the cause-3 deltas difference."""
    on_ring3 = ring3(stats)
    return (stats["loss_events_by_cause"]["contention"], on_ring3["events"],
            on_ring3["lost"], on_ring3["unknown"])


def cause3(series):
    """Cause-3 events and lost records of one attachment, from its stats
    lines in order (cumulative; the last is the final one)."""
    final = series[-1]
    events, on_ring3 = final["loss_events_by_cause"]["contention"], ring3(final)
    result = {"events": events, "ring3": on_ring3,
              "loss_events_by_cause": final["loss_events_by_cause"]}
    if events == 0:
        return {**result, "known_lost": 0, "status": "exact", "reason": "no cause-3 event"}
    if on_ring3["events"] == events and on_ring3["unknown"] == 0:
        return {**result, "known_lost": on_ring3["lost"], "status": "exact",
                "reason": "every ring-3 loss event is cause 3 and sized"}
    lost, before = 0, (0, 0, 0, 0)
    for stats in series:
        now = loss_key(stats)
        d_events, d_ring3, d_lost, d_unknown = (a - b for a, b in zip(now, before))
        if d_events and not (d_ring3 == d_events and d_unknown == 0):
            return {**result, "known_lost": None, "status": "unavailable",
                    "reason": "cause 3 mixed with other ring-3 losses or unknown sizes "
                              "between two stats lines"}
        if d_events:
            lost += d_lost
        before = now
    return {**result, "known_lost": lost, "status": "exact-by-deltas",
            "reason": "successive runner stats separate the causes"}


def harness_exits(path):
    """Reaped exit codes by runner log basename, from the harness lines
    `runner <label>: exited exit status: N; output <path>`."""
    exits = {}
    for number, line in enumerate(lines_of(path), 1):
        match = re.search(r"runner \S+: exited exit status: (\d+); output (\S+)$", line)
        if match:
            name = Path(match.group(2)).name
            if name in exits:
                raise Evidence(f"{path}:{number}: second exit of {name}")
            exits[name] = int(match.group(1))
    return exits


def runner_attempt(path, exits):
    lines = lines_of(path)
    attached = [int(m.group(1)) for line in lines
                if (m := re.match(r"mev-runner: attached generation (\d+), ", line))]
    exit_lines = [i for i, line in enumerate(lines)
                  if re.fullmatch(r"mev-runner: exiting with \d+", line)]
    name = Path(path).name
    if name not in exits:
        raise Evidence(f"{name}: no reaped exit in the harness log")
    attempt = {"file": str(path), "attached_generation": attached[0] if attached else None,
               "harness_exit": exits[name],
               "exit_code": int(lines[exit_lines[-1]].rsplit(" ", 1)[1]) if exit_lines else None,
               "rate_limited": any(line.startswith("mev-runner: attach rejected with code")
                                   and "RateLimit" in line for line in lines)}
    if attempt["exit_code"] not in (None, attempt["harness_exit"]):
        raise Evidence(f"{name}: logged exit {attempt['exit_code']} but reaped "
                       f"{attempt['harness_exit']}")
    if not attached:
        # Only an explicit RateLimit reject may leave an attempt unattached.
        if not attempt["rate_limited"] or attempt["harness_exit"] != 2:
            raise Evidence(f"{name}: unattached and not a RateLimit retry with exit 2")
        return attempt
    if len(attached) != 1 or len(exit_lines) != 1:
        raise Evidence(f"{path}: {len(attached)} attaches, {len(exit_lines)} exits")
    end = exit_lines[0]
    summary = [i for i, line in enumerate(lines[:end]) if line.startswith("placeholder: final ")]
    stats_at = [i for i, line in enumerate(lines[:end]) if line.startswith("mev-runner stats: ")]
    if not summary or not stats_at or stats_at[-1] < summary[-1]:
        raise Evidence(f"{path}: no orderly final runner stats line")
    series = [runner_stats(lines[i], f"{path}:{i + 1}") for i in stats_at]
    for old, new in zip(series, series[1:]):
        if any(new[k] < old[k] for k in ("accepted", "completed_losses", "undelivered")) or any(
                a < b for a, b in zip(loss_key(new), loss_key(old))):
            raise Evidence(f"{path}: runner stats went down")
    final = series[-1]
    return {**attempt, "final_stats_line": lines[stats_at[-1]], "final_stats": final,
            "synthesized_loss_events_all_causes": sum(final["loss_events_by_cause"].values()),
            "completed_losses_all_causes": final["completed_losses"],
            "undelivered": final["undelivered"], "cause3": cause3(series)}


# -------------------------------------------------------------- report


def report(run_log, harness_log, runner_logs):
    points = classify(datapoints(run_log))
    for point in points:
        point["hold_fractions"] = point_fractions(point)
    snapshots = admin_snapshots(harness_log)
    # The schema measured: the original ten fields unless any observation
    # carries the 25.4 hold counts.
    measured = any(has_hold_counts(o["fields"]) for o in [*points, *snapshots.values()])
    exits = harness_exits(harness_log)
    attempts = [runner_attempt(path, exits) for path in runner_logs]
    generations = sorted(a["attached_generation"] for a in attempts
                         if a["attached_generation"] is not None)
    if generations != [1, 2]:
        raise Evidence(f"attached generations {generations}, expected [1, 2]")
    per_generation = {}
    for generation in generations:
        runner = next(a for a in attempts if a["attached_generation"] == generation)
        if runner["harness_exit"] != EXPECTED_EXIT[generation]:
            raise Evidence(f"generation {generation}: runner exited {runner['harness_exit']}, "
                           f"expected {EXPECTED_EXIT[generation]}")
        per_generation[str(generation)] = {
            "intact_intervals": intact_summary(points, generation),
            "admin_window": admin_window(snapshots, generation),
            "runner": runner,
        }
    return {
        "inputs": {"run_log": str(run_log), "harness_log": str(harness_log),
                   "runner_logs": [str(p) for p in runner_logs]},
        "fields": {"lock": LOCK_FIELDS if measured else LEGACY_LOCK_FIELDS,
                   "admin_rpc_names": ADMIN_RPC_NAMES, "hold_count": HOLD_COUNT_FIELDS},
        "intervals": points,
        "generations": per_generation,
        "admin_snapshots": snapshots,
        "runner_attempts": attempts,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--run-log", required=True)
    parser.add_argument("--harness-log", required=True)
    parser.add_argument("runner_logs", nargs="+")
    args = parser.parse_args(argv)
    try:
        result = report(args.run_log, args.harness_log, args.runner_logs)
    except Evidence as error:
        print(f"section25_report: missing evidence: {error}", file=sys.stderr)
        return 2
    json.dump(result, sys.stdout, indent=1)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
