#!/usr/bin/env python3
"""Offline tests of section25_report.py on synthetic captures.

Run: python3 -I -B local-cluster/tests/mev_live/test_section25_report.py
"""

import importlib.util
import tempfile
import unittest
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "section25_report", Path(__file__).with_name("section25_report.py"))
r = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(r)


def point(attached, generation, **values):
    # The pre-25.4 schema unless `values` adds the hold counts (see totals).
    fields = {name: 0 for name in r.LEGACY_POINT_FIELDS}
    fields.update(attached=attached, generation=generation, **values)
    body = " ".join(f"{k}={v}i" for k, v in fields.items())
    return f"[2026-12-10T00:00:00Z INFO  solana_metrics::metrics] datapoint: mev-feed {body}"


def admin(label, attached, generation, **values):
    fields = {name: 0 for name in r.LEGACY_ADMIN_COUNTS + r.MAX_FIELDS}
    fields.update(values)
    body = ", ".join(f"{k}: {v}" for k, v in fields.items())
    # Nested structs and Option fields around the flat ones are tolerated.
    return (f"[mev-live    1.000s x] ADMIN-SNAPSHOT label={label} MevAdminStatus {{ "
            f"configured: true, attached: {str(attached).lower()}, generation: {generation}, "
            f"sub_version: Some(1), extra: Inner {{ generation: 9, attached: true }}, {body} }}")


def totals(r2v=0, r2s=0, r3v=0, r3s=0):
    """The section 25.4 hold counts, as point() or admin() values."""
    return dict(zip(r.HOLD_COUNT_FIELDS, (r2v, r2s, r3v, r3s)))


def stats(contention=0, gap=0, ring3=None, completed_losses=None, undelivered=0):
    rings = "" if ring3 is None else "3:events={},lost={},unknown={}".format(*ring3)
    completed = contention + gap if completed_losses is None else completed_losses
    return (f"mev-runner stats: offered_known=10 accepted=10 dropped=0 loss_unknown=0 "
            f"undelivered={undelivered} completed_records=10 completed_losses={completed} "
            f"kinds=[1:1] losses=[gap:{gap} no_ring:0 contention:{contention} overrun:0 "
            f"other:0] ring_losses=[{rings}] transit_ns=[n:1 p50<=1 p90<=1 p99<=1 max:1 "
            f"skipped:0] sweeps=1 parks=1 heartbeats=1 subscribe=[queued:1 sent:1 replaced:0 "
            f"invalid:0]")


def runner(generation, exit_code, series):
    return [
        "mev-runner: layout limits: at most 1024 feed rings, 17179869184 bytes per region",
        f"mev-runner: attached generation {generation}, K=16; startup GetBanks -> 0",
        *series[:-1],
        "placeholder: final records=10 loss_events=0",
        series[-1],
        f"mev-runner: exiting with {exit_code}",
    ]


GOOD_POINTS = [
    point(0, 0),
    point(0, 0),
    point(1, 1),
    point(1, 1, ring2_try_lock_misses=3, ring3_validator_hold_max_ns=1500,
          ring3_validator_hold_over_1us=2),
    point(0, 1, ring3_validator_hold_max_ns=900000),
    point(0, 1),
    point(1, 2),
    point(1, 2, dropped_events_contention=1, ring3_try_lock_misses=1),
    "[2026 INFO  solana_metrics::metrics] datapoint: mev-feed-slot slot=0i tap_ns=1i",
]
GOOD_ADMIN = [
    admin("setup", False, 0),
    admin("pre-gen1-attach", False, 0, ring2_validator_hold_max_ns=700),
    admin("before-detach", True, 1),
    admin("after-gen1-detach", False, 1, ring2_try_lock_misses=3,
          ring2_validator_hold_max_ns=700, ring3_validator_hold_max_ns=1500,
          ring3_validator_hold_over_1us=2),
    admin("detached-end", False, 1, ring2_try_lock_misses=3,
          ring2_validator_hold_max_ns=700, ring3_validator_hold_max_ns=1500,
          ring3_validator_hold_over_1us=2),
    admin("after-gen2-sigterm", False, 2, ring2_try_lock_misses=3, ring3_try_lock_misses=1,
          events_contention=1, ring2_validator_hold_max_ns=700,
          ring3_validator_hold_max_ns=2500, ring3_validator_hold_over_1us=4),
]

# A section 25.4 capture: generation 1 has two intact periods (ring 3
# validator 1 of 2 and 1 of 8 holds over 1 us) and a session-change boundary
# whose counts must stay out of the generation.
NEW_POINTS = [
    point(0, 0, **totals()),
    point(0, 0, **totals()),
    point(1, 1, **totals()),
    point(1, 1, ring2_try_lock_misses=3, ring3_validator_hold_max_ns=1500,
          ring3_validator_hold_over_1us=1, **totals(r3v=2)),
    point(1, 1, ring3_validator_hold_max_ns=1200, ring3_validator_hold_over_1us=1,
          **totals(r2v=5, r3v=8)),
    point(1, 1, attaches=1, detach_admin=1, ring3_validator_hold_max_ns=10**9,
          ring3_validator_hold_over_1us=50, **totals(r3v=50)),
    point(0, 1, **totals()),
    point(0, 1, **totals()),
    point(1, 2, **totals()),
    point(1, 2, dropped_events_contention=1, ring3_try_lock_misses=1, **totals(r3s=3)),
]
# Lifetime totals at the brackets; the setup and before-detach snapshots
# stay pre-25.4, which is per observation and harmless.
NEW_TOTALS = {1: totals(r2v=4), 3: totals(r2v=4, r3v=10), 4: totals(r2v=4, r3v=10),
              5: totals(r2v=4, r3v=14)}


def with_admin(lines, extra):
    """`lines` with fields appended to the Debug structs at the given indexes."""
    return [line[:-2] + "".join(f", {k}: {v}" for k, v in extra.get(i, {}).items()) + " }"
            for i, line in enumerate(lines)]


NEW_ADMIN = with_admin(GOOD_ADMIN, NEW_TOTALS)


def exited(name, code):
    # The harness records the reaped status with the path of the log, which
    # may since have moved: only its basename is matched.
    return (f"[mev-live    9.000s x] runner {name[7:-4]}: exited exit status: {code}; output "
            f"/elsewhere/evidence/{name}")


GOOD_EXITS = {"runner-gen2-try1.log": 2, "runner-gen1-try1.log": 2, "runner-gen2-try2.log": 0}
RATE_LIMITED = ["mev-runner: attach rejected with code 3 (Some(RateLimit))"]


class Capture:
    """A synthetic capture in a temporary directory."""

    def __init__(self, points=GOOD_POINTS, admins=GOOD_ADMIN, gen1=None, gen2=None,
                 exits=GOOD_EXITS, gen1_exit=2, first_attempt=RATE_LIMITED):
        self.dir = tempfile.TemporaryDirectory()
        base = Path(self.dir.name)
        self.run_log = self.write(base / "run.log", ["[mev-live 0.1s setup] PHASE setup", *points])
        self.harness = self.write(base / "harness.log", [
            *admins, *(exited(name, code) for name, code in exits.items())])
        self.runner_logs = [
            self.write(base / "runner-gen2-try1.log", first_attempt),
            self.write(base / "runner-gen1-try1.log",
                       runner(1, gen1_exit, gen1 or [stats(), stats()])),
            self.write(base / "runner-gen2-try2.log", runner(2, 0, gen2 or [stats()])),
        ]

    @staticmethod
    def write(path, lines):
        path.write_text("\n".join(lines) + "\n")
        return path

    def report(self):
        try:
            return r.report(self.run_log, self.harness, self.runner_logs)
        finally:
            self.dir.cleanup()


class Report(unittest.TestCase):
    def test_intervals_admin_windows_and_rejected_attempt(self):
        out = Capture().report()
        kinds = [p["interval"] for p in out["intervals"]]
        self.assertEqual(kinds, ["unknown-start", "detached", "boundary", "within-gen",
                                 "boundary", "detached", "boundary", "within-gen"])
        gen1, gen2 = out["generations"]["1"], out["generations"]["2"]
        self.assertEqual(gen1["intact_intervals"]["intervals"], 1)
        self.assertEqual((gen1["runner"]["harness_exit"], gen2["runner"]["harness_exit"]), (2, 0))
        within = out["intervals"][3]["fields"]
        self.assertEqual((within["ring3_validator_hold_max_ns"],
                          within["ring3_validator_hold_over_1us"],
                          within["ring2_service_hold_max_ns"]), (1500, 2, 0))
        window = gen1["admin_window"]
        self.assertEqual(window["counter_deltas"]["ring2_try_lock_misses"], 3)
        maxima = window["lifetime_maxima"]
        self.assertEqual(maxima["ring2_validator_hold_max_ns"],
                         {"pre": 700, "post": 700, "window_max": "unknown, <= pre"})
        self.assertEqual(maxima["ring3_validator_hold_max_ns"],
                         {"pre": 0, "post": 1500, "window_max": "= post"})
        deltas = gen2["admin_window"]["counter_deltas"]
        self.assertEqual((deltas["ring3_try_lock_misses"], deltas["events_contention"],
                          deltas["ring3_validator_hold_over_1us"]), (1, 1, 2))
        self.assertEqual(gen2["admin_window"]["lifetime_maxima"]
                         ["ring3_validator_hold_max_ns"]["pre"], 1500)
        rejected = out["runner_attempts"][0]
        self.assertEqual((rejected["attached_generation"], rejected["rate_limited"]), (None, True))
        self.assertEqual(gen2["runner"]["file"], str(out["runner_attempts"][2]["file"]))
        self.assertEqual(gen1["runner"]["cause3"]["known_lost"], 0)

    def test_intact_summary_excludes_boundary_maxima(self):
        # A period whose endpoints both show generation 1 attached, but with
        # a detach and an attach inside it, is a boundary: its huge hold
        # maximum and misses stay out of the generation's summary.
        spanning = point(1, 1, attaches=1, detach_admin=1, ring2_try_lock_misses=50,
                         ring3_validator_hold_max_ns=10**9)
        points = [*GOOD_POINTS[:4], spanning, *GOOD_POINTS[4:]]
        out = Capture(points).report()
        self.assertEqual(out["intervals"][4]["interval"], "boundary")
        self.assertIn("detach_admin", out["intervals"][4]["reason"])
        summary = out["generations"]["1"]["intact_intervals"]
        self.assertEqual(summary["intervals"], 1)
        self.assertEqual(summary["sums"]["ring2_try_lock_misses"], 3)
        self.assertEqual(summary["sums"]["ring3_validator_hold_over_1us"], 2)
        self.assertEqual(summary["max_of_period_maxima"]["ring3_validator_hold_max_ns"], 1500)
        self.assertEqual(summary["max_of_period_maxima"]["ring2_service_hold_max_ns"], 0)
        gen2 = out["generations"]["2"]["intact_intervals"]["sums"]
        self.assertEqual((gen2["ring3_try_lock_misses"], gen2["dropped_events_contention"]),
                         (1, 1))

    def test_exit_codes_are_cross_checked_with_the_harness(self):
        cases = [
            ({**GOOD_EXITS, "runner-gen1-try1.log": 0}, 2, RATE_LIMITED, "logged exit 2"),
            ({**GOOD_EXITS, "runner-gen1-try1.log": 0}, 0, RATE_LIMITED, "expected 2"),
            ({k: v for k, v in GOOD_EXITS.items() if "gen1" not in k}, 2, RATE_LIMITED,
             "no reaped exit"),
            (GOOD_EXITS, 2, ["mev-runner: connect /s: refused"], "not a RateLimit retry"),
        ]
        for exits, gen1_exit, first, needle in cases:
            with self.subTest(needle), self.assertRaisesRegex(r.Evidence, needle):
                Capture(exits=exits, gen1_exit=gen1_exit, first_attempt=first).report()

    def test_bad_runner_loss_data_is_missing_evidence(self):
        cases = [
            ([stats(contention=1, ring3=(1, 2, 0)).replace(",unknown=0", "")], "malformed"),
            ([stats(contention=2, ring3=(1, 2, 0))], "more cause-3 events"),
            ([stats(contention=1, ring3=(1, 2, 2))], "more unknown-size"),
            ([stats(gap=1, ring3=(1, 5, 0)), stats(gap=1, contention=1, ring3=(2, 4, 0))],
             "went down"),
        ]
        for series, needle in cases:
            with self.subTest(needle), self.assertRaisesRegex(r.Evidence, needle):
                Capture(gen2=series).report()

    def test_attached_and_generation_disagreeing_is_a_boundary(self):
        points = [point(1, 0), point(1, 0), *GOOD_POINTS]
        kinds = [p["interval"] for p in Capture(points).report()["intervals"]][:3]
        self.assertEqual(kinds, ["unknown-start", "boundary", "boundary"])

    def test_missing_field_is_missing_evidence(self):
        broken = GOOD_POINTS[3].replace(" ring2_service_hold_over_1us=0i", "")
        points = [*GOOD_POINTS[:3], broken, *GOOD_POINTS[4:]]
        with self.assertRaisesRegex(r.Evidence, "ring2_service_hold_over_1us"):
            Capture(points).report()

    def test_missing_within_generation_coverage(self):
        with self.assertRaisesRegex(r.Evidence, "generation 2: no intact"):
            Capture(GOOD_POINTS[:7]).report()

    def test_admin_missing_repeated_and_decreasing(self):
        cases = [
            (GOOD_ADMIN[:5], "no admin snapshot after-gen2-sigterm"),
            ([*GOOD_ADMIN[:5], GOOD_ADMIN[5].replace(" }", ", generation: 2 }")], "repeated"),
            ([*GOOD_ADMIN[:5], GOOD_ADMIN[5].replace("ring2_try_lock_misses: 3",
                                                     "ring2_try_lock_misses: 2")], "went down"),
            ([*GOOD_ADMIN[:5], GOOD_ADMIN[5].replace("events_contention: 1",
                                                     "events_contention: None")], "events_cont"),
        ]
        for admins, needle in cases:
            with self.subTest(needle), self.assertRaisesRegex(r.Evidence, needle):
                Capture(admins=admins).report()

    def cause3(self, series):
        """The generation-2 runner report for its stats lines `series`."""
        return Capture(gen2=series).report()["generations"]["2"]["runner"]

    def test_zero_cause3_beside_other_losses_is_exactly_zero(self):
        got = self.cause3([stats(gap=2, ring3=(2, 9, 0))])["cause3"]
        self.assertEqual((got["events"], got["known_lost"], got["status"]), (0, 0, "exact"))
        self.assertEqual(got["ring3"], {"events": 2, "lost": 9, "unknown": 0})

    def test_batched_cause3_one_event_many_records(self):
        got = self.cause3([stats(contention=1, ring3=(1, 5, 0))])["cause3"]
        self.assertEqual((got["events"], got["known_lost"], got["status"]), (1, 5, "exact"))

    def test_mixed_causes_separated_by_successive_stats(self):
        series = [stats(gap=1, ring3=(1, 2, 0)), stats(gap=1, contention=1, ring3=(2, 7, 0))]
        got = self.cause3(series)["cause3"]
        self.assertEqual((got["known_lost"], got["status"]), (5, "exact-by-deltas"))

    def test_mixed_causes_in_one_step_are_unavailable(self):
        got = self.cause3([stats(gap=1, contention=1, ring3=(2, 7, 0))])["cause3"]
        self.assertEqual((got["known_lost"], got["status"]), (None, "unavailable"))
        self.assertEqual(got["ring3"], {"events": 2, "lost": 7, "unknown": 0})
        self.assertEqual(got["loss_events_by_cause"]["gap"], 1)

    def test_unknown_size_is_unavailable(self):
        got = self.cause3([stats(contention=1, ring3=(1, 0, 1))])["cause3"]
        self.assertEqual((got["known_lost"], got["status"]), (None, "unavailable"))

    def test_completed_losses_reported_apart_from_synthesized(self):
        runner_out = self.cause3([stats(gap=2, contention=1, ring3=(1, 4, 0),
                                        completed_losses=1, undelivered=2)])
        self.assertEqual((runner_out["synthesized_loss_events_all_causes"],
                          runner_out["completed_losses_all_causes"],
                          runner_out["undelivered"]), (3, 1, 2))
        self.assertEqual(runner_out["cause3"]["known_lost"], 4)

    def test_runner_without_orderly_final_stats(self):
        capture = Capture()
        capture.write(capture.runner_logs[2], runner(2, 0, [stats()])[:-3])
        with self.assertRaisesRegex(r.Evidence, "attaches"):
            capture.report()


class HoldCounts(unittest.TestCase):
    """Section 25.4 hold counts and over-1us fractions."""

    def test_historical_capture_keeps_old_values_and_unavailable_totals(self):
        out = Capture().report()
        self.assertEqual(out["fields"]["lock"], r.LEGACY_LOCK_FIELDS)
        self.assertEqual(len(r.LEGACY_LOCK_FIELDS), 10)
        self.assertEqual(out["fields"]["hold_count"], r.HOLD_COUNT_FIELDS)
        for p in out["intervals"]:
            self.assertEqual(tuple(p["fields"]), r.LEGACY_POINT_FIELDS)
            self.assertEqual(p["hold_fractions"]["ring3_service"]["status"], "unavailable")
        gen1 = out["generations"]["1"]
        intact = gen1["intact_intervals"]
        self.assertEqual(tuple(intact["sums"]), r.SUM_FIELDS)
        self.assertEqual(intact["hold_fractions"]["ring3_validator"], {
            "max_of_period_maxima": 1500, "numerator": 2, "denominator": None,
            "ratio": None, "covered": 0, "of": 1, "status": "unavailable",
            "reason": "hold_count in 0 of 1 intact periods"})
        window = gen1["admin_window"]
        self.assertEqual(tuple(window["counter_deltas"]), r.LEGACY_ADMIN_COUNTS)
        got = window["hold_fractions"]["ring3_validator"]
        self.assertEqual((got["numerator"], got["denominator"], got["ratio"], got["covered"],
                          got["status"]), (2, None, None, 0, "unavailable"))
        self.assertEqual(got["lifetime_max_ns"], {"pre": 0, "post": 1500, "window_max": "= post"})
        for snapshot in out["admin_snapshots"].values():
            self.assertFalse(set(snapshot["fields"]) & set(r.HOLD_COUNT_FIELDS))

    def test_admin_rpc_names(self):
        names = r.ADMIN_RPC_NAMES
        self.assertEqual([names[f] for f in r.HOLD_COUNT_FIELDS],
                         ["ring2ValidatorHoldCount", "ring2ServiceHoldCount",
                          "ring3ValidatorHoldCount", "ring3ServiceHoldCount"])
        self.assertEqual(list(names)[:len(r.LEGACY_ADMIN_FIELDS)], list(r.LEGACY_ADMIN_FIELDS))
        self.assertEqual(names["ring3_validator_hold_over_1us"], "ring3ValidatorHoldOver1us")

    def test_datapoint_and_intact_fractions_are_ratios_of_sums(self):
        out = Capture(NEW_POINTS, NEW_ADMIN).report()
        self.assertEqual(out["fields"]["lock"], r.LOCK_FIELDS)
        first = out["intervals"][3]
        self.assertEqual(first["fields"]["ring3_validator_hold_count"], 2)
        self.assertEqual((first["hold_fractions"]["ring3_validator"]["ratio"],
                          first["hold_fractions"]["ring3_validator"]["max_ns"]), (0.5, 1500))
        self.assertEqual(out["intervals"][5]["interval"], "boundary")
        intact = out["generations"]["1"]["intact_intervals"]
        self.assertEqual(intact["intervals"], 2)
        self.assertEqual(intact["sums"]["ring3_validator_hold_count"], 10)
        got = intact["hold_fractions"]["ring3_validator"]
        # 2 of 10, not the mean of 1/2 and 1/8; the boundary's 50 of 50 excluded.
        self.assertEqual((got["numerator"], got["denominator"], got["ratio"], got["covered"],
                          got["of"], got["status"]), (1 + 1, 2 + 8, 0.2, 2, 2, "exact"))
        self.assertNotEqual(got["ratio"], (1 / 2 + 1 / 8) / 2)
        self.assertEqual(got["max_of_period_maxima"], 1500)
        self.assertEqual(intact["hold_fractions"]["ring2_validator"]["ratio"], 0.0)
        zero = intact["hold_fractions"]["ring2_service"]
        self.assertEqual((zero["numerator"], zero["denominator"], zero["ratio"], zero["status"]),
                         (0, 0, None, "zero-denominator"))
        gen2 = out["generations"]["2"]["intact_intervals"]["hold_fractions"]["ring3_service"]
        self.assertEqual((gen2["denominator"], gen2["ratio"]), (3, 0.0))
        # The original fields keep their values beside the new ones.
        self.assertEqual(intact["sums"]["ring2_try_lock_misses"], 3)

    def test_admin_fractions_difference_both_lifetime_counts(self):
        window = Capture(NEW_POINTS, NEW_ADMIN).report()["generations"]
        gen1, gen2 = window["1"]["admin_window"], window["2"]["admin_window"]
        self.assertEqual(gen1["counter_deltas"]["ring3_validator_hold_count"], 10)
        self.assertEqual(gen1["counter_deltas"]["ring3_try_lock_misses"], 0)
        got = gen1["hold_fractions"]["ring3_validator"]
        self.assertEqual((got["numerator"], got["denominator"], got["ratio"], got["covered"],
                          got["of"]), (2, 10, 0.2, 2, 2))
        zero = gen1["hold_fractions"]["ring2_validator"]  # 4 -> 4 lifetime holds
        self.assertEqual((zero["denominator"], zero["status"]), (0, "zero-denominator"))
        self.assertEqual(zero["lifetime_max_ns"],
                         {"pre": 700, "post": 700, "window_max": "unknown, <= pre"})
        got = gen2["hold_fractions"]["ring3_validator"]
        self.assertEqual((got["numerator"], got["denominator"], got["ratio"]), (2, 4, 0.5))

    def test_mixed_windows_have_no_denominator(self):
        points = [*NEW_POINTS[:4], point(1, 1, ring3_validator_hold_over_1us=1),
                  *NEW_POINTS[5:]]
        admins = with_admin(GOOD_ADMIN, {k: v for k, v in NEW_TOTALS.items() if k != 1})
        out = Capture(points, admins).report()
        self.assertNotIn("ring3_validator_hold_count", out["intervals"][4]["fields"])
        self.assertEqual(out["intervals"][3]["fields"]["ring3_validator_hold_count"], 2)
        intact = out["generations"]["1"]["intact_intervals"]
        self.assertNotIn("ring3_validator_hold_count", intact["sums"])
        got = intact["hold_fractions"]["ring3_validator"]
        self.assertEqual((got["numerator"], got["denominator"], got["ratio"], got["covered"],
                          got["of"], got["status"]), (2, None, None, 1, 2, "unavailable"))
        window = out["generations"]["1"]["admin_window"]
        self.assertNotIn("ring3_validator_hold_count", window["counter_deltas"])
        got = window["hold_fractions"]["ring3_validator"]
        self.assertEqual((got["numerator"], got["denominator"], got["covered"], got["status"]),
                         (2, None, 1, "unavailable"))
        # Generation 2 is complete on both sides.
        self.assertEqual(out["generations"]["2"]["admin_window"]["hold_fractions"]
                         ["ring3_validator"]["ratio"], 0.5)

    def test_numerator_above_denominator_is_kept_without_ratio(self):
        points = [*NEW_POINTS[:3], point(1, 1, ring3_validator_hold_over_1us=3, **totals(r3v=2)),
                  *NEW_POINTS[5:]]
        admins = with_admin(GOOD_ADMIN, {**NEW_TOTALS, 5: totals(r2v=4, r3v=11)})
        out = Capture(points, admins).report()
        for got in (out["intervals"][3]["hold_fractions"]["ring3_validator"],
                    out["generations"]["1"]["intact_intervals"]["hold_fractions"]
                    ["ring3_validator"]):
            self.assertEqual((got["numerator"], got["denominator"], got["ratio"], got["status"]),
                             (3, 2, None, "inconsistent-counts"))
        got = out["generations"]["2"]["admin_window"]["hold_fractions"]["ring3_validator"]
        self.assertEqual((got["numerator"], got["denominator"], got["ratio"], got["status"]),
                         (2, 1, None, "inconsistent-counts"))
        self.assertEqual(out["generations"]["2"]["runner"]["harness_exit"], 0)

    def test_admin_none_group_is_unavailable_and_some_is_a_value(self):
        nones = {k: "None" for k in r.HOLD_COUNT_FIELDS}
        somes = {k: f"Some({v})" for k, v in NEW_TOTALS[5].items()}
        admins = with_admin(GOOD_ADMIN, {**NEW_TOTALS, 1: nones, 5: somes})
        out = Capture(points=GOOD_POINTS, admins=admins).report()
        self.assertFalse(set(out["admin_snapshots"]["pre-gen1-attach"]["fields"])
                         & set(r.HOLD_COUNT_FIELDS))
        gens = out["generations"]
        self.assertEqual(gens["1"]["admin_window"]["hold_fractions"]["ring3_validator"]
                         ["status"], "unavailable")
        self.assertEqual(gens["2"]["admin_window"]["hold_fractions"]["ring3_validator"]
                         ["ratio"], 0.5)
        self.assertEqual(out["fields"]["lock"], r.LOCK_FIELDS)

    def test_partial_malformed_negative_or_decreasing_counts_fail(self):
        good = NEW_POINTS[4]
        bad_points = [
            (good.replace(" ring3_service_hold_count=0i", ""), "partial hold_count"),
            (good.replace("ring3_validator_hold_count=8i", "ring3_validator_hold_count=-1i"),
             "malformed ring3_validator_hold_count"),
            (good.replace("ring3_validator_hold_count=8i", "ring3_validator_hold_count=x"),
             "malformed"),
            (good.replace("ring3_validator_hold_count=8i", "ring3_validator_hold_count=true"),
             "malformed"),
        ]
        for line, needle in bad_points:
            points = [*NEW_POINTS[:4], line, *NEW_POINTS[5:]]
            with self.subTest(needle), self.assertRaisesRegex(r.Evidence, needle):
                Capture(points, NEW_ADMIN).report()
        three = dict(list(NEW_TOTALS[5].items())[:3])
        bad_admin = [
            ({5: three}, "partial or malformed"),
            ({5: {**NEW_TOTALS[5], "ring2_service_hold_count": "Some(-1)"}}, "partial or mal"),
            ({5: {**NEW_TOTALS[5], "ring2_service_hold_count": "abc"}}, "partial or malformed"),
            ({5: {**NEW_TOTALS[5], "ring2_service_hold_count": "None"}}, "partial or malformed"),
            ({5: totals(r2v=3, r3v=14)}, "admin ring2_validator_hold_count went down"),
        ]
        for extra, needle in bad_admin:
            admins = with_admin(GOOD_ADMIN, {**NEW_TOTALS, **extra})
            with self.subTest(needle), self.assertRaisesRegex(r.Evidence, needle):
                Capture(NEW_POINTS, admins).report()


if __name__ == "__main__":
    unittest.main()
