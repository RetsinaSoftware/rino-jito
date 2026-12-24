#!/usr/bin/env python3
"""Sequential driver for the WP1 mev-bench matrix: 13 invocations, 22 rows.

The matrix below is the argument list of every invocation in the WP1 bundle's
matrix-commands.json, without the binary path. The driver runs the chosen
invocations one after the other with the given binary, keeps stdout, stderr
and the exit code of each, validates every row (and its memcpy floor when
floors are on) and records what the host looked like around and during each
run. It never builds anything and never runs two invocations at once.

    run_matrix.py --binary $D/target/release/mev-bench --out $D/runs/baseline
    run_matrix.py --binary ... --out ... --only t5,gate --samples 2051   # smoke

The output directory belongs to one (binary, flags, source state) triple: a
second run into it must match the manifest, and an invocation that already
passed is skipped unless --rerun is given. Observations are read from /proc
and /sys by a sampler thread of this driver at a coarse interval; nothing is
traced and nothing is attached to the benchmark.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

MATRIX_ID = "wp1-matrix-commands-13x22"
ONE = ["--producer-cpus", "6"]
MANY = ["--producer-cpus", "5,6,9-54,57-72"]
TAIL = ["--samples", "10000000", "--consumer-cpu", "7", "--helper-cpu", "8"]
RING = ["--ring-bytes", "16777216"]


def _publish(producers, record_bytes):
    cpus = ONE if producers == 1 else MANY
    return (
        f"publish-{producers}-{record_bytes}",
        ["publish", "--producers", str(producers), "--record-bytes", str(record_bytes)]
        + RING + cpus + TAIL,
        1,
    )


# (name, argv after the binary, rows of the 22-row matrix it yields)
MATRIX = [_publish(p, r) for p in (1, 64) for r in (2048, 16384, 65536, 262144)] + [
    ("full", ["full", "--record-bytes", "2048"] + RING + ONE + TAIL, 1),
    ("wake-direct",
     ["wake-direct", "--record-bytes", "2048"] + RING + ONE
     + ["--max-attempts", "20000000"] + TAIL, 2),
    ("wake-suppressed",
     ["wake-suppressed", "--record-bytes", "2048"] + RING + ONE
     + ["--max-attempts", "20000000"] + TAIL, 2),
    ("t5", ["t5", "--t5-ring-bytes", "1048576", "--rounds", "3"] + ONE + TAIL, 6),
    ("gate", ["gate", "--batch", "64"] + ONE + TAIL, 3),
]
assert len(MATRIX) == 13 and sum(rows for _, _, rows in MATRIX) == 22

# MEV_BENCH_T5_WORK values and what a run with each one is. Only historical
# runs the 22-row matrix; the other two run the t5 invocation alone, outside
# it. The binary's own default (env unset) is direct, so the driver always
# sets the variable.
T5_CATEGORY = {
    "historical": "baseline-matrix",
    "direct": "primary-optimized-t5",
    "matched-staged": "supplement-matched-transport",
}


def read(path, default=None):
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return default


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def git(repo, *args):
    try:
        done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True,
                              text=True, timeout=60, check=False)
        return done.stdout.strip() if done.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def arg_value(argv, flag):
    return argv[argv.index(flag) + 1] if flag in argv else None


def with_samples(argv, samples):
    """The argv with --samples (and the wake attempt limit, kept at 2x) replaced."""
    out = list(argv)
    out[out.index("--samples") + 1] = str(samples)
    if "--max-attempts" in out:
        out[out.index("--max-attempts") + 1] = str(2 * samples)
    return out


# ---------------------------------------------------------------- host state

def cpu_times():
    """Per-CPU jiffies from /proc/stat: {cpu: (busy, total)}."""
    out = {}
    for line in (read("/proc/stat", "") or "").splitlines():
        parts = line.split()
        if parts and parts[0].startswith("cpu") and parts[0] != "cpu":
            values = [int(v) for v in parts[1:]]
            idle = values[3] + (values[4] if len(values) > 4 else 0)
            out[parts[0][3:]] = (sum(values) - idle, sum(values))
    return out


def process_times():
    """{pid: (comm, utime + stime jiffies)} of every process."""
    out = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        stat = read(f"/proc/{entry}/stat")
        if not stat or ")" not in stat:
            continue
        comm = stat[stat.index("(") + 1:stat.rindex(")")]
        rest = stat[stat.rindex(")") + 2:].split()
        try:
            out[int(entry)] = (comm, int(rest[11]) + int(rest[12]))
        except (IndexError, ValueError):
            continue
    return out


def snapshot():
    return {
        "time_ns": time.time_ns(),
        "monotonic_ns": time.monotonic_ns(),
        "loadavg": (read("/proc/loadavg", "") or "").strip(),
        "cpu_times": cpu_times(),
        "process_times": process_times(),
    }


def deltas(before, after, own_pid, top=25):
    """What ran between two snapshots, besides the benchmark itself."""
    cpus = {}
    for cpu, (busy, total) in after["cpu_times"].items():
        if cpu in before["cpu_times"]:
            b_busy, b_total = before["cpu_times"][cpu]
            span = total - b_total
            cpus[cpu] = round((busy - b_busy) / span, 4) if span > 0 else None
    procs = []
    for pid, (comm, ticks) in after["process_times"].items():
        used = ticks - before["process_times"].get(pid, (comm, 0))[1]
        if used > 0 and pid != own_pid:
            procs.append({"pid": pid, "comm": comm, "cpu_jiffies": used})
    procs.sort(key=lambda item: -item["cpu_jiffies"])
    return {
        "loadavg_start": before["loadavg"],
        "loadavg_end": after["loadavg"],
        "busy_fraction_by_cpu": cpus,
        "other_processes_by_cpu_jiffies": procs[:top],
        "other_processes_note": "processes that exited in between are not seen; the "
                                "benchmark's own pid is excluded, this driver is not",
        "jiffies_per_second": os.sysconf("SC_CLK_TCK"),
    }


def topology():
    nodes = {}
    base = Path("/sys/devices/system/node")
    if base.is_dir():
        for node in sorted(base.glob("node[0-9]*")):
            nodes[node.name] = {
                "cpulist": (read(node / "cpulist", "") or "").strip(),
                "meminfo": [line.split(None, 2)[2] for line in
                            (read(node / "meminfo", "") or "").splitlines()
                            if "MemTotal" in line or "MemFree" in line
                            or "HugePages" in line],
            }
    cpus = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        root = Path(f"/sys/devices/system/cpu/cpu{cpu}")
        cpus[str(cpu)] = {
            "package": (read(root / "topology/physical_package_id", "") or "").strip(),
            "core": (read(root / "topology/core_id", "") or "").strip(),
            "siblings": (read(root / "topology/thread_siblings_list", "") or "").strip(),
            "l3_shared": (read(root / "cache/index3/shared_cpu_list", "") or "").strip(),
            "governor": (read(root / "cpufreq/scaling_governor", "") or "").strip(),
        }
    status = read("/proc/self/status", "") or ""
    return {
        "uname": list(os.uname()),
        "driver_cpu_affinity": sorted(os.sched_getaffinity(0)),
        "driver_status_affinity": [line for line in status.splitlines()
                                   if line.startswith(("Cpus_allowed_list",
                                                       "Mems_allowed_list"))],
        "numa_nodes": nodes,
        "cpus": cpus,
        "clocksource": (read("/sys/devices/system/clocksource/clocksource0/"
                             "current_clocksource", "") or "").strip(),
        "hugepages": [line for line in (read("/proc/meminfo", "") or "").splitlines()
                      if line.startswith(("HugePages", "Hugepagesize"))],
        "thp_enabled": (read("/sys/kernel/mm/transparent_hugepage/enabled", "")
                        or "").strip(),
        "thp_shmem_enabled": (read("/sys/kernel/mm/transparent_hugepage/"
                                   "shmem_enabled", "") or "").strip(),
        "numa_balancing": (read("/proc/sys/kernel/numa_balancing", "") or "").strip(),
        "perf_event_paranoid": (read("/proc/sys/kernel/perf_event_paranoid", "")
                                or "").strip(),
    }


# ------------------------------------------------- outside-process sampling

SMAPS_KEYS = ("Size", "Rss", "Shared_Dirty", "Private_Dirty", "KernelPageSize",
              "MMUPageSize", "Locked", "ShmemPmdMapped", "Shared_Hugetlb",
              "Private_Hugetlb", "AnonHugePages")


def sample_process(pid):
    """Threads, their effective affinities and the memfd mappings of pid."""
    tasks = []
    try:
        tids = sorted(int(t) for t in os.listdir(f"/proc/{pid}/task"))
    except OSError:
        return None
    for tid in tids:
        status = read(f"/proc/{pid}/task/{tid}/status")
        stat = read(f"/proc/{pid}/task/{tid}/stat")
        if not status or not stat or ")" not in stat:
            continue
        fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
        rest = stat[stat.rindex(")") + 2:].split()
        tasks.append({
            "tid": tid,
            "name": fields.get("Name", "").strip(),
            "state": rest[0] if rest else None,
            "last_cpu": int(rest[36]) if len(rest) > 36 else None,
            "cpus_allowed": fields.get("Cpus_allowed_list", "").strip(),
            "mems_allowed": fields.get("Mems_allowed_list", "").strip(),
            "cpu_jiffies": int(rest[11]) + int(rest[12]) if len(rest) > 12 else None,
            "voluntary_switches": fields.get("voluntary_ctxt_switches", "").strip(),
            "involuntary_switches": fields.get("nonvoluntary_ctxt_switches", "").strip(),
        })
    numa = [line for line in (read(f"/proc/{pid}/numa_maps", "") or "").splitlines()
            if "memfd:" in line]
    smaps, current = [], None
    for line in (read(f"/proc/{pid}/smaps", "") or "").splitlines():
        head = line.split()
        if head and "-" in head[0] and not head[0].endswith(":"):
            current = {"mapping": line} if "memfd:" in line else None
            if current is not None:
                smaps.append(current)
        elif current is not None and head and head[0].rstrip(":") in SMAPS_KEYS:
            current[head[0].rstrip(":")] = " ".join(head[1:])
    return {"time_ns": time.time_ns(), "tasks": tasks, "memfd_numa_maps": numa,
            "memfd_smaps": smaps}


class Sampler(threading.Thread):
    """Reads /proc/PID a few times while the benchmark runs."""

    def __init__(self, pid, path, interval, cpu):
        super().__init__(daemon=True)
        self.pid, self.path, self.interval, self.cpu = pid, path, interval, cpu
        self.stop = threading.Event()
        self.count = 0

    def run(self):
        if self.cpu is not None:
            try:
                os.sched_setaffinity(threading.get_native_id(), {self.cpu})
            except OSError as error:
                print(f"run_matrix: sampler not pinned to {self.cpu}: {error}",
                      file=sys.stderr)
        with open(self.path, "w") as out:
            while True:
                sample = sample_process(self.pid)
                if sample is not None:
                    out.write(json.dumps(sample) + "\n")
                    out.flush()
                    self.count += 1
                if self.stop.wait(self.interval):
                    break


# ---------------------------------------------------------------- validation

def expect(problems, condition, text):
    if not condition:
        problems.append(text)


def floor_of(row, problems, floors):
    if not floors:
        expect(problems, "floor" not in row, "a floor is present although floors are off")
        return None
    floor = row.get("floor")
    expect(problems, isinstance(floor, dict) and floor.get("valid") is True,
           "memcpy floor missing or invalid")
    return floor if isinstance(floor, dict) else None


def check_publish(row, argv, floors):
    problems, samples = [], int(arg_value(argv, "--samples"))
    producers = int(arg_value(argv, "--producers"))
    for key in ("offered", "accepted", "consumed"):
        expect(problems, row.get(key) == samples, f"{key} != {samples}")
    expect(problems, row.get("dropped") == 0, "dropped != 0")
    expect(problems, row.get("producers") == producers, "producer count")
    expect(problems, (row.get("latency_accepted") or {}).get("samples") == samples,
           "latency sample count")
    expect(problems, len(row.get("per_producer") or []) == producers, "per_producer")
    floor = floor_of(row, problems, floors)
    if floor:
        copy = floor.get("copy") or {}
        expect(problems, copy.get("operations") == samples, "floor operations")
        expect(problems, (copy.get("latency") or {}).get("samples") == samples,
               "floor sample count")
        expect(problems, len(copy.get("per_producer") or []) == producers,
               "floor per_producer")
    return problems, 1


def check_full(row, argv, floors):
    problems, samples = [], int(arg_value(argv, "--samples"))
    expect(problems, row.get("offered") == samples, "offered")
    expect(problems, row.get("dropped") == samples, "dropped")
    expect(problems, row.get("accepted") == 0, "accepted != 0")
    expect(problems, row.get("lost_records_reported_by_consumer") == samples,
           "trailing loss")
    expect(problems, (row.get("latency_dropped") or {}).get("samples") == samples,
           "latency sample count")
    floor = floor_of(row, problems, floors)
    if floor:
        for part in ("envelope_only", "reference_copy_per_rejected_offer"):
            expect(problems, (floor.get(part) or {}).get("operations") == samples,
                   f"floor {part} operations")
        prefill = (row.get("prefill") or {}).get("accepted")
        expect(problems, (floor.get("sequences") or {}).get("first") == prefill,
               "floor sequence base is not the prefill count")
    return problems, 1


def check_wake(row, argv, floors):
    problems, samples = [], int(arg_value(argv, "--samples"))
    hits, accepted = row.get("kernel_hits"), row.get("accepted")
    expect(problems, hits == samples, f"kernel hits {hits} != {samples}")
    expect(problems, row.get("kernel_hits_target_reached") is True, "target not reached")
    expect(problems, row.get("offered") == accepted == row.get("consumed"),
           "offered/accepted/consumed differ")
    expect(problems, row.get("dropped") == 0, "dropped != 0")
    expect(problems, (row.get("latency_all_accepted") or {}).get("samples") == accepted,
           "all-accepted sample count")
    expect(problems, (row.get("latency_kernel_hits") or {}).get("samples") == hits,
           "kernel-hit sample count")
    floor = floor_of(row, problems, floors)
    if floor:
        subset = floor.get("kernel_hit_subset") or {}
        expect(problems, (floor.get("all_accepted") or {}).get("operations") == accepted,
               "floor replayed attempts != accepted")
        expect(problems, subset.get("samples") == hits, "floor subset != kernel hits")
        expect(problems, subset.get("bitmap_bits_set") == hits, "floor bitmap != hits")
        expect(problems, (subset.get("latency") or {}).get("samples") == hits,
               "floor subset sample count")
    return problems, 2


def check_t5(row, argv, floors):
    problems, samples = [], int(arg_value(argv, "--samples"))
    rounds = int(arg_value(argv, "--rounds"))
    sums = {}
    for queue in ("mev", "shaq"):
        got = (row.get(queue) or {}).get("rounds") or []
        expect(problems, len(got) == rounds, f"{queue}: {len(got)} rounds")
        for index, one in enumerate(got):
            where = f"{queue} round {index + 1}"
            for key in ("offered", "accepted", "consumed"):
                expect(problems, one.get(key) == samples, f"{where}: {key}")
            for key in ("dropped_unexpected_full", "corrupt", "lost_reported_to_consumer"):
                expect(problems, one.get(key) == 0, f"{where}: {key} != 0")
            sums.setdefault(index, set()).add(one.get("checksum"))
    expect(problems, all(len(pair) == 1 for pair in sums.values()),
           "mev and shaq checksums differ")
    floor = floor_of(row, problems, floors)
    if floor:
        got = floor.get("rounds") or []
        expect(problems, len(got) == rounds, f"floor: {len(got)} rounds")
        for index, one in enumerate(got):
            for queue in ("mev", "shaq"):
                part = one.get(queue) or {}
                where = f"floor round {index + 1} {queue}"
                expect(problems, part.get("valid") is True, f"{where}: invalid")
                expect(problems, part.get("records") == samples, f"{where}: records")
                latency = (part.get("copy_latency_separate_phase") or {}).get("latency")
                expect(problems, (latency or {}).get("samples") == samples,
                       f"{where}: latency samples")
    return problems, 2 * rounds


def check_gate(row, argv, floors):
    problems, samples = [], int(arg_value(argv, "--samples"))
    paths = row.get("paths") or []
    expect(problems, len(paths) == 3, "gate paths")
    for path in paths:
        expect(problems, path.get("timed_batches") == samples,
               f"gate {path.get('path')}: batches")
    expect(problems, row.get("cold_side_calls_while_timing") == 0, "cold calls")
    floor = floor_of(row, problems, floors)
    if floor:
        expect(problems, floor.get("applicable") is False, "gate floor must be N/A")
    return problems, 3


CHECKS = {"publish": check_publish, "full": check_full, "wake-direct": check_wake,
          "wake-suppressed": check_wake, "t5": check_t5, "gate": check_gate}
ROW_OF = {"publish": "publish", "full": "full_drop", "wake-direct": "wake_direct",
          "wake-suppressed": "wake_suppressed", "t5": "t5", "gate": "gate"}


def validate(stdout_path, argv, floors, t5_work, exit_code):
    problems, rows = [], []
    for number, line in enumerate((read(stdout_path, "") or "").splitlines(), 1):
        if line.strip():
            try:
                rows.append(json.loads(line))
            except ValueError:
                problems.append(f"stdout line {number} is not JSON")
    expect(problems, exit_code == 0, f"exit code {exit_code}")
    meta = [row for row in rows if row.get("row") == "meta"]
    data = [row for row in rows if row.get("row") != "meta"]
    expect(problems, len(meta) == 1, "expected exactly one meta row")
    if meta:
        enabled = (meta[0].get("memcpy_floors") or {}).get("enabled")
        expect(problems, enabled is floors, f"binary reports floors={enabled}")
        expect(problems, meta[0].get("build") == "release", "not a release build")
        expect(problems, meta[0].get("t5_work") == t5_work,
               f"binary reports t5_work={meta[0].get('t5_work')!r}")
    expect(problems, len(data) == 1, f"expected one data row, got {len(data)}")
    matrix_rows = 0
    if len(data) == 1:
        row, mode = data[0], argv[0]
        expect(problems, row.get("row") == ROW_OF[mode], f"row is {row.get('row')!r}")
        expect(problems, row.get("valid") is True, "row is not valid")
        if mode == "t5":
            expect(problems, row.get("t5_work") == t5_work,
                   f"t5 row reports t5_work={row.get('t5_work')!r}")
            if t5_work != "historical":
                expect(problems, "matched_transport_copies" in row,
                       f"{t5_work} t5 row has no matched_transport_copies")
        found, matrix_rows = CHECKS[mode](row, argv, floors)
        problems += found
    return problems, matrix_rows


# ---------------------------------------------------------------------- main

def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--binary", required=True, help="mev-bench release binary")
    parser.add_argument("--out", required=True, help="output directory of this run")
    parser.add_argument("--floors", choices=("0", "1"), default="1",
                        help="MEV_BENCH_FLOORS for every invocation [1]")
    parser.add_argument("--only", help="comma-separated invocation names to run")
    parser.add_argument("--samples", type=int,
                        help="override --samples (and the wake attempt limit, 2x) for "
                             "smoke runs; such a run is marked not official")
    parser.add_argument("--rerun", action="store_true",
                        help="run selected invocations again even if they passed")
    parser.add_argument("--allow-dirty", action="store_true",
                        help="accept uncommitted source changes (recorded)")
    parser.add_argument("--sample-interval", type=float, default=5.0,
                        help="seconds between /proc samples of the benchmark [5]")
    parser.add_argument("--sampler-cpu", type=int,
                        help="pin the sampler thread to this CPU (the benchmark and "
                             "the driver's main thread keep their affinity)")
    parser.add_argument("--t5-work", choices=tuple(T5_CATEGORY), default="historical",
                        help="MEV_BENCH_T5_WORK for every invocation, always set explicitly "
                             "[historical: the 22-row matrix command vectors]; direct (the "
                             "primary optimized T5, six per-queue rounds) and matched-staged "
                             "(the equal-transport-copy supplement) run only the t5 "
                             "invocation, outside the 22 baseline rows")
    parser.add_argument("--list", action="store_true", help="print the matrix and exit")
    args = parser.parse_args()
    category = T5_CATEGORY[args.t5_work]
    t5_only = args.t5_work != "historical"

    if args.list:
        for name, argv, rows in MATRIX:
            print(f"{name}\t{rows}\t{' '.join(argv)}")
        return 0

    names = [name for name, _, _ in MATRIX]
    selected = names if not args.only else [n for n in args.only.split(",") if n]
    unknown = [name for name in selected if name not in names]
    if unknown:
        sys.exit(f"run_matrix: unknown invocation(s) {unknown}; see --list")
    if t5_only:
        if args.only and selected != ["t5"]:
            sys.exit(f"run_matrix: --t5-work {args.t5_work} runs only the t5 invocation")
        selected = ["t5"]

    binary = Path(args.binary).resolve()
    if not binary.is_file():
        sys.exit(f"run_matrix: {binary} is not a file")
    repo = Path(__file__).resolve().parents[2]
    head = git(repo, "rev-parse", "HEAD")
    dirty = git(repo, "status", "--porcelain", "--untracked-files=all")
    if head is None or dirty is None:
        sys.exit(f"run_matrix: cannot read the git state of {repo}")
    if dirty and not args.allow_dirty:
        sys.exit("run_matrix: the source tree has uncommitted changes; commit them or "
                 "pass --allow-dirty:\n" + dirty)

    identity = {
        "matrix": MATRIX_ID,
        "binary": str(binary),
        "binary_sha256": sha256(binary),
        "floors": args.floors == "1",
        "t5_work": args.t5_work,
        "samples_override": args.samples,
        "source_head": head,
        "source_dirty": bool(dirty),
        "source_status": dirty.splitlines(),
        "source_diff_sha256": hashlib.sha256(
            (git(repo, "diff", "HEAD") or "").encode()).hexdigest() if dirty else None,
        "driver_sha256": sha256(Path(__file__).resolve()),
    }
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    manifest_path = out / "manifest.json"
    if manifest_path.exists():
        previous = json.loads(manifest_path.read_text())
        if previous.get("identity") != identity:
            changed = sorted(key for key in identity
                             if previous.get("identity", {}).get(key) != identity[key])
            sys.exit(f"run_matrix: {out} belongs to another binary, flag set or source "
                     f"state (differs in {changed}); use a new --out")
        manifest = previous
    else:
        if any(out.iterdir()):
            sys.exit(f"run_matrix: {out} is not empty and has no manifest")
        manifest = {"identity": identity, "invocations": {}, "sessions": []}
    manifest["official"] = args.samples is None and not dirty
    manifest["supplement"] = args.t5_work == "matched-staged"
    manifest["category"] = category
    manifest["sessions"].append({
        "started_ns": time.time_ns(),
        "driver_argv": sys.argv,
        "selected": selected,
        "topology": topology(),
    })

    def save():
        temporary = manifest_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
        temporary.replace(manifest_path)

    save()
    env = dict(os.environ)
    env["MEV_BENCH_FLOORS"] = args.floors
    env["MEV_BENCH_T5_WORK"] = args.t5_work
    for key in ("MEV_BENCH_PERF_CTL", "MEV_BENCH_PERF_ACK", "MEV_BENCH_PERF_SCOPE"):
        env.pop(key, None)

    failed = []
    for name, base_argv, expected_rows in MATRIX:
        if name not in selected:
            continue
        done = manifest["invocations"].get(name)
        if done and done.get("ok") and not args.rerun:
            print(f"run_matrix: {name}: already passed, skipped", file=sys.stderr)
            continue
        argv = with_samples(base_argv, args.samples) if args.samples else list(base_argv)
        attempt = 1 + (done.get("attempt", 0) if done else 0)
        stem = out / f"{name}.attempt{attempt}"
        command = [str(binary)] + argv
        if sha256(binary) != identity["binary_sha256"]:
            sys.exit("run_matrix: the binary changed during the run")
        print(f"run_matrix: {name}: {' '.join(command)}", file=sys.stderr)
        before = snapshot()
        with open(f"{stem}.stdout.jsonl", "wb") as stdout, \
                open(f"{stem}.stderr.txt", "wb") as stderr:
            child = subprocess.Popen(command, stdout=stdout, stderr=stderr, env=env,
                                     stdin=subprocess.DEVNULL)
            sampler = Sampler(child.pid, f"{stem}.proc-samples.jsonl",
                              args.sample_interval, args.sampler_cpu)
            sampler.start()
            exit_code = child.wait()
            sampler.stop.set()
            sampler.join()
        after = snapshot()
        problems, matrix_rows = validate(f"{stem}.stdout.jsonl", argv, args.floors == "1",
                                         args.t5_work, exit_code)
        if matrix_rows != expected_rows and not problems:
            problems.append(f"{matrix_rows} matrix rows, expected {expected_rows}")
        record = {
            "ok": not problems,
            "attempt": attempt,
            "argv": command,
            "wp1_argv_unchanged": argv == base_argv,
            "env": {"MEV_BENCH_FLOORS": args.floors, "MEV_BENCH_T5_WORK": args.t5_work},
            "exit_code": exit_code,
            "start_ns": before["time_ns"],
            "end_ns": after["time_ns"],
            "elapsed_s": round((after["monotonic_ns"] - before["monotonic_ns"]) / 1e9, 3),
            "matrix_rows": matrix_rows,
            "problems": problems,
            "stdout": f"{stem.name}.stdout.jsonl",
            "stdout_sha256": sha256(f"{stem}.stdout.jsonl"),
            "stderr": f"{stem.name}.stderr.txt",
            "proc_samples": f"{stem.name}.proc-samples.jsonl",
            "proc_sample_count": sampler.count,
            "host": deltas(before, after, child.pid),
        }
        manifest["invocations"][name] = record
        save()
        if problems:
            failed.append(name)
            print(f"run_matrix: {name}: FAILED: {'; '.join(problems)}", file=sys.stderr)
        else:
            print(f"run_matrix: {name}: ok, {matrix_rows} rows, "
                  f"{record['elapsed_s']} s", file=sys.stderr)

    passed = {name: rec for name, rec in manifest["invocations"].items() if rec.get("ok")}
    manifest["sessions"][-1]["ended_ns"] = time.time_ns()
    if t5_only:
        # Not part of the 22-row matrix: complete once its t5 invocation
        # passed. direct is the primary optimized T5 (its six per-queue
        # rounds), matched-staged the equal-transport-copy supplement.
        rows = sum(rec["matrix_rows"] for rec in passed.values())
        manifest["complete"] = "t5" in passed
        manifest["matrix_rows_passed"] = 0
        if args.t5_work == "direct":
            manifest["primary_optimized_rows_passed"] = rows
        else:
            manifest["supplement_rows_passed"] = rows
        save()
        print(f"run_matrix: {category} t5_work={args.t5_work}: t5 "
              f"{'passed' if manifest['complete'] else 'not passed'}, "
              f"{rows} per-queue round rows outside the 22; "
              f"manifest {manifest_path}", file=sys.stderr)
        return 1 if failed else 0
    manifest["complete"] = len(passed) == len(MATRIX)
    manifest["matrix_rows_passed"] = sum(rec["matrix_rows"] for rec in passed.values())
    save()
    print(f"run_matrix: {len(passed)}/{len(MATRIX)} invocations passed, "
          f"{manifest['matrix_rows_passed']}/22 rows; manifest {manifest_path}",
          file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
