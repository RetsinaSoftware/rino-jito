//! CPU affinity, topology and the pin plan of a run.

use {
    serde_json::{Value, json},
    std::collections::BTreeMap,
};

const MASK_WORDS: usize = 16; // 1024 CPUs

fn mask_ptr(mask: &mut [u64; MASK_WORDS]) -> *mut libc::cpu_set_t {
    mask.as_mut_ptr().cast()
}

/// CPUs this process may run on, in ascending order.
pub fn allowed() -> Result<Vec<usize>, String> {
    let mut mask = [0u64; MASK_WORDS];
    // SAFETY: `mask` is a writable bitmask of the size passed.
    let rc =
        unsafe { libc::sched_getaffinity(0, core::mem::size_of_val(&mask), mask_ptr(&mut mask)) };
    if rc != 0 {
        return Err(format!(
            "sched_getaffinity: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok((0..MASK_WORDS * 64)
        .filter(|cpu| (mask[cpu / 64] >> (cpu % 64)) & 1 == 1)
        .collect())
}

/// Pins the calling thread to `cpu` and confirms that it runs there.
pub fn pin(cpu: usize) -> Result<(), String> {
    if cpu >= MASK_WORDS * 64 {
        return Err(format!("cpu {cpu} out of range"));
    }
    let mut mask = [0u64; MASK_WORDS];
    mask[cpu / 64] |= 1 << (cpu % 64);
    // SAFETY: `mask` is a valid bitmask of the size passed; 0 is this thread.
    let rc =
        unsafe { libc::sched_setaffinity(0, core::mem::size_of_val(&mask), mask_ptr(&mut mask)) };
    if rc != 0 {
        return Err(format!(
            "sched_setaffinity({cpu}): {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: no preconditions.
    let on = unsafe { libc::sched_getcpu() };
    if on != cpu as i32 {
        return Err(format!("pinned to cpu {cpu} but running on {on}"));
    }
    Ok(())
}

/// Remembers the calling thread's affinity mask and puts it back when
/// dropped, on every exit path. Rows that pin the calling (main) thread hold
/// one, so that the caller's cpuset is what the next row plans with.
pub struct AffinityGuard {
    mask: [u64; MASK_WORDS],
}

impl AffinityGuard {
    pub fn save() -> Result<Self, String> {
        let mut mask = [0u64; MASK_WORDS];
        // SAFETY: `mask` is a writable bitmask of the size passed.
        let rc = unsafe {
            libc::sched_getaffinity(0, core::mem::size_of_val(&mask), mask_ptr(&mut mask))
        };
        if rc != 0 {
            return Err(format!(
                "sched_getaffinity: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { mask })
    }
}

impl Drop for AffinityGuard {
    fn drop(&mut self) {
        // SAFETY: `mask` is a valid bitmask of the size passed; 0 is this
        // thread.
        let rc = unsafe {
            libc::sched_setaffinity(
                0,
                core::mem::size_of_val(&self.mask),
                mask_ptr(&mut self.mask),
            )
        };
        if rc != 0 {
            eprintln!(
                "mev-bench: could not restore the thread affinity: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

fn sysfs(cpu: usize, leaf: &str) -> Option<String> {
    std::fs::read_to_string(format!("/sys/devices/system/cpu/cpu{cpu}/topology/{leaf}"))
        .ok()
        .map(|s| s.trim().to_string())
}

/// `(package, core)` of a CPU; `None` if sysfs does not say.
pub fn core_of(cpu: usize) -> Option<(u32, u32)> {
    Some((
        sysfs(cpu, "physical_package_id")?.parse().ok()?,
        sysfs(cpu, "core_id")?.parse().ok()?,
    ))
}

pub fn parse_cpu_list(text: &str) -> Result<Vec<usize>, String> {
    let mut out = Vec::new();
    for part in text.split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((lo, hi)) => {
                let lo: usize = lo.parse().map_err(|_| format!("bad cpu list {text:?}"))?;
                let hi: usize = hi.parse().map_err(|_| format!("bad cpu list {text:?}"))?;
                out.extend(lo..=hi);
            }
            None => out.push(part.parse().map_err(|_| format!("bad cpu list {text:?}"))?),
        }
    }
    Ok(out)
}

/// Explicit CPU choices from the command line.
#[derive(Clone, Debug, Default)]
pub struct CpuOptions {
    pub producers: Option<Vec<usize>>,
    pub consumer: Option<usize>,
    pub helper: Option<usize>,
}

/// Where every thread of a row runs.
#[derive(Clone, Debug)]
pub struct Plan {
    pub producers: Vec<usize>,
    pub consumer: usize,
    pub helper: usize,
}

pub const DEFAULT_PRODUCER: usize = 6;
pub const DEFAULT_CONSUMER: usize = 7;
pub const DEFAULT_HELPER: usize = 8;

/// Builds the pin plan. Fails, naming what is missing, if the allowed CPUs
/// cannot host one thread per CPU.
///
/// Defaults: consumer 7, helper 8; one producer on CPU 6; several producers
/// on the remaining allowed CPUs, one per physical core first, then the SMT
/// siblings of those cores, and only last the siblings of the consumer and
/// helper cores.
pub fn plan(producers: usize, options: &CpuOptions) -> Result<Plan, String> {
    let allowed = allowed()?;
    let consumer = options.consumer.unwrap_or(DEFAULT_CONSUMER);
    let helper = options.helper.unwrap_or(DEFAULT_HELPER);
    let chosen = match &options.producers {
        Some(list) => {
            if list.len() < producers {
                return Err(format!(
                    "--producer-cpus names {} CPUs, {producers} producers need one each",
                    list.len()
                ));
            }
            list[..producers].to_vec()
        }
        None if producers == 1 => vec![DEFAULT_PRODUCER],
        None => {
            let reserved = [core_of(consumer), core_of(helper)];
            let mut by_core: BTreeMap<(u32, u32), Vec<usize>> = BTreeMap::new();
            let mut last = Vec::new();
            for cpu in allowed.iter().copied() {
                if cpu == consumer || cpu == helper {
                    continue;
                }
                match core_of(cpu) {
                    Some(core) if reserved.contains(&Some(core)) => last.push(cpu),
                    Some(core) => by_core.entry(core).or_default().push(cpu),
                    // Unknown topology: treat as its own core.
                    None => by_core.entry((u32::MAX, cpu as u32)).or_default().push(cpu),
                }
            }
            let mut order = Vec::new();
            let depth = by_core.values().map(Vec::len).max().unwrap_or(0);
            for level in 0..depth {
                // Interleave packages at each SMT level.
                let mut level_cpus: Vec<usize> = by_core
                    .values()
                    .filter_map(|cpus| cpus.get(level).copied())
                    .collect();
                level_cpus.sort_unstable();
                order.extend(level_cpus);
            }
            order.extend(last);
            if order.len() < producers {
                return Err(format!(
                    "{producers} producers need {producers} CPUs besides consumer {consumer} and \
                     helper {helper}; only {} are allowed ({allowed:?})",
                    order.len()
                ));
            }
            order.truncate(producers);
            order
        }
    };
    let plan = Plan {
        producers: chosen,
        consumer,
        helper,
    };
    let mut all = plan.producers.clone();
    all.push(consumer);
    all.push(helper);
    for cpu in &all {
        if !allowed.contains(cpu) {
            return Err(format!("cpu {cpu} is not in the allowed set {allowed:?}"));
        }
    }
    let mut unique = all.clone();
    unique.sort_unstable();
    unique.dedup();
    if unique.len() != all.len() {
        return Err(format!("pin plan uses a CPU twice: {all:?}"));
    }
    Ok(plan)
}

impl Plan {
    /// The actual pin map, with the physical core of every CPU and how many
    /// physical cores the producers really have.
    pub fn json(&self) -> Value {
        let describe = |cpu: usize| {
            let core = core_of(cpu);
            json!({
                "cpu": cpu,
                "package": core.map(|c| c.0),
                "core_id": core.map(|c| c.1),
                "thread_siblings": sysfs(cpu, "thread_siblings_list"),
            })
        };
        let mut cores: BTreeMap<(u32, u32), u32> = BTreeMap::new();
        let mut unknown = 0u32;
        for cpu in &self.producers {
            match core_of(*cpu) {
                Some(core) => *cores.entry(core).or_default() += 1,
                None => unknown += 1,
            }
        }
        let shared = cores.values().filter(|n| **n > 1).count();
        let reserved = [core_of(self.consumer), core_of(self.helper)];
        let on_reserved = self
            .producers
            .iter()
            .filter(|cpu| {
                let core = core_of(**cpu);
                core.is_some() && reserved.contains(&core)
            })
            .count();
        json!({
            "producers": self.producers.iter().map(|c| describe(*c)).collect::<Vec<_>>(),
            "producer_cpu_ids": self.producers,
            "consumer": describe(self.consumer),
            "helper": describe(self.helper),
            "producer_physical_cores": cores.len(),
            "producer_cores_shared_by_smt_siblings": shared,
            "producers_on_consumer_or_helper_core": on_reserved,
            "producers_with_unknown_topology": unknown,
            "note": "producers are dedicated logical CPUs; they are dedicated physical cores \
                     only where producer_cores_shared_by_smt_siblings and \
                     producers_on_consumer_or_helper_core are 0",
        })
    }
}
