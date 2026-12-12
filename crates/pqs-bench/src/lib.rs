#![forbid(unsafe_code)]

use hdrhistogram::Histogram;
use pqs_codec::{AuthBlob, signing_digest};
use pqs_crypto::{PqsBackend, PublicKey, SecretKey, SignatureBackend};
use pqs_types::{AlgId, BackendId, NumberLabel, SuiteId};
use rand::seq::SliceRandom;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use thiserror::Error;

pub use pqs_ffi::pin_thread_to_cpus;

#[derive(Debug, Error)]
pub enum BenchError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] pqs_types::CryptoError),
    #[error("codec error: {0}")]
    Codec(#[from] pqs_codec::CodecError),
    #[error("invalid config: {0}")]
    Config(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchConfig {
    pub warmup_secs: u64,
    pub steady_secs: u64,
    pub repetitions: usize,
    pub min_fast_samples: usize,
    pub min_slow_samples: usize,
    pub max_cv_percent: f64,
    pub msg_sizes: Vec<usize>,
    pub batch_sizes: Vec<usize>,
    pub corpus_fast_keys: usize,
    pub corpus_slh_keys: usize,
    pub seed: u64,
    pub thread_profiles: Vec<String>,
    pub backends: Vec<String>,
    pub suites: Vec<String>,
    #[serde(default)]
    pub slh_single_msg_only: bool,
    #[serde(default)]
    pub batch_first_msg_only: bool,
}

impl BenchConfig {
    pub fn from_file(path: &Path) -> Result<Self, BenchError> {
        let s = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&s)?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuEntry {
    pub cpu: usize,
    pub core: usize,
    pub socket: usize,
    pub online: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuTopology {
    pub entries: Vec<CpuEntry>,
    pub raw_lscpu: String,
}

impl CpuTopology {
    pub fn detect() -> Self {
        let out = Command::new("lscpu").arg("-e").output();
        let raw = match out {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
            _ => String::new(),
        };
        let mut entries = Vec::new();
        for line in raw.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4
                && let (Ok(cpu), Ok(socket), Ok(core)) = (
                    cols[0].parse::<usize>(),
                    cols[2].parse::<usize>(),
                    cols[3].parse::<usize>(),
                )
            {
                let online = cols.last().is_none_or(|v| *v == "yes");
                if online {
                    entries.push(CpuEntry {
                        cpu,
                        core,
                        socket,
                        online,
                    });
                }
            }
        }
        Self {
            entries,
            raw_lscpu: raw,
        }
    }

    pub fn cpus_for_profile(&self, profile: &str) -> Vec<usize> {
        match profile {
            "1" | "1p" | "1e" => self.entries.first().map(|e| vec![e.cpu]).unwrap_or_else(|| vec![0]),
            "physical" => {
                let mut seen = BTreeMap::new();
                for e in &self.entries {
                    seen.entry((e.socket, e.core)).or_insert(e.cpu);
                }
                seen.into_values().collect()
            }
            "all" => self.entries.iter().map(|e| e.cpu).collect(),
            other => other
                .split(',')
                .filter_map(|s| s.trim().parse::<usize>().ok())
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryProbe {
    pub suite: String,
    pub backend: String,
    pub peak_rss_kb: u64,
    pub heap_high_water_bytes: usize,
    pub stack_high_water_bytes: usize,
}

pub fn read_vm_hwm_kb() -> u64 {
    if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:")
                && let Some(kb) = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok())
            {
                return kb;
            }
        }
    }
    0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchSampleRow {
    pub run_id: String,
    pub label: NumberLabel,
    pub backend: String,
    pub suite: String,
    pub op: String,
    pub msg_len: usize,
    pub batch: usize,
    pub threads: usize,
    pub core_set: String,
    pub iter: usize,
    pub ns: u64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchSummaryRow {
    pub label: NumberLabel,
    pub backend: String,
    pub suite: String,
    pub op: String,
    pub msg_len: usize,
    pub batch: usize,
    pub threads: usize,
    pub core_set: String,
    pub samples: usize,
    pub p50_ns: u64,
    pub p95_ns: u64,
    pub p99_ns: u64,
    pub p999_ns: u64,
    pub mean_ns: f64,
    pub cv_percent: f64,
    pub reruns_for_cv: usize,
    pub kernel_p50_ns: Option<u64>,
}

pub struct CorpusEntry {
    pub pk: PublicKey,
    pub sk: SecretKey,
}

pub fn generate_corpus(
    backend: BackendId,
    alg: AlgId,
    count: usize,
) -> Result<(Vec<CorpusEntry>, String), BenchError> {
    let mut ctx = PqsBackend::new(backend, alg)?;
    let mut entries = Vec::with_capacity(count);
    let mut hasher = Sha256::new();
    for _ in 0..count {
        let (pk, sk) = ctx.keypair()?;
        hasher.update(pk.as_bytes());
        entries.push(CorpusEntry { pk, sk });
    }
    let hash = hex::encode(hasher.finalize());
    Ok((entries, hash))
}

pub fn read_cpu_freq_khz() -> Option<u64> {
    std::fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
}

pub fn read_thermal_mc() -> Option<i64> {
    std::fs::read_to_string("/sys/class/thermal/thermal_zone0/temp")
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
}

#[allow(clippy::too_many_arguments)]
fn summarize_cell(
    backend: &str,
    suite: &str,
    op: &str,
    msg_len: usize,
    batch: usize,
    threads: usize,
    core_set: &str,
    rep_medians: &[f64],
    hist: &Histogram<u64>,
    reruns_for_cv: usize,
    kernel_p50_ns: Option<u64>,
) -> BenchSummaryRow {
    let n = rep_medians.len().max(1) as f64;
    let mean = rep_medians.iter().sum::<f64>() / n;
    let var = if rep_medians.len() > 1 {
        rep_medians.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / ((rep_medians.len() - 1) as f64)
    } else {
        0.0
    };
    let cv_percent = if mean > 0.0 {
        (var.sqrt() / mean) * 100.0
    } else {
        0.0
    };

    BenchSummaryRow {
        label: NumberLabel::Measured,
        backend: backend.to_string(),
        suite: suite.to_string(),
        op: op.to_string(),
        msg_len,
        batch,
        threads,
        core_set: core_set.to_string(),
        samples: hist.len() as usize,
        p50_ns: hist.value_at_quantile(0.50),
        p95_ns: hist.value_at_quantile(0.95),
        p99_ns: hist.value_at_quantile(0.99),
        p999_ns: hist.value_at_quantile(0.999),
        mean_ns: mean,
        cv_percent,
        reruns_for_cv,
        kernel_p50_ns,
    }
}

type MeasureOpOutput = (Histogram<u64>, Vec<f64>, Vec<u64>);

fn measure_op<F: FnMut(usize) -> Result<(), BenchError>>(
    cfg: &BenchConfig,
    min_samples: usize,
    mut op_fn: F,
) -> Result<MeasureOpOutput, BenchError> {
    let warmup = Duration::from_secs(cfg.warmup_secs);
    let steady = Duration::from_secs(cfg.steady_secs);
    let mut hist = Histogram::<u64>::new_with_bounds(1, 60_000_000_000, 3)
        .map_err(|e| BenchError::Config(e.to_string()))?;
    let mut rep_medians = Vec::with_capacity(cfg.repetitions);
    let mut raw_samples = Vec::new();

    // Warmup (at least 1 iteration even when warmup_secs == 0)
    let w_start = Instant::now();
    let mut i = 0usize;
    op_fn(i)?;
    i += 1;
    while w_start.elapsed() < warmup && i < 2000 {
        op_fn(i)?;
        i += 1;
    }

    let per_rep_min = (min_samples / cfg.repetitions.max(1)).max(1);
    for _rep in 0..cfg.repetitions.max(1) {
        let mut rep_hist = Histogram::<u64>::new_with_bounds(1, 60_000_000_000, 3)
            .map_err(|e| BenchError::Config(e.to_string()))?;
        let r_start = Instant::now();
        let mut count = 0usize;
        while (r_start.elapsed() < steady || count < per_rep_min) && count < 200_000 {
            let t0 = Instant::now();
            op_fn(i)?;
            let ns = t0.elapsed().as_nanos().max(1) as u64;
            let _ = rep_hist.record(ns);
            let _ = hist.record(ns);
            if raw_samples.len() < 20_000 {
                raw_samples.push(ns);
            }
            i += 1;
            count += 1;
        }
        rep_medians.push(rep_hist.value_at_quantile(0.50) as f64);
    }

    Ok((hist, rep_medians, raw_samples))
}

pub type BenchRunOutput = (
    Vec<BenchSummaryRow>,
    Vec<BenchSampleRow>,
    Vec<MemoryProbe>,
    BTreeMap<String, String>,
);

pub fn run_benchmarks(
    run_id: &str,
    cfg: &BenchConfig,
) -> Result<BenchRunOutput, BenchError> {
    let topo = CpuTopology::detect();
    let mut rng = ChaCha8Rng::seed_from_u64(cfg.seed);

    let mut pairs: Vec<(BackendId, AlgId)> = Vec::new();
    for b_str in &cfg.backends {
        let b = BackendId::parse(b_str)
            .ok_or_else(|| BenchError::Config(format!("unknown backend {b_str}")))?;
        for s_str in &cfg.suites {
            let a = AlgId::parse(s_str)
                .ok_or_else(|| BenchError::Config(format!("unknown suite {s_str}")))?;
            if PqsBackend::new(b, a).is_ok() {
                pairs.push((b, a));
            }
        }
    }
    // Randomize execution order (Section 12)
    pairs.shuffle(&mut rng);

    let mut summaries = Vec::new();
    let mut samples = Vec::new();
    let mut mem_probes = Vec::new();
    let mut corpus_hashes = BTreeMap::new();

    for (backend, alg) in pairs {
        let corpus_n = if alg.is_slh() {
            cfg.corpus_slh_keys
        } else {
            cfg.corpus_fast_keys
        };
        let (corpus, hash) = generate_corpus(backend, alg, corpus_n.max(1))?;
        corpus_hashes.insert(format!("{}:{}", backend.as_str(), alg.as_str()), hash);

        let mut ctx = PqsBackend::new(backend, alg)?;
        let sizes = ctx.sizes();

        // Memory probe (dedicated stack-painted measurement + VmHWM + mallinfo2)
        let heap_before = pqs_ffi::heap_allocated_bytes();
        let stack_hw = pqs_ffi::measure_stack_high_water(move || {
            if let Ok(mut c) = PqsBackend::new(backend, alg)
                && let Ok((pk, sk)) = c.keypair()
            {
                let mut sig = vec![0u8; c.sizes().sig_max];
                let msg = [0x42u8; 32];
                if let Ok(slen) = c.sign(&sk, &msg, &mut sig) {
                    let _ = c.verify(&pk, &msg, &sig[..slen]);
                }
            }
        });
        let heap_after = pqs_ffi::heap_allocated_bytes();
        mem_probes.push(MemoryProbe {
            suite: alg.as_str().to_string(),
            backend: backend.as_str().to_string(),
            peak_rss_kb: read_vm_hwm_kb(),
            heap_high_water_bytes: heap_after.saturating_sub(heap_before).max(heap_after),
            stack_high_water_bytes: stack_hw,
        });

        let first_profile = cfg
            .thread_profiles
            .first()
            .map(String::as_str)
            .unwrap_or("1");
        let topo_cpus_first = topo.cpus_for_profile(first_profile);
        let _ = pqs_ffi::pin_thread_to_cpus(&topo_cpus_first);
        let first_core_set = topo_cpus_first
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(",");

        // Keygen does not depend on message length: measure once per (backend, suite).
        {
            let kg_min = if alg.is_slh() { cfg.min_slow_samples } else { cfg.min_fast_samples };
            let mut reruns = 0usize;
            let (mut hist, mut meds, mut raw) = measure_op(cfg, kg_min, |_| {
                let _ = ctx.keypair()?;
                Ok(())
            })?;
            let mut row = summarize_cell(
                backend.as_str(),
                alg.as_str(),
                "keygen",
                0,
                1,
                1,
                &first_core_set,
                &meds,
                &hist,
                reruns,
                None,
            );
            while row.cv_percent > cfg.max_cv_percent && reruns < 2 {
                reruns += 1;
                (hist, meds, raw) = measure_op(cfg, kg_min, |_| {
                    let _ = ctx.keypair()?;
                    Ok(())
                })?;
                row = summarize_cell(
                    backend.as_str(),
                    alg.as_str(),
                    "keygen",
                    0,
                    1,
                    1,
                    &first_core_set,
                    &meds,
                    &hist,
                    reruns,
                    None,
                );
            }
            for (idx, ns) in raw.iter().take(200).enumerate() {
                samples.push(BenchSampleRow {
                    run_id: run_id.to_string(),
                    label: NumberLabel::Measured,
                    backend: backend.as_str().to_string(),
                    suite: alg.as_str().to_string(),
                    op: "keygen".into(),
                    msg_len: 0,
                    batch: 1,
                    threads: 1,
                    core_set: first_core_set.clone(),
                    iter: idx,
                    ns: *ns,
                    status: "OK".into(),
                });
            }
            summaries.push(row);
        }

        let msg_sizes = if alg == AlgId::EcdsaK1 || (alg.is_slh() && cfg.slh_single_msg_only) {
            vec![cfg.msg_sizes.first().copied().unwrap_or(32)]
        } else {
            cfg.msg_sizes.clone()
        };

        for &msg_len in &msg_sizes {
            let msg = vec![0xABu8; msg_len];
            // Pre-sign corpus once for verify cells
            let mut sigs: Vec<Vec<u8>> = Vec::with_capacity(corpus.len());
            for entry in &corpus {
                let mut buf = vec![0u8; sizes.sig_max];
                let slen = ctx.sign(&entry.sk, &msg, &mut buf)?;
                buf.truncate(slen);
                sigs.push(buf);
            }

            for profile in &cfg.thread_profiles {
                let cpus = topo.cpus_for_profile(profile);
                let _ = pqs_ffi::pin_thread_to_cpus(&cpus);
                let core_set_str = cpus
                    .iter()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                let threads = cpus.len().max(1);

                // Single-op sign, verify on thread-profile 1 (or first profile)
                if profile == first_profile {

                    // Sign
                    let sign_min = if alg.is_slh() { cfg.min_slow_samples } else { cfg.min_fast_samples };
                    let mut reruns = 0usize;
                    let mut cur_sign_min = sign_min;
                    let mut out_sig = vec![0u8; sizes.sig_max];
                    let (mut shist, mut smeds, mut sraw) = measure_op(cfg, cur_sign_min, |idx| {
                        let e = &corpus[idx % corpus.len()];
                        let _ = ctx.sign(&e.sk, &msg, &mut out_sig)?;
                        Ok(())
                    })?;
                    let mut srow = summarize_cell(
                        backend.as_str(),
                        alg.as_str(),
                        "sign",
                        msg_len,
                        1,
                        1,
                        &core_set_str,
                        &smeds,
                        &shist,
                        reruns,
                        None,
                    );
                    let max_reruns = if alg.is_slh() { 1 } else { 3 };
                    while srow.cv_percent > cfg.max_cv_percent && reruns < max_reruns {
                        reruns += 1;
                        cur_sign_min = (cur_sign_min * 2).min(if alg.is_slh() { 100 } else { 50_000 });
                        (shist, smeds, sraw) = measure_op(cfg, cur_sign_min, |idx| {
                            let e = &corpus[idx % corpus.len()];
                            let _ = ctx.sign(&e.sk, &msg, &mut out_sig)?;
                            Ok(())
                        })?;
                        srow = summarize_cell(
                            backend.as_str(),
                            alg.as_str(),
                            "sign",
                            msg_len,
                            1,
                            1,
                            &core_set_str,
                            &smeds,
                            &shist,
                            reruns,
                            None,
                        );
                    }
                    summaries.push(srow);
                    for (idx, ns) in sraw.iter().take(200).enumerate() {
                        samples.push(BenchSampleRow {
                            run_id: run_id.to_string(),
                            label: NumberLabel::Measured,
                            backend: backend.as_str().to_string(),
                            suite: alg.as_str().to_string(),
                            op: "sign".into(),
                            msg_len,
                            batch: 1,
                            threads: 1,
                            core_set: core_set_str.clone(),
                            iter: idx,
                            ns: *ns,
                            status: "OK".into(),
                        });
                    }

                    // Verify
                    let mut reruns = 0usize;
                    let mut cur_ver_min = if alg.is_slh() { cfg.min_slow_samples } else { cfg.min_fast_samples };
                    let (mut vhist, mut vmeds, mut vraw) = measure_op(cfg, cur_ver_min, |idx| {
                        let k = idx % corpus.len();
                        let ok = ctx.verify(&corpus[k].pk, &msg, &sigs[k])?;
                        if !ok {
                            return Err(BenchError::Config("verify returned false on valid corpus".into()));
                        }
                        Ok(())
                    })?;
                    let mut vrow = summarize_cell(
                        backend.as_str(),
                        alg.as_str(),
                        "verify",
                        msg_len,
                        1,
                        1,
                        &core_set_str,
                        &vmeds,
                        &vhist,
                        reruns,
                        None,
                    );
                    let max_v_reruns = if alg.is_slh() { 1 } else { 3 };
                    while vrow.cv_percent > cfg.max_cv_percent && reruns < max_v_reruns {
                        reruns += 1;
                        cur_ver_min = (cur_ver_min * 2).min(if alg.is_slh() { 100 } else { 50_000 });
                        (vhist, vmeds, vraw) = measure_op(cfg, cur_ver_min, |idx| {
                            let k = idx % corpus.len();
                            let ok = ctx.verify(&corpus[k].pk, &msg, &sigs[k])?;
                            if !ok {
                                return Err(BenchError::Config("verify returned false on valid corpus".into()));
                            }
                            Ok(())
                        })?;
                        vrow = summarize_cell(
                            backend.as_str(),
                            alg.as_str(),
                            "verify",
                            msg_len,
                            1,
                            1,
                            &core_set_str,
                            &vmeds,
                            &vhist,
                            reruns,
                            None,
                        );
                    }
                    summaries.push(vrow);
                    for (idx, ns) in vraw.iter().take(200).enumerate() {
                        samples.push(BenchSampleRow {
                            run_id: run_id.to_string(),
                            label: NumberLabel::Measured,
                            backend: backend.as_str().to_string(),
                            suite: alg.as_str().to_string(),
                            op: "verify".into(),
                            msg_len,
                            batch: 1,
                            threads: 1,
                            core_set: core_set_str.clone(),
                            iter: idx,
                            ns: *ns,
                            status: "OK".into(),
                        });
                    }
                }

                // Multi-threaded batch verify for batch sizes > 1 (on multi-thread profiles; skip huge SLH batches)
                if threads <= 1 || (cfg.batch_first_msg_only && msg_len != msg_sizes[0]) {
                    continue;
                }
                for &batch in &cfg.batch_sizes {
                    if batch <= 1 || (alg.is_slh() && batch > 256) {
                        continue;
                    }
                    let pin_slice = cpus.clone();
                    let pool = rayon::ThreadPoolBuilder::new()
                        .num_threads(threads)
                        .start_handler(move |tid| {
                            if let Some(&cpu) = pin_slice.get(tid) {
                                let _ = pqs_ffi::pin_thread_to_cpus(&[cpu]);
                            }
                        })
                        .build()
                        .map_err(|e| BenchError::Config(e.to_string()))?;
                    // Pre-warm worker threads before timed repetitions.
                    pool.install(|| {
                        use rayon::prelude::*;
                        (0..threads).into_par_iter().for_each(|_| {});
                    });
                    let mut b_min = if batch >= 65_536 {
                        if alg == AlgId::EcdsaK1 { 40 } else { 15 }
                    } else if batch >= 4_096 {
                        30
                    } else if alg.is_slh() {
                        (2_000usize / batch.max(1)).max(25)
                    } else {
                        (15_000usize / batch.max(1)).max(40)
                    };
                    let max_b_reruns = if batch >= 65_536 && alg != AlgId::EcdsaK1 { 1 } else { 3 };
                    let mut reruns = 0usize;
                    let run_cpu_batch = |n_min: usize| -> Result<MeasureOpOutput, BenchError> {
                        measure_op(cfg, n_min, |_| {
                            pool.install(|| {
                                use rayon::prelude::*;
                                use std::cell::RefCell;
                                thread_local! {
                                    static TLS_CTX: RefCell<Option<(BackendId, AlgId, PqsBackend)>> = const { RefCell::new(None) };
                                }
                                (0..batch).into_par_iter().for_each(|idx| {
                                    let k = idx % corpus.len();
                                    TLS_CTX.with(|cell| {
                                        let mut borrow = cell.borrow_mut();
                                        let need_new = match borrow.as_ref() {
                                            Some((b, a, _)) => *b != backend || *a != alg,
                                            None => true,
                                        };
                                        if need_new {
                                            *borrow = Some((
                                                backend,
                                                alg,
                                                PqsBackend::new(backend, alg).expect("thread backend"),
                                            ));
                                        }
                                        if let Some((_, _, ref mut local_ctx)) = *borrow {
                                            let _ = local_ctx.verify(&corpus[k].pk, &msg, &sigs[k]);
                                        }
                                    });
                                });
                            });
                            Ok(())
                        })
                    };
                    // Warm up thread-local backends before timed repetitions.
                    let _ = run_cpu_batch(1)?;
                    let (mut bhist, mut bmeds, _) = run_cpu_batch(b_min)?;
                    let mut brow = summarize_cell(
                        backend.as_str(),
                        alg.as_str(),
                        "verify_batch",
                        msg_len,
                        batch,
                        threads,
                        &core_set_str,
                        &bmeds,
                        &bhist,
                        reruns,
                        None,
                    );
                    while brow.cv_percent > cfg.max_cv_percent && reruns < max_b_reruns {
                        reruns += 1;
                        b_min = (b_min * 2).min(if batch >= 65_536 && alg != AlgId::EcdsaK1 { 20 } else if batch >= 4_096 { 80 } else { 3_000 });
                        (bhist, bmeds, _) = run_cpu_batch(b_min)?;
                        brow = summarize_cell(
                            backend.as_str(),
                            alg.as_str(),
                            "verify_batch",
                            msg_len,
                            batch,
                            threads,
                            &core_set_str,
                            &bmeds,
                            &bhist,
                            reruns,
                            None,
                        );
                    }
                    summaries.push(brow);
                }
                eprintln!("[bench] {}/{} msg={} t={} done", backend.as_str(), alg.as_str(), msg_len, threads);
            }
        }
    }

    // Encode / decode AuthBlob benchmark (Section 12)
    for &suite in SuiteId::ON_CHAIN {
        let blob = AuthBlob {
            suite,
            key_epoch: 1,
            pk: Some(vec![0x11; suite.pk_len()]),
            ecdsa_sig: if suite.has_ecdsa() { Some([0x22; 65]) } else { None },
            pq_sig: if suite.pq_sig_len() > 0 { Some(vec![0x33; suite.pq_sig_len()]) } else { None },
        };
        let encoded = blob.encode()?;
        let mut e_min = cfg.min_fast_samples;
        let mut e_reruns = 0usize;
        let (mut ehist, mut emeds, _) = measure_op(cfg, e_min, |_| {
            let _ = blob.encode()?;
            Ok(())
        })?;
        let mut erow = summarize_cell(
            "codec",
            &format!("0x{:02x}", suite as u8),
            "encode",
            encoded.len(),
            1,
            1,
            "0",
            &emeds,
            &ehist,
            e_reruns,
            None,
        );
        while erow.cv_percent > cfg.max_cv_percent && e_reruns < 3 {
            e_reruns += 1;
            e_min = (e_min * 2).min(50_000);
            (ehist, emeds, _) = measure_op(cfg, e_min, |_| {
                let _ = blob.encode()?;
                Ok(())
            })?;
            erow = summarize_cell(
                "codec",
                &format!("0x{:02x}", suite as u8),
                "encode",
                encoded.len(),
                1,
                1,
                "0",
                &emeds,
                &ehist,
                e_reruns,
                None,
            );
        }
        summaries.push(erow);

        let mut d_min = cfg.min_fast_samples;
        let mut d_reruns = 0usize;
        let (mut dhist, mut dmeds, _) = measure_op(cfg, d_min, |_| {
            let _ = AuthBlob::decode(&encoded)?;
            Ok(())
        })?;
        let mut drow = summarize_cell(
            "codec",
            &format!("0x{:02x}", suite as u8),
            "decode",
            encoded.len(),
            1,
            1,
            "0",
            &dmeds,
            &dhist,
            d_reruns,
            None,
        );
        while drow.cv_percent > cfg.max_cv_percent && d_reruns < 3 {
            d_reruns += 1;
            d_min = (d_min * 2).min(50_000);
            (dhist, dmeds, _) = measure_op(cfg, d_min, |_| {
                let _ = AuthBlob::decode(&encoded)?;
                Ok(())
            })?;
            drow = summarize_cell(
                "codec",
                &format!("0x{:02x}", suite as u8),
                "decode",
                encoded.len(),
                1,
                1,
                "0",
                &dmeds,
                &dhist,
                d_reruns,
                None,
            );
        }
        summaries.push(drow);
        let _ = signing_digest(1, alloy::primitives::Address::ZERO, 0, 1, suite, alloy::primitives::Address::ZERO, alloy::primitives::U256::ZERO, &[], 0);
    }

    if cfg!(feature = "gpu") {
        let msg_len = cfg.msg_sizes.first().copied().unwrap_or(32);
        let msg = vec![0xABu8; msg_len];
        for alg in [AlgId::Mldsa44, AlgId::Mldsa65, AlgId::Mldsa87] {
            if let Ok(mut gpu_ctx) = PqsBackend::new(BackendId::Cupqc, alg) {
                let mut oqs_ctx = PqsBackend::new(BackendId::Oqs, alg)?;
                let sz = oqs_ctx.sizes();
                let (pk, sk) = oqs_ctx.keypair()?;
                let mut sig = vec![0u8; sz.sig_max];
                let slen = oqs_ctx.sign(&sk, &msg, &mut sig)?;
                if slen != sz.sig_max {
                    continue;
                }
                for &batch in &cfg.batch_sizes {
                    let mut pks = Vec::with_capacity(batch * sz.pk);
                    let mut sigs = Vec::with_capacity(batch * sz.sig_max);
                    let mut msgs = Vec::with_capacity(batch * msg_len);
                    for _ in 0..batch {
                        pks.extend_from_slice(pk.as_bytes());
                        sigs.extend_from_slice(&sig);
                        msgs.extend_from_slice(&msg);
                    }
                    let mut out = vec![0u8; batch];
                    if gpu_ctx
                        .verify_batch(&pks, &sigs, &msgs, sz.pk, sz.sig_max, msg_len, &mut out)
                        .is_err()
                    {
                        continue;
                    }
                    // Warm up CUDA streams/PTX module before timed repetitions
                    for _ in 0..4 {
                        let _ = gpu_ctx.verify_batch(&pks, &sigs, &msgs, sz.pk, sz.sig_max, msg_len, &mut out);
                    }
                    let mut g_min = if batch >= 65_536 {
                        20
                    } else if batch >= 4_096 {
                        40
                    } else {
                        250
                    };
                    let mut g_reruns = 0usize;
                    let mut last_kns = 0u64;
                    let (mut ghist, mut gmeds, _) = measure_op(cfg, g_min, |_| {
                        gpu_ctx
                            .verify_batch(&pks, &sigs, &msgs, sz.pk, sz.sig_max, msg_len, &mut out)
                            .map_err(BenchError::Crypto)?;
                        last_kns = gpu_ctx.last_gpu_timings().0;
                        Ok(())
                    })?;
                    let mut grow = summarize_cell(
                        BackendId::Cupqc.as_str(),
                        alg.as_str(),
                        "verify_batch",
                        msg_len,
                        batch,
                        1,
                        "gpu0",
                        &gmeds,
                        &ghist,
                        g_reruns,
                        Some(last_kns),
                    );
                    while grow.cv_percent > cfg.max_cv_percent && g_reruns < 3 {
                        g_reruns += 1;
                        g_min = (g_min * 2).min(if batch >= 65_536 { 40 } else { 1_000 });
                        (ghist, gmeds, _) = measure_op(cfg, g_min, |_| {
                            gpu_ctx
                                .verify_batch(&pks, &sigs, &msgs, sz.pk, sz.sig_max, msg_len, &mut out)
                                .map_err(BenchError::Crypto)?;
                            last_kns = gpu_ctx.last_gpu_timings().0;
                            Ok(())
                        })?;
                        grow = summarize_cell(
                            BackendId::Cupqc.as_str(),
                            alg.as_str(),
                            "verify_batch",
                            msg_len,
                            batch,
                            1,
                            "gpu0",
                            &gmeds,
                            &ghist,
                            g_reruns,
                            Some(last_kns),
                        );
                    }
                    summaries.push(grow);
                }
            }
        }
    }

    Ok((summaries, samples, mem_probes, corpus_hashes))
}

/// Measures genuine Rust->C FFI verify overhead on pinned CPU 0 using identical
/// CLOCK_MONOTONIC batched loops over the same context, keypair, and signature.
/// Returns `(c_ns_per_op, rust_ns_per_op)`.
pub fn measure_ffi_overhead_pair(
    backend: BackendId,
    alg: AlgId,
    iters: u32,
) -> Result<(u64, u64), BenchError> {
    let iters = iters.max(100);
    let _ = pin_thread_to_cpus(&[0]);
    let mut ctx = PqsBackend::new(backend, alg)?;
    let (pk, sk) = ctx.keypair()?;
    let msg = [0x42u8; 32];
    let mut sig = vec![0u8; ctx.sizes().sig_max];
    let slen = ctx.sign(&sk, &msg, &mut sig)?;
    let sig_slice = &sig[..slen];

    // Warm up caches and branch predictors on both paths
    let _ = ctx.verify_c_loop_ns(&pk, &msg, sig_slice, 100);
    for _ in 0..100 {
        let _ = std::hint::black_box(ctx.verify(&pk, &msg, sig_slice)?);
    }

    let mut c_samples = Vec::with_capacity(9);
    let mut r_samples = Vec::with_capacity(9);
    for round in 0..9usize {
        let run_rust = |c: &mut PqsBackend| -> Result<u64, BenchError> {
            let t0 = Instant::now();
            for _ in 0..iters {
                let ok = c.verify(&pk, &msg, sig_slice)?;
                std::hint::black_box(ok);
            }
            Ok(t0.elapsed().as_nanos() as u64)
        };
        if round % 2 == 0 {
            c_samples.push(ctx.verify_c_loop_ns(&pk, &msg, sig_slice, iters) / u64::from(iters));
            r_samples.push(run_rust(&mut ctx)? / u64::from(iters));
        } else {
            r_samples.push(run_rust(&mut ctx)? / u64::from(iters));
            c_samples.push(ctx.verify_c_loop_ns(&pk, &msg, sig_slice, iters) / u64::from(iters));
        }
    }
    c_samples.sort_unstable();
    r_samples.sort_unstable();
    Ok((c_samples[c_samples.len() / 2], r_samples[r_samples.len() / 2]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bench_topology_config_and_smoke_run_work() {
        let _ = read_vm_hwm_kb();
        let _ = read_cpu_freq_khz();
        let _ = read_thermal_mc();
        let topo = CpuTopology::detect();
        assert!(!topo.entries.is_empty());
        assert_eq!(topo.cpus_for_profile("1").len(), 1);
        assert!(!topo.cpus_for_profile("physical").is_empty());
        assert_eq!(topo.cpus_for_profile("all").len(), topo.entries.len());

        let file_cfg = BenchConfig::from_file(Path::new("../../configs/dev_e2e.toml")).unwrap();
        assert_eq!(file_cfg.max_cv_percent, 5.0);
        assert!(BenchConfig::from_file(Path::new("missing.toml")).is_err());

        let smoke_cfg = BenchConfig {
            warmup_secs: 0,
            steady_secs: 0,
            repetitions: 2,
            min_fast_samples: 10,
            min_slow_samples: 4,
            max_cv_percent: 100.0,
            msg_sizes: vec![32],
            batch_sizes: vec![1, 4],
            corpus_fast_keys: 2,
            corpus_slh_keys: 1,
            seed: 42,
            thread_profiles: vec!["1".into(), "physical".into()],
            backends: vec!["secp".into(), "oqs".into()],
            suites: vec!["ecdsa_k1".into(), "mldsa44".into()],
            slh_single_msg_only: true,
            batch_first_msg_only: true,
        };
        let (sums, samps, probes, hashes) = run_benchmarks("smoke", &smoke_cfg).unwrap();
        assert!(!sums.is_empty());
        assert!(!samps.is_empty());
        assert!(!probes.is_empty());
        assert!(probes.iter().all(|p| p.stack_high_water_bytes > 0));
        assert!(hashes.contains_key("oqs:mldsa44"));

        let (c_ns, r_ns) = measure_ffi_overhead_pair(BackendId::Oqs, AlgId::Mldsa44, 100).unwrap();
        assert!(c_ns > 0 && r_ns > 0);
    }
}
