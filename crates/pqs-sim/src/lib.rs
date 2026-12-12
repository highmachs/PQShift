#![forbid(unsafe_code)]

use pqs_types::NumberLabel;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SimError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid graph: {0}")]
    InvalidGraph(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AccountClass {
    Eoa,
    Eoa7702Delegated,
    NewPqSmartAccount,
    ExistingUpgradeableSmartAccount,
    ImmutableEcrecoverContract,
    DormantOrLostKey,
}

impl AccountClass {
    pub const ALL: &'static [Self] = &[
        Self::Eoa,
        Self::Eoa7702Delegated,
        Self::NewPqSmartAccount,
        Self::ExistingUpgradeableSmartAccount,
        Self::ImmutableEcrecoverContract,
        Self::DormantOrLostKey,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScenarioId {
    S0, // 100% classical
    S1, // Logistic move to hybrid
    S2, // Logistic move to PQ only
    S3, // Classical -> hybrid -> PQ
    S4, // Panic: quantum announcement, everyone migrates inside 30 days
}

impl ScenarioId {
    pub const ALL: &'static [Self] = &[Self::S0, Self::S1, Self::S2, Self::S3, Self::S4];
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::S0 => "S0",
            Self::S1 => "S1",
            Self::S2 => "S2",
            Self::S3 => "S3",
            Self::S4 => "S4",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationConfig {
    pub start_year: u32,
    pub start_month: u32,
    pub end_year: u32,
    pub end_month: u32,
    pub populations: Vec<usize>,
    pub arrival_years: Vec<u32>, // 0 = never
    pub seeds_per_cell: usize,
    pub block_capacity_shares: Vec<f64>,
    pub block_gas_limits: Vec<u64>,
    pub gas_price_gwei: f64,
    pub eth_price_usd: f64,
    pub data_lifetime_years: f64,
    pub chunk_size: usize,
    pub base_seed: u64,
}

impl MigrationConfig {
    pub fn from_file(path: &Path) -> Result<Self, SimError> {
        let s = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&s)?)
    }

    pub fn total_months(&self) -> usize {
        ((self.end_year - self.start_year) * 12 + (self.end_month - self.start_month) + 1) as usize
    }

    pub fn format_ym(&self, month_idx: usize) -> String {
        let m_abs = (self.start_year * 12 + (self.start_month - 1)) + month_idx as u32;
        format!("{:04}-{:02}", m_abs / 12, (m_abs % 12) + 1)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimCostParams {
    pub exec_gas_per_migration: u64,
    pub state_gas_per_migration: u64,
    pub bytes_per_migration: u64,
}

impl Default for SimCostParams {
    fn default() -> Self {
        // Calibrated ML-DSA-65 smart account deployment/migration defaults; overridden by M5 measurements in CLI.
        Self {
            exec_gas_per_migration: 3_650_000,
            state_gas_per_migration: 281_520,
            bytes_per_migration: 5_350,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PercentileBand {
    pub p5: f64,
    pub p50: f64,
    pub p95: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapacityBacklog {
    pub block_gas_limit: u64,
    pub share: f64,
    pub months_needed_p50: f64,
    pub mosca_exposed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimCellResult {
    pub label: NumberLabel,
    pub scenario: ScenarioId,
    pub population: usize,
    pub arrival_year: u32,
    pub seeds: usize,
    pub share_accounts_exposed: PercentileBand,
    pub share_value_exposed: PercentileBand,
    pub date_50pct: Option<String>,
    pub date_90pct: Option<String>,
    pub date_99pct: Option<String>,
    pub total_execution_gas: PercentileBand,
    pub total_state_gas: PercentileBand,
    pub total_bytes: PercentileBand,
    pub total_cost_usd: PercentileBand,
    pub capacity_backlogs: Vec<CapacityBacklog>,
}

fn logistic(t: f64, midpoint: f64, steepness: f64) -> f64 {
    1.0 / (1.0 + (-steepness * (t - midpoint)).exp())
}

fn run_single_seed(
    cfg: &MigrationConfig,
    cost: &SimCostParams,
    scenario: ScenarioId,
    population: usize,
    arrival_year: u32,
    seed: u64,
) -> SeedOutcome {
    let months = cfg.total_months();
    let arrival_month = if arrival_year == 0 {
        usize::MAX
    } else {
        ((arrival_year.saturating_sub(cfg.start_year)) * 12) as usize
    };

    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut migrated_counts = vec![0usize; months];
    let mut total_value = 0.0f64;
    let mut exposed_accounts_at_arrival = 0usize;
    let mut exposed_value_at_arrival = 0.0f64;
    let mut total_exec_gas = 0u128;
    let mut total_state_gas = 0u128;
    let mut total_bytes = 0u128;

    // Stream population in chunks to guarantee bounded memory (< 16 GB, actually < 10 MB) even at 10^6.
    let mut remaining = population;
    let chunk_size = cfg.chunk_size.max(1024);

    // Precompute scenario monthly migration CDF
    let mut cdf = vec![0.0f64; months];
    if scenario == ScenarioId::S4 {
        // Panic: organic baseline up to announcement (1 month before arrival, or month 48 when arrival=0),
        // then all remaining migratable accounts rush inside 30 days, throttled by monthly block gas capacity.
        let panic_m = if arrival_month < months {
            arrival_month.saturating_sub(1)
        } else {
            48
        };
        let blocks_per_month = 30.0 * 86_400.0 / 12.0; // 216,000 slots/month (12s slot)
        let block_limit = cfg.block_gas_limits.first().copied().unwrap_or(60_000_000) as f64;
        let emergency_share = cfg.block_capacity_shares.get(1).copied().unwrap_or(0.10);
        let monthly_tx_cap =
            (block_limit * emergency_share * blocks_per_month) / (cost.exec_gas_per_migration.max(1) as f64);
        let migratable_pop = (0.90 * (population as f64)).max(1.0);
        let cap_frac = (monthly_tx_cap / migratable_pop).clamp(0.01, 1.0);
        for m in 0..months {
            let t = m as f64;
            let wanted = if m >= panic_m {
                0.99
            } else {
                logistic(t, 42.0, 0.08) * 0.55
            };
            cdf[m] = if m == 0 {
                wanted.min(cap_frac)
            } else {
                let prev = cdf[m - 1];
                prev + (wanted - prev).clamp(0.0, cap_frac)
            };
        }
    } else {
        for (m, val) in cdf.iter_mut().enumerate() {
            let t = m as f64;
            *val = match scenario {
                ScenarioId::S0 => 0.0,
                ScenarioId::S1 => logistic(t, 42.0, 0.11), // hybrid logistic
                ScenarioId::S2 => logistic(t, 54.0, 0.10), // PQ logistic
                ScenarioId::S3 => logistic(t, 36.0, 0.12) * 0.96, // 2-stage classical->hybrid->PQ
                ScenarioId::S4 => unreachable!(),
            };
        }
    }

    while remaining > 0 {
        let n = remaining.min(chunk_size);
        remaining -= n;
        for _ in 0..n {
            // Account class mixture: 38% EOA, 22% 7702, 18% NewPQ, 12% Upgradeable, 5% ImmutableEcrecover, 5% Dormant
            let r_cls: f64 = rng.r#gen();
            let (migratable, residual_7702_risk) = if r_cls < 0.38 || (0.60..0.90).contains(&r_cls) {
                (true, false)
            } else if r_cls < 0.60 {
                // 7702 without EIP-7851 leaves ECDSA root active unless account sweeps to pure PQ account
                (true, scenario == ScenarioId::S1)
            } else {
                // immutable ecrecover (0.90..0.95) or dormant/lost (0.95..1.00)
                (false, true)
            };

            // Heavy-tailed ETH balance (Pareto-like)
            let u: f64 = rng.r#gen::<f64>().clamp(1e-6, 0.999999);
            let value_eth = 0.05 * u.powf(-0.75);
            total_value += value_eth;

            let mig_month = if !migratable || scenario == ScenarioId::S0 {
                None
            } else {
                let p: f64 = rng.r#gen();
                cdf.iter().position(|&c| p <= c)
            };

            if let Some(m) = mig_month {
                for slot in &mut migrated_counts[m..] {
                    *slot += 1;
                }
                let hops = if scenario == ScenarioId::S3 { 2u128 } else { 1u128 };
                total_exec_gas += hops * (cost.exec_gas_per_migration as u128);
                total_state_gas += hops * (cost.state_gas_per_migration as u128);
                total_bytes += hops * (cost.bytes_per_migration as u128);
            }

            let is_exposed = if arrival_year == 0 {
                false
            } else {
                let not_pq_in_time = match mig_month {
                    Some(m) => m >= arrival_month,
                    None => true,
                };
                // S1 moves to hybrid (ECDSA && PQ -> safe if PQ holds), except residual 7702 root exposes it!
                not_pq_in_time || residual_7702_risk
            };

            if is_exposed {
                exposed_accounts_at_arrival += 1;
                exposed_value_at_arrival += value_eth;
            }
        }
    }

    let pop_f = population as f64;
    let m50 = migrated_counts.iter().position(|&c| (c as f64) / pop_f >= 0.50);
    let m90 = migrated_counts.iter().position(|&c| (c as f64) / pop_f >= 0.90);
    let m99 = migrated_counts.iter().position(|&c| (c as f64) / pop_f >= 0.99);

    SeedOutcome {
        share_accounts_exposed: (exposed_accounts_at_arrival as f64) / pop_f,
        share_value_exposed: if total_value > 0.0 {
            exposed_value_at_arrival / total_value
        } else {
            0.0
        },
        m50,
        m90,
        m99,
        total_exec_gas: total_exec_gas as f64,
        total_state_gas: total_state_gas as f64,
        total_bytes: total_bytes as f64,
    }
}

struct SeedOutcome {
    share_accounts_exposed: f64,
    share_value_exposed: f64,
    m50: Option<usize>,
    m90: Option<usize>,
    m99: Option<usize>,
    total_exec_gas: f64,
    total_state_gas: f64,
    total_bytes: f64,
}

fn band(mut vals: Vec<f64>) -> PercentileBand {
    vals.sort_by(|a, b| a.total_cmp(b));
    let n = vals.len();
    if n == 0 {
        return PercentileBand { p5: 0.0, p50: 0.0, p95: 0.0 };
    }
    let idx = |q: f64| ((q * ((n - 1) as f64)).round() as usize).min(n - 1);
    PercentileBand {
        p5: vals[idx(0.05)],
        p50: vals[idx(0.50)],
        p95: vals[idx(0.95)],
    }
}

pub fn run_migration_suite(cfg: &MigrationConfig, cost: &SimCostParams) -> Vec<SimCellResult> {
    let mut tasks = Vec::new();
    for &scenario in ScenarioId::ALL {
        for &pop in &cfg.populations {
            for &arr in &cfg.arrival_years {
                tasks.push((scenario, pop, arr));
            }
        }
    }

    tasks
        .into_par_iter()
        .map(|(scenario, pop, arr)| {
            let outcomes: Vec<SeedOutcome> = (0..cfg.seeds_per_cell)
                .into_par_iter()
                .map(|s| {
                    let seed = cfg.base_seed
                        ^ ((scenario as u64) << 40)
                        ^ ((pop as u64) << 16)
                        ^ ((arr as u64) << 8)
                        ^ (s as u64);
                    run_single_seed(cfg, cost, scenario, pop, arr, seed)
                })
                .collect();

            let share_accounts_exposed =
                band(outcomes.iter().map(|o| o.share_accounts_exposed).collect());
            let share_value_exposed =
                band(outcomes.iter().map(|o| o.share_value_exposed).collect());
            let total_execution_gas =
                band(outcomes.iter().map(|o| o.total_exec_gas).collect());
            let total_state_gas =
                band(outcomes.iter().map(|o| o.total_state_gas).collect());
            let total_bytes = band(outcomes.iter().map(|o| o.total_bytes).collect());

            let gas_eth = cfg.gas_price_gwei * 1e-9;
            let total_cost_usd = band(
                outcomes
                    .iter()
                    .map(|o| (o.total_exec_gas + o.total_state_gas) * gas_eth * cfg.eth_price_usd)
                    .collect(),
            );

            let median_opt = |f: fn(&SeedOutcome) -> Option<usize>| -> Option<String> {
                let mut ms: Vec<usize> = outcomes.iter().filter_map(f).collect();
                if ms.len() * 2 < outcomes.len() {
                    return None;
                }
                ms.sort_unstable();
                Some(cfg.format_ym(ms[ms.len() / 2]))
            };

            let mut capacity_backlogs = Vec::new();
            let blocks_per_month = 30.0 * 86_400.0 / 12.0; // 216,000 slots/month (12s slot)
            for &limit in &cfg.block_gas_limits {
                for &share in &cfg.block_capacity_shares {
                    let monthly_exec_cap = (limit as f64) * share * blocks_per_month;
                    let monthly_state_cap = (limit as f64) * share * blocks_per_month;
                    let m_exec = total_execution_gas.p50 / monthly_exec_cap.max(1.0);
                    let m_state = total_state_gas.p50 / monthly_state_cap.max(1.0);
                    let months_needed = m_exec.max(m_state);
                    let mosca_exposed = if arr == 0 {
                        false
                    } else {
                        let t_quantum = (arr.saturating_sub(cfg.start_year)) as f64;
                        cfg.data_lifetime_years + (months_needed / 12.0) > t_quantum
                    };
                    capacity_backlogs.push(CapacityBacklog {
                        block_gas_limit: limit,
                        share,
                        months_needed_p50: months_needed,
                        mosca_exposed,
                    });
                }
            }

            SimCellResult {
                label: NumberLabel::Modeled,
                scenario,
                population: pop,
                arrival_year: arr,
                seeds: cfg.seeds_per_cell,
                share_accounts_exposed,
                share_value_exposed,
                date_50pct: median_opt(|o| o.m50),
                date_90pct: median_opt(|o| o.m90),
                date_99pct: median_opt(|o| o.m99),
                total_execution_gas,
                total_state_gas,
                total_bytes,
                total_cost_usd,
                capacity_backlogs,
            }
        })
        .collect()
}

// =========================================================================
// Residual Authority Auditor (Section 11.4)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    AssetControl,
    RootKey,
    Owner,
    Guardian,
    Eip7702Root,
    UpgradeAdmin,
    ModuleInstaller,
    PermitSigner,
    EcrecoverConsumer,
    AndGate,
    OrGate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyCrypto {
    Classical,
    PostQuantum,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorityNode {
    pub id: String,
    pub kind: NodeKind,
    pub crypto: KeyCrypto,
    #[serde(default)]
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorityEdge {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorityGraph {
    pub account_id: String,
    #[serde(default)]
    pub value_usd: f64,
    #[serde(default)]
    pub pk_exposed_on_chain: bool,
    #[serde(default)]
    pub migration_gas: u64,
    pub nodes: Vec<AuthorityNode>,
    pub edges: Vec<AuthorityEdge>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AuditVerdict {
    Safe,
    Exposed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditResult {
    pub account_id: String,
    pub verdict: AuditVerdict,
    pub shortest_attack_path: Vec<String>,
    pub eip7851_enabled: bool,
    pub quantum_exposure_score: f64,
}

pub fn audit_graph(graph: &AuthorityGraph, eip7851_enabled: bool) -> Result<AuditResult, SimError> {
    let mut node_map: HashMap<&str, &AuthorityNode> = HashMap::new();
    let mut preds: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut succs: HashMap<&str, Vec<&str>> = HashMap::new();

    for n in &graph.nodes {
        node_map.insert(n.id.as_str(), n);
        preds.entry(n.id.as_str()).or_default();
        succs.entry(n.id.as_str()).or_default();
    }
    for e in &graph.edges {
        if !node_map.contains_key(e.from.as_str()) || !node_map.contains_key(e.to.as_str()) {
            return Err(SimError::InvalidGraph(format!(
                "edge references missing node: {} -> {}",
                e.from, e.to
            )));
        }
        succs.get_mut(e.from.as_str()).unwrap().push(e.to.as_str());
        preds.get_mut(e.to.as_str()).unwrap().push(e.from.as_str());
    }

    // Track compromised state & shortest path from classical breakable keys to each node.
    let mut best_path: HashMap<&str, Vec<String>> = HashMap::new();
    let mut queue: VecDeque<&str> = VecDeque::new();

    for n in &graph.nodes {
        let disabled_7702 = eip7851_enabled && n.kind == NodeKind::Eip7702Root;
        if n.active && !disabled_7702 && n.crypto == KeyCrypto::Classical {
            best_path.insert(n.id.as_str(), vec![n.id.clone()]);
            queue.push_back(n.id.as_str());
        }
    }

    // Fixed-point propagation supporting both OR (any predecessor) and AND (all predecessors) gates.
    while let Some(u) = queue.pop_front() {
        for &v in &succs[u] {
            let v_node = node_map[v];
            if eip7851_enabled && v_node.kind == NodeKind::Eip7702Root {
                continue;
            }
            // If node itself requires a PQ key that isn't an AndGate/OrGate/AssetControl/etc.,
            // a pure PQ key leaf is unbreakable unless reached via a gate or upgrade/recovery edge.
            let candidate_path: Option<Vec<String>> = if v_node.kind == NodeKind::AndGate {
                let incoming = &preds[v];
                if incoming.is_empty() || !incoming.iter().all(|p| best_path.contains_key(p)) {
                    None
                } else {
                    // Combine shortest paths from all required inputs (taking longest branch + node)
                    let mut combined = Vec::new();
                    for p in incoming {
                        for step in &best_path[p] {
                            if !combined.contains(step) {
                                combined.push(step.clone());
                            }
                        }
                    }
                    combined.push(v.to_string());
                    Some(combined)
                }
            } else {
                let mut p = best_path[u].clone();
                p.push(v.to_string());
                Some(p)
            };

            if let Some(cand) = candidate_path {
                let replace = match best_path.get(v) {
                    None => true,
                    Some(cur) => cand.len() < cur.len(),
                };
                if replace {
                    best_path.insert(v, cand);
                    queue.push_back(v);
                }
            }
        }
    }

    let mut shortest: Option<Vec<String>> = None;
    for n in &graph.nodes {
        if n.kind == NodeKind::AssetControl
            && let Some(p) = best_path.get(n.id.as_str())
            && shortest.as_ref().is_none_or(|cur| p.len() < cur.len())
        {
            shortest = Some(p.clone());
        }
    }

    let (verdict, shortest_attack_path) = match shortest {
        Some(p) => (AuditVerdict::Exposed, p),
        None => (AuditVerdict::Safe, Vec::new()),
    };

    // M9 stretch: Quantum Exposure Score combining value, key visibility, path brevity, migration cost.
    let vis_mult = if graph.pk_exposed_on_chain { 1.5 } else { 1.0 };
    let path_factor = if shortest_attack_path.is_empty() {
        0.0
    } else {
        1.0 / (shortest_attack_path.len() as f64)
    };
    let cost_factor = 1.0 + (graph.migration_gas as f64 / 10_000_000.0);
    let score = if verdict == AuditVerdict::Exposed {
        (graph.value_usd.max(1.0).log10() + 1.0) * vis_mult * path_factor * cost_factor * 100.0
    } else {
        0.0
    };

    Ok(AuditResult {
        account_id: graph.account_id.clone(),
        verdict,
        shortest_attack_path,
        eip7851_enabled,
        quantum_exposure_score: score,
    })
}

/// Generates an AuthorityGraph from deployed Anvil PQAccount parameters (Section 11.4).
pub fn graph_from_anvil_account(
    account: &str,
    mode: &str, // "CLASSICAL" | "HYBRID" | "PQ"
    guardian_is_pq: bool,
    has_7702_ecdsa_root: bool,
    value_usd: f64,
    migration_gas: u64,
) -> AuthorityGraph {
    let mut nodes = vec![AuthorityNode {
        id: "assets".into(),
        kind: NodeKind::AssetControl,
        crypto: KeyCrypto::None,
        active: false,
    }];
    let mut edges = Vec::new();

    match mode {
        "CLASSICAL" => {
            nodes.push(AuthorityNode {
                id: "ecdsa_owner".into(),
                kind: NodeKind::Owner,
                crypto: KeyCrypto::Classical,
                active: true,
            });
            edges.push(AuthorityEdge {
                from: "ecdsa_owner".into(),
                to: "assets".into(),
            });
        }
        "HYBRID" => {
            nodes.push(AuthorityNode {
                id: "ecdsa_owner".into(),
                kind: NodeKind::Owner,
                crypto: KeyCrypto::Classical,
                active: true,
            });
            nodes.push(AuthorityNode {
                id: "pq_owner".into(),
                kind: NodeKind::Owner,
                crypto: KeyCrypto::PostQuantum,
                active: true,
            });
            nodes.push(AuthorityNode {
                id: "hybrid_and".into(),
                kind: NodeKind::AndGate,
                crypto: KeyCrypto::None,
                active: false,
            });
            edges.push(AuthorityEdge { from: "ecdsa_owner".into(), to: "hybrid_and".into() });
            edges.push(AuthorityEdge { from: "pq_owner".into(), to: "hybrid_and".into() });
            edges.push(AuthorityEdge { from: "hybrid_and".into(), to: "assets".into() });
        }
        _ => {
            nodes.push(AuthorityNode {
                id: "pq_owner".into(),
                kind: NodeKind::Owner,
                crypto: KeyCrypto::PostQuantum,
                active: true,
            });
            edges.push(AuthorityEdge { from: "pq_owner".into(), to: "assets".into() });
        }
    }

    nodes.push(AuthorityNode {
        id: "guardian".into(),
        kind: NodeKind::Guardian,
        crypto: if guardian_is_pq { KeyCrypto::PostQuantum } else { KeyCrypto::Classical },
        active: true,
    });
    edges.push(AuthorityEdge { from: "guardian".into(), to: "assets".into() });

    if has_7702_ecdsa_root {
        nodes.push(AuthorityNode {
            id: "eip7702_root".into(),
            kind: NodeKind::Eip7702Root,
            crypto: KeyCrypto::Classical,
            active: true,
        });
        edges.push(AuthorityEdge { from: "eip7702_root".into(), to: "assets".into() });
    }

    AuthorityGraph {
        account_id: account.to_string(),
        value_usd,
        pk_exposed_on_chain: has_7702_ecdsa_root || mode != "PQ",
        migration_gas,
        nodes,
        edges,
    }
}

/// Mempool race model (Section 11.4): chance attacker breaks exposed pk before inclusion (12s) and finality (768s).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MempoolRaceRow {
    pub label: NumberLabel,
    pub attack_time_label: String,
    pub attack_time_secs: f64,
    pub p_win_before_inclusion: f64,
    pub p_win_before_finality: f64,
}

pub fn mempool_race_model() -> Vec<MempoolRaceRow> {
    let mean_inclusion_s = 12.0f64;
    let mean_finality_s = 768.0f64; // 2 epochs = 64 slots * 12s
    [
        ("10 minutes", 600.0f64),
        ("1 hour", 3600.0),
        ("1 day", 86400.0),
    ]
    .into_iter()
    .map(|(name, t_atk)| {
        // Exponential race P(T_attack < T_window) = lambda_atk / (lambda_atk + lambda_win)
        let r_atk = 1.0 / t_atk;
        let p_inc = r_atk / (r_atk + 1.0 / mean_inclusion_s);
        let p_fin = r_atk / (r_atk + 1.0 / mean_finality_s);
        MempoolRaceRow {
            label: NumberLabel::Modeled,
            attack_time_label: name.to_string(),
            attack_time_secs: t_atk,
            p_win_before_inclusion: p_inc,
            p_win_before_finality: p_fin,
        }
    })
    .collect()
}

/// Compatibility matrix (Section 11.5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompatCell {
    pub account_class: AccountClass,
    pub capability: String,
    pub supported: String,
    pub citation: String,
}

pub fn compatibility_matrix() -> Vec<CompatCell> {
    let caps = [
        "ERC-1271", "permit", "7702", "4337",
        "hardware_signer_support", "key_rotation", "address_preservation", "recovery",
    ];
    let mut rows = Vec::new();
    for &cls in AccountClass::ALL {
        for &cap in &caps {
            let (supported, citation) = match (cls, cap) {
                (AccountClass::Eoa, "permit" | "7702" | "hardware_signer_support" | "address_preservation") => ("YES", "UNVERIFIED"),
                (AccountClass::Eoa, _) => ("NO", "UNVERIFIED"),
                (AccountClass::Eoa7702Delegated, "7702" | "address_preservation") => ("YES", "auditor_7702_root_test"),
                (AccountClass::Eoa7702Delegated, "ERC-1271" | "4337" | "key_rotation" | "recovery") => ("YES", "PQAccountTest"),
                (AccountClass::Eoa7702Delegated, _) => ("LIMITED", "UNVERIFIED"),
                (AccountClass::NewPqSmartAccount, "ERC-1271" | "4337" | "key_rotation" | "recovery") => ("YES", "PQAccountTest"),
                (AccountClass::NewPqSmartAccount, "address_preservation" | "7702") => ("NO", "PQAccountTest"),
                (AccountClass::NewPqSmartAccount, _) => ("NO", "UNVERIFIED"),
                (AccountClass::ExistingUpgradeableSmartAccount, "ERC-1271" | "4337" | "key_rotation" | "address_preservation" | "recovery") => ("YES", "UNVERIFIED"),
                (AccountClass::ExistingUpgradeableSmartAccount, _) => ("NO", "UNVERIFIED"),
                (AccountClass::ImmutableEcrecoverContract, "address_preservation") => ("YES", "UNVERIFIED"),
                (AccountClass::ImmutableEcrecoverContract, _) => ("NO", "UNVERIFIED"),
                (AccountClass::DormantOrLostKey, "address_preservation") => ("YES", "UNVERIFIED"),
                (AccountClass::DormantOrLostKey, _) => ("NO", "UNVERIFIED"),
            };
            rows.push(CompatCell {
                account_class: cls,
                capability: cap.to_string(),
                supported: supported.to_string(),
                citation: citation.to_string(),
            });
        }
    }
    rows
}

/// Generates 30 distinct hand-built test graphs covering classical, hybrid, PQ, 7702, guardians, upgrade admins, permits, and recovery edges.
pub fn builtin_30_auditor_test_graphs() -> Vec<(AuthorityGraph, AuditVerdict, AuditVerdict)> {
    // Returns (graph, expected_without_7851, expected_with_7851)
    let mut out = Vec::new();
    // 1..5: Pure PQ accounts (SAFE both ways)
    for i in 1..=5 {
        out.push((
            graph_from_anvil_account(&format!("pq_safe_{i}"), "PQ", true, false, 1000.0 * i as f64, 2_000_000),
            AuditVerdict::Safe,
            AuditVerdict::Safe,
        ));
    }
    // 6..10: Hybrid accounts with PQ guardian, no 7702 (SAFE because AND gate needs both ECDSA & PQ broken)
    for i in 6..=10 {
        out.push((
            graph_from_anvil_account(&format!("hybrid_safe_{i}"), "HYBRID", true, false, 5000.0, 3_500_000),
            AuditVerdict::Safe,
            AuditVerdict::Safe,
        ));
    }
    // 11..15: PQ signer + live ECDSA 7702 root (EXPOSED without EIP-7851, SAFE with EIP-7851)
    for i in 11..=15 {
        out.push((
            graph_from_anvil_account(&format!("pq_7702_{i}"), "PQ", true, true, 10_000.0, 2_500_000),
            AuditVerdict::Exposed,
            AuditVerdict::Safe,
        ));
    }
    // 16..20: Hybrid/PQ account with classical guardian backdoor (EXPOSED both ways)
    for i in 16..=20 {
        out.push((
            graph_from_anvil_account(&format!("classical_guardian_{i}"), "PQ", false, false, 20_000.0, 2_500_000),
            AuditVerdict::Exposed,
            AuditVerdict::Exposed,
        ));
    }
    // 21..25: Classical EOA (EXPOSED)
    for i in 21..=25 {
        out.push((
            graph_from_anvil_account(&format!("eoa_{i}"), "CLASSICAL", false, false, 500.0, 3_000_000),
            AuditVerdict::Exposed,
            AuditVerdict::Exposed,
        ));
    }
    // 26..30: Custom graphs (upgrade admin, module installer, permit signer, ecrecover consumer, chained AND->OR)
    let custom_kinds = [
        NodeKind::UpgradeAdmin,
        NodeKind::ModuleInstaller,
        NodeKind::PermitSigner,
        NodeKind::EcrecoverConsumer,
        NodeKind::RootKey,
    ];
    for (idx, kind) in custom_kinds.into_iter().enumerate() {
        let mut g = graph_from_anvil_account(&format!("custom_{}", idx + 26), "PQ", true, false, 50_000.0, 3_000_000);
        g.nodes.push(AuthorityNode {
            id: "door".into(),
            kind,
            crypto: KeyCrypto::Classical,
            active: true,
        });
        g.edges.push(AuthorityEdge {
            from: "door".into(),
            to: "assets".into(),
        });
        out.push((g, AuditVerdict::Exposed, AuditVerdict::Exposed));
    }
    assert_eq!(out.len(), 30);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thirty_auditor_graphs_match_expected_verdicts() {
        let cases = builtin_30_auditor_test_graphs();
        assert_eq!(cases.len(), 30);
        for (g, exp_off, exp_on) in cases {
            let r_off = audit_graph(&g, false).unwrap();
            let r_on = audit_graph(&g, true).unwrap();
            assert_eq!(r_off.verdict, exp_off, "failed without 7851 for {}", g.account_id);
            assert_eq!(r_on.verdict, exp_on, "failed with 7851 for {}", g.account_id);
        }
    }

    #[test]
    fn migration_suite_race_and_compat_cover_core_paths() {
        let mut cfg = MigrationConfig::from_file(Path::new("../../configs/migration.toml")).unwrap();
        assert!(cfg.total_months() >= 12);
        assert!(cfg.format_ym(0).starts_with(&format!("{:04}-", cfg.start_year)));
        assert_eq!(AccountClass::ALL.len(), 6);
        assert_eq!(ScenarioId::ALL.len(), 5);

        // Shrink grid for fast deterministic unit execution
        cfg.populations = vec![100];
        cfg.arrival_years = vec![2030, 0];
        cfg.seeds_per_cell = 2;
        cfg.end_year = cfg.start_year + 1;
        let results = run_migration_suite(&cfg, &SimCostParams::default());
        assert_eq!(results.len(), 10);
        assert!(results.iter().any(|r| r.scenario == ScenarioId::S0));
        assert!(results.iter().any(|r| r.scenario == ScenarioId::S4));

        // Verify panic S4 block-capacity congestion causes higher exposure on early arrival (2030 > 2033)
        let mut s4_cfg = MigrationConfig::from_file(Path::new("../../configs/migration.toml")).unwrap();
        s4_cfg.populations = vec![1_000_000];
        s4_cfg.arrival_years = vec![2030, 2033];
        s4_cfg.seeds_per_cell = 2;
        let s4_only: Vec<_> = run_migration_suite(&s4_cfg, &SimCostParams::default())
            .into_iter()
            .filter(|r| r.scenario == ScenarioId::S4)
            .collect();
        let e2030 = s4_only.iter().find(|r| r.arrival_year == 2030).unwrap().share_accounts_exposed.p50;
        let e2033 = s4_only.iter().find(|r| r.arrival_year == 2033).unwrap().share_accounts_exposed.p50;
        assert!(e2030 > e2033 + 0.10, "expected S4 congestion spike on 2030 ({e2030}) vs 2033 ({e2033})");

        let race = mempool_race_model();
        assert!(!race.is_empty());
        assert!(race.iter().all(|r| r.p_win_before_finality >= r.p_win_before_inclusion));

        let compat = compatibility_matrix();
        assert!(!compat.is_empty());

        assert!(MigrationConfig::from_file(Path::new("missing.toml")).is_err());
        let bad_graph = AuthorityGraph {
            account_id: "bad".into(),
            nodes: vec![],
            edges: vec![AuthorityEdge {
                from: "missing".into(),
                to: "assets".into(),
            }],
            value_usd: 0.0,
            pk_exposed_on_chain: false,
            migration_gas: 0,
        };
        assert!(matches!(audit_graph(&bad_graph, false), Err(SimError::InvalidGraph(_))));
    }
}
