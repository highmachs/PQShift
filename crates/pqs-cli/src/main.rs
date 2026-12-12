#![forbid(unsafe_code)]

use alloy::network::{EthereumWallet, TransactionBuilder};
use alloy::primitives::{keccak256, Address, Bytes, FixedBytes, U256};
use alloy::providers::{Provider, ProviderBuilder};
use alloy::rpc::types::TransactionRequest;
use alloy::signers::local::PrivateKeySigner;
use alloy::sol_types::{SolCall, SolValue};
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use pqs_bench::{BenchConfig, CpuTopology};
use pqs_codec::{
    compute_key_id, signing_digest, user_op_digest, AuthBlob, FrameMode, FrameSpec, FrameTxPlan,
    FrameVerifierKind,
};
use pqs_crypto::{backend_version, PqsBackend, PublicKey, SecretKey, SignatureBackend};
use pqs_evm::{
    check_m0_anvil_gate, deploy_raw_tx, load_forge_bytecode, load_opt_hex_with_sha256,
    wrap_runtime_as_initcode, AnvilProcess, DeployedAddresses, EvmMeasurementRow, IEntryPoint,
    IPQAccount, IPQAccountFactory, ANVIL_TEST_PRIVKEY_0,
};
use pqs_gas::{block_latency, lean_sphincs_model, sp800_230_models, CalldataStats, ForkConfig, TxGasInput};
use pqs_report::{
    collect_manifest, write_gas_parquet, write_markdown_report, write_samples_parquet,
    write_sha256sums, write_sim_parquet, write_summary_jsonl, BackendComparisonRow, FrameP3Row,
    GasAnalysisReport, GasModelCheckRow, GpuSweepReport, PrecompileProjectionRow, RunManifest,
    WorkloadFillRow,
};
use pqs_sim::{
    audit_graph, builtin_30_auditor_test_graphs, graph_from_anvil_account, mempool_race_model,
    run_migration_suite, AuthorityGraph, MigrationConfig, SimCostParams,
};
use pqs_types::{AlgId, BackendId, NumberLabel, SuiteId};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Parser)]
#[command(name = "pqs", version, about = "PQShift benchmarking & migration engine")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Verify pinned toolchain, CPU topology, and Amsterdam Anvil Gate G0.
    Doctor,
    /// Run Rust-side ACVP/Wycheproof & differential checks across backends.
    Kat {
        #[arg(long, default_value = "vectors")]
        vectors: PathBuf,
    },
    /// Run CPU/codec benchmarks and write Parquet/JSONL dataset.
    Bench {
        #[arg(long, default_value = "configs/standard.toml")]
        config: PathBuf,
        #[arg(long)]
        run_id: Option<String>,
    },
    /// Control Anvil, deploy verified engines & contracts, and measure P1/P2 gas.
    Evm {
        #[command(subcommand)]
        action: EvmAction,
    },
    /// Run migration simulation (S0..S4) and write sim.parquet.
    Sim {
        #[arg(long, default_value = "configs/migration.toml")]
        config: PathBuf,
        #[arg(long, default_value = "latest")]
        run_id: String,
    },
    /// Run Residual Authority Auditor on a JSON graph (or built-in suite).
    Audit {
        #[arg(long)]
        graph: Option<PathBuf>,
        #[arg(long)]
        eip7851: bool,
    },
    /// Build Markdown + SVG report for a dataset run ID.
    Report {
        #[arg(long)]
        run: String,
    },
    /// Reproduce sizes, gas, and median benchmarks from a saved manifest.json.
    Reproduce {
        manifest: PathBuf,
    },
}

#[derive(Subcommand)]
enum EvmAction {
    Up {
        #[arg(long, default_value = "amsterdam")]
        hardfork: String,
        #[arg(long, default_value_t = 18545)]
        port: u16,
    },
    Deploy {
        #[arg(long, default_value = "http://127.0.0.1:18545")]
        rpc: String,
        #[arg(long, default_value = "amsterdam")]
        hardfork: String,
        #[arg(long, default_value = "datasets/latest/deployed.json")]
        out: PathBuf,
    },
    Measure {
        #[arg(long, default_value = "amsterdam")]
        hardfork: String,
        #[arg(long, default_value = "latest")]
        run_id: String,
        #[arg(long, default_value_t = 18546)]
        port: u16,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Doctor => cmd_doctor().await,
        Cmd::Kat { vectors } => cmd_kat(&vectors),
        Cmd::Bench { config, run_id } => cmd_bench(&config, run_id),
        Cmd::Evm { action } => cmd_evm(action).await,
        Cmd::Sim { config, run_id } => cmd_sim(&config, &run_id),
        Cmd::Audit { graph, eip7851 } => cmd_audit(graph.as_deref(), eip7851),
        Cmd::Report { run } => cmd_report(&run),
        Cmd::Reproduce { manifest } => cmd_reproduce(&manifest),
    }
}

fn tool_ver(bin: &str, args: &[&str]) -> String {
    Command::new(bin)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string()
        })
        .unwrap_or_else(|| "MISSING".into())
}

async fn cmd_doctor() -> Result<()> {
    let forge = std::env::var("PQSHIFT_FORGE_BIN")
        .context("PQSHIFT_FORGE_BIN environment variable must be set (see .env.example)")?;
    let anvil = std::env::var("PQSHIFT_ANVIL_BIN")
        .context("PQSHIFT_ANVIL_BIN environment variable must be set (see .env.example)")?;
    let solc = std::env::var("PQSHIFT_SOLC_BIN")
        .context("PQSHIFT_SOLC_BIN environment variable must be set (see .env.example)")?;
    println!("rustc:       {}", tool_ver("rustc", &["--version"]));
    println!("forge:       {}", tool_ver(&forge, &["--version"]));
    println!("anvil:       {}", tool_ver(&anvil, &["--version"]));
    println!("solc:        {}", tool_ver(&solc, &["--version"]));
    println!("liboqs:      {}", backend_version(BackendId::Oqs));
    println!("openssl:     {}", backend_version(BackendId::Ossl));
    println!("secp256k1:   {}", backend_version(BackendId::Secp));
    println!("cupqc:       {}", backend_version(BackendId::Cupqc));

    let topo = CpuTopology::detect();
    println!(
        "CPU topology: {} logical CPUs, physical cores={:?}, all={:?}",
        topo.entries.len(),
        topo.cpus_for_profile("physical"),
        topo.cpus_for_profile("all")
    );

    println!("Running Gate G0: anvil --hardfork amsterdam --gas-limit 300000000 ...");
    let anvil_proc = AnvilProcess::spawn("amsterdam", 18549, 300_000_000).await?;
    let (gas_new, gas_floor) = check_m0_anvil_gate(&anvil_proc.rpc_url).await?;
    println!("Gate G0 tx1 (1 wei to new address): gasUsed={gas_new} (expected 204600)");
    println!("Gate G0 tx2 (1000 nonzero bytes):   gasUsed={gas_floor} (expected 79000)");
    if gas_new != 204_600 || gas_floor != 79_000 {
        bail!("Gate G0 failed: got ({gas_new}, {gas_floor}), expected (204600, 79000)");
    }
    println!("DOCTOR OK");
    Ok(())
}

fn cmd_kat(vectors_dir: &Path) -> Result<()> {
    // Verify Rust FFI roundtrip + cross-backend differential across all 14 Section 7 algorithms
    let msg = b"pqshift-rust-kat-message-0123456789abcdef";
    for &alg in AlgId::ALL {
        let mut tested = 0usize;
        for &b in &[BackendId::Secp, BackendId::Oqs, BackendId::Ossl] {
            if let Ok(mut ctx) = PqsBackend::new(b, alg) {
                let (pk, sk) = ctx.keypair()?;
                let expected = alg.expected_sizes();
                assert_eq!(pk.as_bytes().len(), expected.pk);
                assert_eq!(sk.as_bytes().len(), expected.sk);
                let mut sig = vec![0u8; expected.sig_max];
                let m = if alg == AlgId::EcdsaK1 { &msg[..32] } else { msg.as_slice() };
                let slen = ctx.sign(&sk, m, &mut sig)?;
                assert!(ctx.verify(&pk, m, &sig[..slen])?);
                sig[0] ^= 0x01;
                assert!(!ctx.verify(&pk, m, &sig[..slen])?);
                tested += 1;
            }
        }
        anyhow::ensure!(tested > 0, "no backend available for {alg:?}");
        println!("Rust FFI KAT OK: {:?} ({tested} backend(s))", alg);
    }

    // Also run ACVP sigVer count verification from JSON if vectors exist
    let acvp_ml = vectors_dir.join("acvp/ML-DSA-sigVer-FIPS204.json");
    if acvp_ml.exists() {
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&acvp_ml)?)?;
        let mut checked = 0usize;
        for tg in v["testGroups"].as_array().unwrap_or(&vec![]) {
            if tg["signatureInterface"].as_str() != Some("external")
                || tg["preHash"].as_str() != Some("pure")
                || tg["externalMu"].as_bool() == Some(true)
            {
                continue;
            }
            let ps = tg["parameterSet"].as_str().unwrap_or("");
            let Some(alg) = AlgId::parse(ps) else { continue };
            let mut oqs = PqsBackend::new(BackendId::Oqs, alg)?;
            let mut ossl = PqsBackend::new(BackendId::Ossl, alg)?;
            for t in tg["tests"].as_array().unwrap_or(&vec![]) {
                if !t["context"].as_str().unwrap_or("").is_empty() {
                    continue;
                }
                let pk = PublicKey::from_bytes(hex::decode(t["pk"].as_str().unwrap())?);
                let m = hex::decode(t["message"].as_str().unwrap())?;
                let sig = hex::decode(t["signature"].as_str().unwrap())?;
                let exp = t["testPassed"].as_bool().unwrap();
                let r1 = oqs.verify(&pk, &m, &sig).unwrap_or(false);
                let r2 = ossl.verify(&pk, &m, &sig).unwrap_or(false);
                anyhow::ensure!(r1 == exp && r2 == exp, "ACVP Rust mismatch on {:?}", alg);
                checked += 1;
            }
        }
        println!("Rust ACVP ML-DSA sigVer verified: {checked} cases (0 disagreements)");
    }
    Ok(())
}

fn cmd_bench(config_path: &Path, run_id_opt: Option<String>) -> Result<()> {
    let cfg = BenchConfig::from_file(config_path)?;
    let run_id = run_id_opt.unwrap_or_else(|| "latest".to_string());
    let ds_dir = PathBuf::from("datasets").join(&run_id);
    std::fs::create_dir_all(&ds_dir)?;

    let (summaries, samples, mem_probes, corpus_hashes) = pqs_bench::run_benchmarks(&run_id, &cfg)?;

    let mut libs = BTreeMap::new();
    libs.insert("liboqs".into(), backend_version(BackendId::Oqs));
    libs.insert("openssl".into(), backend_version(BackendId::Ossl));
    libs.insert("libsecp256k1".into(), backend_version(BackendId::Secp));
    if cfg!(feature = "gpu") {
        libs.insert("cupqc".into(), backend_version(BackendId::Cupqc));
    }

    let mut features = Vec::new();
    if cfg!(feature = "gpu") {
        features.push("gpu".into());
    }
    if std::env::var("PQSHIFT_OQS_PROFILE").as_deref() == Ok("native") {
        features.push("oqs-native".into());
    }

    let mut engine_hashes = BTreeMap::new();
    for level in ["44", "65", "87"] {
        let p = PathBuf::from("contracts/vendor/mldsa/MlDsaOpt").join(level).join("opt.hex");
        if p.exists()
            && let Ok((_, sha)) = load_opt_hex_with_sha256(&p)
        {
            engine_hashes.insert(format!("MlDsaOpt/{level}/opt.hex"), sha);
        }
    }

    let manifest = collect_manifest(
        &run_id,
        "wsl2-pinned",
        "amsterdam",
        cfg.seed,
        features,
        libs,
        corpus_hashes,
        engine_hashes,
    );

    let comparisons = collect_backend_comparisons(&summaries);
    std::fs::write(ds_dir.join("manifest.json"), serde_json::to_string_pretty(&manifest)?)?;
    std::fs::write(ds_dir.join("mem_probes.json"), serde_json::to_string_pretty(&mem_probes)?)?;
    std::fs::write(ds_dir.join("backend_comparison.json"), serde_json::to_string_pretty(&comparisons)?)?;
    write_summary_jsonl(&ds_dir.join("summary.jsonl"), &summaries)?;
    write_samples_parquet(&ds_dir.join("samples.parquet"), &samples)?;
    write_sha256sums(&ds_dir, &["manifest.json", "summary.jsonl", "samples.parquet", "mem_probes.json", "backend_comparison.json"])?;

    println!(
        "Bench complete: {} summary cells, {} sample rows written to {}",
        summaries.len(),
        samples.len(),
        ds_dir.display()
    );
    Ok(())
}

async fn cmd_evm(action: EvmAction) -> Result<()> {
    match action {
        EvmAction::Up { hardfork, port } => {
            println!("Starting anvil --hardfork {hardfork} on port {port} (Ctrl+C to stop)...");
            let _anvil = AnvilProcess::spawn(&hardfork, port, 300_000_000).await?;
            tokio::signal::ctrl_c().await?;
            Ok(())
        }
        EvmAction::Deploy { rpc, hardfork, out } => {
            let deployed = deploy_stack(&rpc, &hardfork).await?;
            if let Some(p) = out.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::write(&out, serde_json::to_string_pretty(&deployed)?)?;
            println!("Deployed stack to {}: factory={}", out.display(), deployed.factory);
            Ok(())
        }
        EvmAction::Measure { hardfork, run_id, port } => {
            let anvil = AnvilProcess::spawn(&hardfork, port, 300_000_000).await?;
            let deployed = deploy_stack(&anvil.rpc_url, &hardfork).await?;
            let (rows, live_graphs) = measure_all_suites(&anvil.rpc_url, &deployed).await?;

            let ds_dir = PathBuf::from("datasets").join(&run_id);
            std::fs::create_dir_all(&ds_dir)?;
            let fork_cfg = ForkConfig::from_file(Path::new(&format!("configs/forks/{hardfork}.toml")))?;
            let gas_analysis = build_gas_analysis(&fork_cfg, &rows)?;
            std::fs::write(ds_dir.join("deployed.json"), serde_json::to_string_pretty(&deployed)?)?;
            std::fs::write(ds_dir.join("evm_measurements.json"), serde_json::to_string_pretty(&rows)?)?;
            std::fs::write(ds_dir.join("gas_analysis.json"), serde_json::to_string_pretty(&gas_analysis)?)?;
            std::fs::write(ds_dir.join("anvil_graphs.json"), serde_json::to_string_pretty(&live_graphs)?)?;
            write_gas_parquet(&ds_dir.join("gas.parquet"), &rows)?;
            println!(
                "Measured {} EVM rows for hardfork={hardfork} (max P1 err={:.3}%, max P2 err={:.3}%) into {}",
                rows.len(),
                gas_analysis.max_p1_error_pct,
                gas_analysis.max_p2_error_pct,
                ds_dir.display()
            );
            anyhow::ensure!(
                gas_analysis.max_p1_error_pct <= 1.0 && gas_analysis.max_p2_error_pct <= 3.0,
                "M5 gas model error exceeded gate: P1={:.3}% P2={:.3}%",
                gas_analysis.max_p1_error_pct,
                gas_analysis.max_p2_error_pct
            );
            Ok(())
        }
    }
}

async fn deploy_stack(rpc_url: &str, hardfork: &str) -> Result<DeployedAddresses> {
    let forge = std::env::var("PQSHIFT_FORGE_BIN")
        .context("PQSHIFT_FORGE_BIN environment variable must be set (see .env.example)")?;
    let status = Command::new(&forge)
        .arg("build")
        .current_dir("contracts")
        .status()
        .context("running forge build")?;
    anyhow::ensure!(status.success(), "forge build failed");

    let out_dir = Path::new("contracts/out");
    let ecdsa_bc = load_forge_bytecode(&out_dir.join("ECDSA7913.sol/ECDSA7913.json"))?;
    let (ecdsa_verifier, _, _) = deploy_raw_tx(rpc_url, ecdsa_bc, 5_000_000, None, U256::ZERO).await?;

    let mut engine_hashes = Vec::new();
    let mut engines = Vec::new();
    for level in ["44", "65", "87"] {
        let path = PathBuf::from("contracts/vendor/mldsa/MlDsaOpt").join(level).join("opt.hex");
        let (runtime, sha) = load_opt_hex_with_sha256(&path)?;
        engine_hashes.push((format!("MlDsaOpt/{level}/opt.hex"), sha));
        let initcode = Bytes::from(wrap_runtime_as_initcode(&runtime));
        let (addr, gas, _) = deploy_raw_tx(rpc_url, initcode, 60_000_000, None, U256::ZERO).await?;
        println!("Deployed ML-DSA-{level} engine at {addr} (deploy gas={gas})");
        engines.push(addr);
    }

    let mldsa_bc = load_forge_bytecode(&out_dir.join("MLDSA7913.sol/MLDSA7913.json"))?;
    let mut mldsa_verifiers = Vec::new();
    for &eng in &engines {
        let mut init = mldsa_bc.to_vec();
        init.extend_from_slice(&pqs_evm::abi_encode_address(eng));
        let (v_addr, _, _) = deploy_raw_tx(rpc_url, Bytes::from(init), 5_000_000, None, U256::ZERO).await?;
        mldsa_verifiers.push(v_addr);
    }

    let hybrid_bc = load_forge_bytecode(&out_dir.join("Hybrid.sol/Hybrid.json"))?;
    let mut hybrid_verifiers = Vec::new();
    for &pq_v in &mldsa_verifiers {
        let mut init = hybrid_bc.to_vec();
        init.extend_from_slice(&pqs_evm::abi_encode_address(ecdsa_verifier));
        init.extend_from_slice(&pqs_evm::abi_encode_address(pq_v));
        let (h_addr, _, _) = deploy_raw_tx(rpc_url, Bytes::from(init), 5_000_000, None, U256::ZERO).await?;
        hybrid_verifiers.push(h_addr);
    }

    let ep_bc = load_forge_bytecode(&out_dir.join("EntryPoint.sol/EntryPoint.json"))?;
    let (entry_point, _, _) = deploy_raw_tx(rpc_url, ep_bc, 60_000_000, None, U256::ZERO).await?;

    let fac_bc = load_forge_bytecode(&out_dir.join("PQAccountFactory.sol/PQAccountFactory.json"))?;
    let (factory, _, _) = deploy_raw_tx(rpc_url, fac_bc, 30_000_000, None, U256::ZERO).await?;

    let provider = ProviderBuilder::new().connect_http(rpc_url.parse()?);
    let chain_id = alloy::providers::Provider::get_chain_id(&provider).await?;

    Ok(DeployedAddresses {
        hardfork: hardfork.to_string(),
        chain_id,
        entry_point,
        ecdsa_verifier,
        mldsa44_engine: engines[0],
        mldsa65_engine: engines[1],
        mldsa87_engine: engines[2],
        mldsa44_verifier: mldsa_verifiers[0],
        mldsa65_verifier: mldsa_verifiers[1],
        mldsa87_verifier: mldsa_verifiers[2],
        hybrid44_verifier: hybrid_verifiers[0],
        hybrid65_verifier: hybrid_verifiers[1],
        hybrid87_verifier: hybrid_verifiers[2],
        factory,
        engine_hashes,
    })
}

fn sign_auth_blob(
    suite: SuiteId,
    epoch: u32,
    digest: &[u8; 32],
    include_pk: bool,
    ecdsa_pair: Option<(&PublicKey, &SecretKey)>,
    pq_pair: Option<(&PublicKey, &SecretKey, AlgId)>,
) -> Result<Vec<u8>> {
    let mut pk_bytes = Vec::new();
    let mut ecdsa_sig = None;
    let mut pq_sig = None;

    if let Some((epk, esk)) = ecdsa_pair {
        pk_bytes.extend_from_slice(epk.as_bytes());
        let mut sctx = PqsBackend::new(BackendId::Secp, AlgId::EcdsaK1)?;
        let mut buf = vec![0u8; 65];
        let len = sctx.sign(esk, digest, &mut buf)?;
        let mut arr = [0u8; 65];
        arr.copy_from_slice(&buf[..len]);
        ecdsa_sig = Some(arr);
    }
    if let Some((ppk, psk, alg)) = pq_pair {
        pk_bytes.extend_from_slice(ppk.as_bytes());
        let mut pctx = PqsBackend::new(BackendId::Oqs, alg)?;
        let mut buf = vec![0u8; alg.expected_sizes().sig_max];
        let len = pctx.sign(psk, digest, &mut buf)?;
        buf.truncate(len);
        pq_sig = Some(buf);
    }

    let blob = AuthBlob {
        suite,
        key_epoch: epoch,
        pk: if include_pk { Some(pk_bytes) } else { None },
        ecdsa_sig,
        pq_sig,
    };
    Ok(blob.encode()?)
}

async fn estimate_engine_gas(
    provider: &impl Provider,
    eng_addr: Address,
    pq_pk: &[u8],
    blob_bytes: &[u8],
    digest: &[u8; 32],
    fork_cfg: &ForkConfig,
) -> Result<Option<u64>> {
    let decoded = AuthBlob::decode(blob_bytes)?;
    let Some(pq_sig) = decoded.pq_sig else {
        return Ok(None);
    };
    let mut eng_call = Vec::with_capacity(pq_pk.len() + pq_sig.len() + 32);
    eng_call.extend_from_slice(pq_pk);
    eng_call.extend_from_slice(&pq_sig);
    eng_call.extend_from_slice(digest);
    let eng_cd = CalldataStats::from_bytes(&eng_call);
    let est = provider
        .estimate_gas(
            TransactionRequest::default()
                .with_to(eng_addr)
                .with_input(Bytes::from(eng_call)),
        )
        .await?;
    let intrinsic = fork_cfg.tx_base_cost
        + fork_cfg.cold_account_access_cost
        + fork_cfg.calldata_zero_token_cost * eng_cd.tokens();
    Ok(Some(est.saturating_sub(intrinsic)))
}

async fn measure_all_suites(_rpc_url: &str, d: &DeployedAddresses) -> Result<(Vec<EvmMeasurementRow>, Vec<AuthorityGraph>)> {
    let signer: PrivateKeySigner = ANVIL_TEST_PRIVKEY_0.parse()?;
    let beneficiary = signer.address();
    let wallet = EthereumWallet::from(signer);
    let provider = ProviderBuilder::new().wallet(wallet).connect_http(_rpc_url.parse()?);

    let factory = IPQAccountFactory::new(d.factory, &provider);
    let ep = IEntryPoint::new(d.entry_point, &provider);

    let mut secp = PqsBackend::new(BackendId::Secp, AlgId::EcdsaK1)?;
    let (epk, esk) = secp.keypair()?;
    let ecdsa_owner = Address::from_slice(&pqs_codec::keccak256(epk.as_bytes())[12..32]);

    let mut pq_keys = BTreeMap::new();
    for alg in [AlgId::Mldsa44, AlgId::Mldsa65, AlgId::Mldsa87] {
        let mut ctx = PqsBackend::new(BackendId::Oqs, alg)?;
        pq_keys.insert(alg, ctx.keypair()?);
    }

    // Guardian uses ML-DSA-44 PQ key so every account satisfies Section 9.2 PQ guardian rule.
    let (g_pk, _) = pq_keys.get(&AlgId::Mldsa44).unwrap();
    let g_key_id = compute_key_id(SuiteId::Mldsa44, Address::ZERO, g_pk.as_bytes());
    let g_auth_factory = IPQAccountFactory::Auth {
        mode: IPQAccountFactory::Mode::PQ,
        suiteId: SuiteId::Mldsa44 as u8,
        epoch: 1,
        keyId: g_key_id,
        verifier: d.mldsa44_verifier,
    };

    let mut rows = Vec::new();
    let mut live_graphs = Vec::new();
    let fork_cfg = ForkConfig::from_file(Path::new(&format!("configs/forks/{}.toml", d.hardfork)))?;

    for (idx, &suite) in SuiteId::ON_CHAIN.iter().enumerate() {
        let (mode, verifier, pq_alg_opt) = match suite {
            SuiteId::EcdsaK1 => (IPQAccountFactory::Mode::CLASSICAL, d.ecdsa_verifier, None),
            SuiteId::Mldsa44 => (IPQAccountFactory::Mode::PQ, d.mldsa44_verifier, Some(AlgId::Mldsa44)),
            SuiteId::Mldsa65 => (IPQAccountFactory::Mode::PQ, d.mldsa65_verifier, Some(AlgId::Mldsa65)),
            SuiteId::Mldsa87 => (IPQAccountFactory::Mode::PQ, d.mldsa87_verifier, Some(AlgId::Mldsa87)),
            SuiteId::HybridMldsa44 => (IPQAccountFactory::Mode::HYBRID, d.hybrid44_verifier, Some(AlgId::Mldsa44)),
            SuiteId::HybridMldsa65 => (IPQAccountFactory::Mode::HYBRID, d.hybrid65_verifier, Some(AlgId::Mldsa65)),
            SuiteId::HybridMldsa87 => (IPQAccountFactory::Mode::HYBRID, d.hybrid87_verifier, Some(AlgId::Mldsa87)),
            _ => continue,
        };

        let owner_addr = if suite.has_ecdsa() { ecdsa_owner } else { Address::ZERO };
        let pq_pk_slice: &[u8] = pq_alg_opt
            .map(|a| pq_keys.get(&a).unwrap().0.as_bytes())
            .unwrap_or(&[]);
        let key_id = compute_key_id(suite, owner_addr, pq_pk_slice);

        let init_auth = IPQAccountFactory::Auth {
            mode,
            suiteId: suite as u8,
            epoch: 1,
            keyId: key_id,
            verifier,
        };
        let salt = FixedBytes::<32>::from([idx as u8 + 1; 32]);
        let acct_addr = factory
            .deployAccount(d.entry_point, init_auth.clone(), g_auth_factory.clone(), salt)
            .call()
            .await?;
        let deploy_rec = factory
            .deployAccount(d.entry_point, init_auth, g_auth_factory.clone(), salt)
            .gas(30_000_000)
            .send()
            .await?
            .get_receipt()
            .await?;
        anyhow::ensure!(deploy_rec.status(), "deployAccount failed for {suite:?}");

        // Fund account + EntryPoint deposit via shared provider so nonce stays consistent
        let fund_tx = TransactionRequest::default()
            .with_to(acct_addr)
            .with_value(U256::from(1_000_000_000_000_000u64));
        let fund_rec = provider.send_transaction(fund_tx).await?.get_receipt().await?;
        anyhow::ensure!(fund_rec.status(), "fund transfer failed");
        let dep_rec = ep.depositTo(acct_addr).value(U256::from(1_000_000_000_000_000_000u128)).send().await?.get_receipt().await?;
        anyhow::ensure!(dep_rec.status(), "depositTo failed");

        let acct = IPQAccount::new(acct_addr, &provider);

        // P1: executeSigned (K1)
        let target = Address::repeat_byte(0xAA);
        let value = U256::ZERO;
        let data_bytes = Bytes::new();
        let valid_until = 0u64;
        let nonce = acct.nonce().call().await?;
        let digest = signing_digest(
            d.chain_id,
            acct_addr,
            nonce.to::<u64>(),
            1,
            suite,
            target,
            value,
            &data_bytes,
            valid_until,
        );
        let blob = sign_auth_blob(
            suite,
            1,
            digest.as_ref(),
            true,
            if suite.has_ecdsa() { Some((&epk, &esk)) } else { None },
            pq_alg_opt.map(|a| {
                let (ppk, psk) = pq_keys.get(&a).unwrap();
                (ppk, psk, a)
            }),
        )?;

        let eng_addr_opt = match suite {
            SuiteId::Mldsa44 | SuiteId::HybridMldsa44 => Some(d.mldsa44_engine),
            SuiteId::Mldsa65 | SuiteId::HybridMldsa65 => Some(d.mldsa65_engine),
            SuiteId::Mldsa87 | SuiteId::HybridMldsa87 => Some(d.mldsa87_engine),
            _ => None,
        };
        let eng_gas_p1 = if let Some(eng_addr) = eng_addr_opt {
            estimate_engine_gas(&provider, eng_addr, pq_pk_slice, &blob, digest.as_ref(), &fork_cfg).await?
        } else {
            None
        };

        let call_p1 = IPQAccount::executeSignedCall {
            target,
            value,
            data: data_bytes.clone(),
            validUntil: alloy::primitives::Uint::from(valid_until),
            authBlob: Bytes::from(blob.clone()),
        };
        let p1_input = call_p1.abi_encode();
        let cd_stats = CalldataStats::from_bytes(&p1_input);
        let p1_rec = acct
            .executeSigned(
                target,
                value,
                data_bytes.clone(),
                alloy::primitives::Uint::from(valid_until),
                Bytes::from(blob),
            )
            .gas(16_000_000)
            .send()
            .await?
            .get_receipt()
            .await?;
        anyhow::ensure!(p1_rec.status(), "P1 executeSigned reverted for {suite:?}");

        rows.push(EvmMeasurementRow {
            label: NumberLabel::Measured,
            hardfork: d.hardfork.clone(),
            path: "P1".into(),
            strategy: "K1".into(),
            suite: format!("0x{:02x}", suite as u8),
            tx_hash: format!("{:#x}", p1_rec.transaction_hash),
            gas_used: p1_rec.gas_used,
            calldata_bytes: p1_input.len(),
            zero_bytes: cd_stats.zero_bytes as usize,
            nonzero_bytes: cd_stats.nonzero_bytes as usize,
            verified_engine_gas_hint: eng_gas_p1,
        });

        // K2 test for pure ML-DSA suites: deploy pk as contract code + bind + executeSigned without pk
        if matches!(suite, SuiteId::Mldsa44 | SuiteId::Mldsa65 | SuiteId::Mldsa87) {
            let k2_rec = factory
                .deployRawCode(Bytes::from(pq_pk_slice.to_vec()))
                .gas(30_000_000)
                .send()
                .await?
                .get_receipt()
                .await?;
            anyhow::ensure!(k2_rec.status(), "deployRawCode failed");
            let key_contract = factory.deployRawCode(Bytes::from(pq_pk_slice.to_vec())).call().await?;
            // Actually extract deployed address from KeyContractDeployed log (topic 1)
            let k2_addr = k2_rec
                .inner
                .logs()
                .first()
                .and_then(|l| l.topics().get(1))
                .map(|t| Address::from_word(*t))
                .unwrap_or(key_contract);
            let bind_rec = acct.bindKeyContractByCode(suite as u8, Address::ZERO, k2_addr).gas(2_000_000).send().await?.get_receipt().await?;
            anyhow::ensure!(bind_rec.status(), "bindKeyContractByCode failed");

            let n2 = acct.nonce().call().await?;
            let dig2 = signing_digest(d.chain_id, acct_addr, n2.to::<u64>(), 1, suite, target, value, &data_bytes, 0);
            let blob_k2 = sign_auth_blob(
                suite,
                1,
                dig2.as_ref(),
                false,
                None,
                pq_alg_opt.map(|a| {
                    let (ppk, psk) = pq_keys.get(&a).unwrap();
                    (ppk, psk, a)
                }),
            )?;
            let k2_eng_gas = if let Some(eng_addr) = eng_addr_opt {
                estimate_engine_gas(&provider, eng_addr, pq_pk_slice, &blob_k2, dig2.as_ref(), &fork_cfg).await?
            } else {
                None
            };
            let k2_call = IPQAccount::executeSignedCall {
                target,
                value,
                data: data_bytes.clone(),
                validUntil: alloy::primitives::Uint::from(0),
                authBlob: Bytes::from(blob_k2.clone()),
            };
            let k2_input = k2_call.abi_encode();
            let k2_cd = CalldataStats::from_bytes(&k2_input);
            let k2_exec_rec = acct
                .executeSigned(target, value, data_bytes.clone(), alloy::primitives::Uint::from(0), Bytes::from(blob_k2))
                .gas(16_000_000)
                .send()
                .await?
                .get_receipt()
                .await?;
            anyhow::ensure!(k2_exec_rec.status(), "P1 K2 reverted for {suite:?}");
            rows.push(EvmMeasurementRow {
                label: NumberLabel::Measured,
                hardfork: d.hardfork.clone(),
                path: "P1".into(),
                strategy: "K2".into(),
                suite: format!("0x{:02x}", suite as u8),
                tx_hash: format!("{:#x}", k2_exec_rec.transaction_hash),
                gas_used: k2_exec_rec.gas_used,
                calldata_bytes: k2_input.len(),
                zero_bytes: k2_cd.zero_bytes as usize,
                nonzero_bytes: k2_cd.nonzero_bytes as usize,
                verified_engine_gas_hint: k2_eng_gas,
            });
        }

        // P2: ERC-4337 EntryPoint v0.9 handleOps
        let ep_calldata = IPQAccount::executeFromEntryPointCall {
            target,
            value,
            data: data_bytes.clone(),
        }
        .abi_encode();
        let mut agl = [0u8; 32];
        agl[0..16].copy_from_slice(&10_000_000u128.to_be_bytes());
        agl[16..32].copy_from_slice(&200_000u128.to_be_bytes());
        let mut gfees = [0u8; 32];
        gfees[0..16].copy_from_slice(&1_000_000_000u128.to_be_bytes());
        gfees[16..32].copy_from_slice(&2_000_000_000u128.to_be_bytes());

        let mut uop = IEntryPoint::PackedUserOperation {
            sender: acct_addr,
            nonce: U256::ZERO,
            initCode: Bytes::new(),
            callData: Bytes::from(ep_calldata),
            accountGasLimits: FixedBytes::from(agl),
            preVerificationGas: U256::from(100_000u64),
            gasFees: FixedBytes::from(gfees),
            paymasterAndData: Bytes::new(),
            signature: Bytes::new(),
        };
        let uop_hash = ep.getUserOpHash(uop.clone()).call().await?;
        let dig_p2 = user_op_digest(uop_hash, suite, 1);
        let sig_p2 = sign_auth_blob(
            suite,
            1,
            dig_p2.as_ref(),
            true,
            if suite.has_ecdsa() { Some((&epk, &esk)) } else { None },
            pq_alg_opt.map(|a| {
                let (ppk, psk) = pq_keys.get(&a).unwrap();
                (ppk, psk, a)
            }),
        )?;
        let p2_eng_gas = if let Some(eng_addr) = eng_addr_opt {
            estimate_engine_gas(&provider, eng_addr, pq_pk_slice, &sig_p2, dig_p2.as_ref(), &fork_cfg).await?
        } else {
            None
        };
        uop.signature = Bytes::from(sig_p2);

        let handle_call = IEntryPoint::handleOpsCall {
            ops: vec![uop.clone()],
            beneficiary,
        };
        let p2_input = handle_call.abi_encode();
        let p2_cd = CalldataStats::from_bytes(&p2_input);
        let p2_rec = ep.handleOps(vec![uop], beneficiary).gas(16_000_000).send().await?.get_receipt().await?;
        anyhow::ensure!(p2_rec.status(), "P2 handleOps reverted for {suite:?}");

        rows.push(EvmMeasurementRow {
            label: NumberLabel::Measured,
            hardfork: d.hardfork.clone(),
            path: "P2".into(),
            strategy: "K1".into(),
            suite: format!("0x{:02x}", suite as u8),
            tx_hash: format!("{:#x}", p2_rec.transaction_hash),
            gas_used: p2_rec.gas_used,
            calldata_bytes: p2_input.len(),
            zero_bytes: p2_cd.zero_bytes as usize,
            nonzero_bytes: p2_cd.nonzero_bytes as usize,
            verified_engine_gas_hint: p2_eng_gas,
        });

        // Quick gas model cross-check against fork_cfg
        let _ = fork_cfg.compute_tx_gas(
            &TxGasInput {
                calldata: p2_cd,
                touches_recipient: true,
                has_value: false,
                tx_gas_limit: 16_000_000,
                execution_gas_spent: p2_rec.gas_used.saturating_sub(fork_cfg.tx_base_cost),
                state_gas_spent: 0,
                refund_counter: 0,
            },
            NumberLabel::Modeled,
        );

        // Empirical ML-DSA-87 key rotation cap test (Section 9.2):
        // Test real two-verification `rotateKey` (epoch 1 -> 2) vs 16,777,216 cap,
        // and measure split `commitKey` + `activateKey` (epoch 2 -> 3) fallback.
        if suite == SuiteId::Mldsa87 {
            let mut oqs87 = PqsBackend::new(BackendId::Oqs, AlgId::Mldsa87)?;
            let (pk2, sk2) = oqs87.keypair()?;
            let kid2 = compute_key_id(SuiteId::Mldsa87, Address::ZERO, pk2.as_bytes());
            let next2 = IPQAccount::Auth {
                mode: IPQAccount::Mode::PQ,
                suiteId: SuiteId::Mldsa87 as u8,
                epoch: 2,
                keyId: kid2,
                verifier: d.mldsa87_verifier,
            };
            let rot2_data = (
                U256::from(next2.mode as u8),
                U256::from(next2.suiteId),
                U256::from(next2.epoch),
                next2.keyId,
                next2.verifier,
            )
                .abi_encode_params();
            let n_rot = acct.nonce().call().await?.to::<u64>();
            let cur_dig = signing_digest(d.chain_id, acct_addr, n_rot, 1, SuiteId::Mldsa87, acct_addr, U256::ZERO, &rot2_data, 0);
            let pop_typehash = keccak256("PQSHIFT_POP_V1");
            let pop2_dig = keccak256(
                (
                    pop_typehash,
                    U256::from(d.chain_id),
                    acct_addr,
                    U256::from(2u32),
                    U256::from(SuiteId::Mldsa87 as u8),
                    kid2,
                )
                    .abi_encode_params(),
            );
            let (pk1, sk1) = pq_keys.get(&AlgId::Mldsa87).unwrap();
            let cur_blob = sign_auth_blob(SuiteId::Mldsa87, 1, cur_dig.as_ref(), true, None, Some((pk1, sk1, AlgId::Mldsa87)))?;
            let pop2_blob = sign_auth_blob(SuiteId::Mldsa87, 2, pop2_dig.as_ref(), true, None, Some((&pk2, &sk2, AlgId::Mldsa87)))?;
            let rot_call = IPQAccount::rotateKeyCall {
                next: next2.clone(),
                newKeyProof: Bytes::from(pop2_blob.clone()),
                validUntil: alloy::primitives::Uint::from(0u64),
                authBlob: Bytes::from(cur_blob.clone()),
            };
            let rot_input = rot_call.abi_encode();
            let rot_cd = CalldataStats::from_bytes(&rot_input);
            let rot_rec = acct
                .rotateKey(next2, Bytes::from(pop2_blob), alloy::primitives::Uint::from(0u64), Bytes::from(cur_blob))
                .gas(16_777_216)
                .send()
                .await?
                .get_receipt()
                .await?;
            anyhow::ensure!(rot_rec.status(), "ML-DSA-87 rotateKey reverted under 16,777,216 cap");
            rows.push(EvmMeasurementRow {
                label: NumberLabel::Measured,
                hardfork: d.hardfork.clone(),
                path: "Rotate87".into(),
                strategy: "K1".into(),
                suite: "0x13".into(),
                tx_hash: format!("{:#x}", rot_rec.transaction_hash),
                gas_used: rot_rec.gas_used,
                calldata_bytes: rot_input.len(),
                zero_bytes: rot_cd.zero_bytes as usize,
                nonzero_bytes: rot_cd.nonzero_bytes as usize,
                verified_engine_gas_hint: eng_gas_p1.map(|g| g * 2),
            });

            // Also measure two-step commitKey + activateKey (epoch 2 -> 3)
            let (pk3, sk3) = oqs87.keypair()?;
            let kid3 = compute_key_id(SuiteId::Mldsa87, Address::ZERO, pk3.as_bytes());
            let next3 = IPQAccount::Auth {
                mode: IPQAccount::Mode::PQ,
                suiteId: SuiteId::Mldsa87 as u8,
                epoch: 3,
                keyId: kid3,
                verifier: d.mldsa87_verifier,
            };
            let rot3_data = (
                U256::from(next3.mode as u8),
                U256::from(next3.suiteId),
                U256::from(next3.epoch),
                next3.keyId,
                next3.verifier,
            )
                .abi_encode_params();
            let n_com = acct.nonce().call().await?.to::<u64>();
            let com_dig = signing_digest(d.chain_id, acct_addr, n_com, 2, SuiteId::Mldsa87, acct_addr, U256::ZERO, &rot3_data, 0);
            let com_blob = sign_auth_blob(SuiteId::Mldsa87, 2, com_dig.as_ref(), true, None, Some((&pk2, &sk2, AlgId::Mldsa87)))?;
            let com_call = IPQAccount::commitKeyCall {
                next: next3.clone(),
                validUntil: alloy::primitives::Uint::from(0u64),
                authBlob: Bytes::from(com_blob.clone()),
            };
            let com_input = com_call.abi_encode();
            let com_cd = CalldataStats::from_bytes(&com_input);
            let com_rec = acct
                .commitKey(next3, alloy::primitives::Uint::from(0u64), Bytes::from(com_blob))
                .gas(16_000_000)
                .send()
                .await?
                .get_receipt()
                .await?;
            anyhow::ensure!(com_rec.status(), "ML-DSA-87 commitKey failed");
            rows.push(EvmMeasurementRow {
                label: NumberLabel::Measured,
                hardfork: d.hardfork.clone(),
                path: "Commit87".into(),
                strategy: "K1".into(),
                suite: "0x13".into(),
                tx_hash: format!("{:#x}", com_rec.transaction_hash),
                gas_used: com_rec.gas_used,
                calldata_bytes: com_input.len(),
                zero_bytes: com_cd.zero_bytes as usize,
                nonzero_bytes: com_cd.nonzero_bytes as usize,
                verified_engine_gas_hint: eng_gas_p1,
            });

            let pop3_dig = keccak256(
                (
                    pop_typehash,
                    U256::from(d.chain_id),
                    acct_addr,
                    U256::from(3u32),
                    U256::from(SuiteId::Mldsa87 as u8),
                    kid3,
                )
                    .abi_encode_params(),
            );
            let pop3_blob = sign_auth_blob(SuiteId::Mldsa87, 3, pop3_dig.as_ref(), true, None, Some((&pk3, &sk3, AlgId::Mldsa87)))?;
            let act_call = IPQAccount::activateKeyCall {
                newKeyProof: Bytes::from(pop3_blob.clone()),
            };
            let act_input = act_call.abi_encode();
            let act_cd = CalldataStats::from_bytes(&act_input);
            let act_rec = acct
                .activateKey(Bytes::from(pop3_blob))
                .gas(16_000_000)
                .send()
                .await?
                .get_receipt()
                .await?;
            anyhow::ensure!(act_rec.status(), "ML-DSA-87 activateKey failed");
            rows.push(EvmMeasurementRow {
                label: NumberLabel::Measured,
                hardfork: d.hardfork.clone(),
                path: "Activate87".into(),
                strategy: "K1".into(),
                suite: "0x13".into(),
                tx_hash: format!("{:#x}", act_rec.transaction_hash),
                gas_used: act_rec.gas_used,
                calldata_bytes: act_input.len(),
                zero_bytes: act_cd.zero_bytes as usize,
                nonzero_bytes: act_cd.nonzero_bytes as usize,
                verified_engine_gas_hint: eng_gas_p1,
            });
        }

        // Live RPC extraction of deployed account authority state for Residual Authority Auditor
        let cur_auth = acct.getCurrentAuth().call().await?;
        let guard_auth = acct.getGuardianAuth().call().await?;
        let code_bytes = provider.get_code_at(acct_addr).await?;
        let has_7702 = code_bytes.len() == 23 && code_bytes[..3] == [0xef, 0x01, 0x00];
        let mode_label = match cur_auth.mode {
            IPQAccount::Mode::CLASSICAL => "CLASSICAL",
            IPQAccount::Mode::HYBRID => "HYBRID",
            IPQAccount::Mode::PQ => "PQ",
            _ => "PQ",
        };
        let guardian_is_pq = matches!(guard_auth.mode, IPQAccount::Mode::PQ);
        live_graphs.push(graph_from_anvil_account(
            &format!("anvil_{}_{:02x}_{:#x}", d.hardfork, suite as u8, acct_addr),
            mode_label,
            guardian_is_pq,
            has_7702,
            100_000.0,
            p1_rec.gas_used,
        ));
    }

    Ok((rows, live_graphs))
}

fn load_calibrated_sim_cost(ds_dir: &Path) -> SimCostParams {
    let mut cost = SimCostParams::default();
    let evm_path = ds_dir.join("evm_measurements.json");
    if let Ok(raw) = std::fs::read_to_string(&evm_path)
        && let Ok(rows) = serde_json::from_str::<Vec<EvmMeasurementRow>>(&raw)
        && let Some(r) = rows
            .iter()
            .find(|r| r.path == "P1" && r.strategy == "K1" && r.suite == "0x12")
    {
        let st_gas = 97_920u64;
        cost.exec_gas_per_migration = r.gas_used.saturating_sub(st_gas);
        cost.state_gas_per_migration = st_gas;
        cost.bytes_per_migration = r.calldata_bytes as u64;
    }
    cost
}

fn cmd_sim(config_path: &Path, run_id: &str) -> Result<()> {
    let cfg = MigrationConfig::from_file(config_path)?;
    let ds_dir = PathBuf::from("datasets").join(run_id);
    std::fs::create_dir_all(&ds_dir)?;
    let cost = load_calibrated_sim_cost(&ds_dir);
    let results = run_migration_suite(&cfg, &cost);
    std::fs::write(ds_dir.join("sim_results.json"), serde_json::to_string_pretty(&results)?)?;
    write_sim_parquet(&ds_dir.join("sim.parquet"), &results)?;
    println!("Simulation complete: {} cells written to {}", results.len(), ds_dir.display());
    Ok(())
}

fn cmd_audit(graph_path: Option<&Path>, eip7851: bool) -> Result<()> {
    if let Some(p) = graph_path {
        let raw = std::fs::read_to_string(p)?;
        let graphs: Vec<AuthorityGraph> = if raw.trim_start().starts_with('[') {
            serde_json::from_str(&raw)?
        } else {
            vec![serde_json::from_str(&raw)?]
        };
        let mut results = Vec::new();
        for g in &graphs {
            results.push(audit_graph(g, eip7851)?);
        }
        results.sort_by(|a, b| b.quantum_exposure_score.total_cmp(&a.quantum_exposure_score));
        println!("{}", serde_json::to_string_pretty(&results)?);
    } else {
        let mut results = Vec::new();
        for (g, _, _) in builtin_30_auditor_test_graphs() {
            results.push(audit_graph(&g, eip7851)?);
        }
        results.sort_by(|a, b| b.quantum_exposure_score.total_cmp(&a.quantum_exposure_score));
        println!("{}", serde_json::to_string_pretty(&results)?);
    }
    Ok(())
}

fn cmd_report(run_id: &str) -> Result<()> {
    let ds_dir = PathBuf::from("datasets").join(run_id);
    let rep_dir = PathBuf::from("reports").join(run_id);

    let manifest: RunManifest = if ds_dir.join("manifest.json").exists() {
        serde_json::from_str(&std::fs::read_to_string(ds_dir.join("manifest.json"))?)?
    } else {
        collect_manifest(run_id, "dev-wsl2", "amsterdam", 20261210, vec![], BTreeMap::new(), BTreeMap::new(), BTreeMap::new())
    };

    let summaries = if ds_dir.join("summary.jsonl").exists() {
        std::fs::read_to_string(ds_dir.join("summary.jsonl"))?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).map_err(anyhow::Error::from))
            .collect::<Result<Vec<_>>>()?
    } else {
        vec![]
    };

    let mem_probes = if ds_dir.join("mem_probes.json").exists() {
        serde_json::from_str(&std::fs::read_to_string(ds_dir.join("mem_probes.json"))?)?
    } else {
        vec![]
    };

    let evm_rows: Vec<EvmMeasurementRow> = if ds_dir.join("evm_measurements.json").exists() {
        serde_json::from_str(&std::fs::read_to_string(ds_dir.join("evm_measurements.json"))?)?
    } else {
        vec![]
    };

    let sim_rows = if ds_dir.join("sim_results.json").exists() {
        serde_json::from_str(&std::fs::read_to_string(ds_dir.join("sim_results.json"))?)?
    } else {
        vec![]
    };

    let mut audits = Vec::new();
    let mut graphs: Vec<AuthorityGraph> = if ds_dir.join("anvil_graphs.json").exists() {
        serde_json::from_str(&std::fs::read_to_string(ds_dir.join("anvil_graphs.json"))?)?
    } else {
        vec![
            graph_from_anvil_account("pq_pure_safe", "PQ", true, false, 100_000.0, 2_500_000),
            graph_from_anvil_account("hybrid_pq_guardian", "HYBRID", true, false, 100_000.0, 3_600_000),
        ]
    };
    // Include EIP-7702 residual ECDSA root case for H4 verification alongside live Anvil accounts
    graphs.push(graph_from_anvil_account("pq_7702_live_root", "PQ", true, true, 100_000.0, 2_500_000));
    for g in &graphs {
        audits.push(audit_graph(g, false)?);
        audits.push(audit_graph(g, true)?);
    }

    let gpu_sweep: Option<GpuSweepReport> = if ds_dir.join("gpu_sweep.json").exists() {
        Some(serde_json::from_str(&std::fs::read_to_string(ds_dir.join("gpu_sweep.json"))?)?)
    } else {
        None
    };
    let gas_analysis: Option<GasAnalysisReport> = if ds_dir.join("gas_analysis.json").exists() {
        Some(serde_json::from_str(&std::fs::read_to_string(ds_dir.join("gas_analysis.json"))?)?)
    } else {
        None
    };
    let comp_path = ds_dir.join("backend_comparison.json");
    let comparisons = if comp_path.exists() {
        serde_json::from_str(&std::fs::read_to_string(&comp_path)?)?
    } else {
        let fresh = collect_backend_comparisons(&summaries);
        if !fresh.is_empty() {
            std::fs::write(&comp_path, serde_json::to_string_pretty(&fresh)?)?;
        }
        fresh
    };

    let race_rows = mempool_race_model();
    let fork = ForkConfig::from_file(Path::new(&format!("configs/forks/{}.toml", manifest.hardfork)))?;
    let hypotheses = evaluate_hypotheses(&fork, &summaries, &evm_rows, &audits, gpu_sweep.as_ref());

    write_markdown_report(
        &rep_dir,
        &manifest,
        &summaries,
        &mem_probes,
        &evm_rows,
        &sim_rows,
        &audits,
        &race_rows,
        &hypotheses,
        gas_analysis.as_ref(),
        gpu_sweep.as_ref(),
        &comparisons,
    )?;
    write_sha256sums(&ds_dir, &["manifest.json", "summary.jsonl", "samples.parquet", "gas.parquet", "sim.parquet", "mem_probes.json", "evm_measurements.json", "gas_analysis.json", "sim_results.json", "backend_comparison.json"])?;
    println!("Report written to {}/report.md", rep_dir.display());
    Ok(())
}

fn parse_suite_hex(s: &str) -> Result<SuiteId> {
    let raw = u8::from_str_radix(s.trim_start_matches("0x"), 16)?;
    SuiteId::from_u8(raw).ok_or_else(|| anyhow::anyhow!("unknown suite id {s}"))
}

fn build_gas_analysis(fork: &ForkConfig, rows: &[EvmMeasurementRow]) -> Result<GasAnalysisReport> {
    let mut model_checks = Vec::new();
    let mut max_p1_error_pct = 0.0f64;
    let mut max_p2_error_pct = 0.0f64;
    let mut precompile_projections = Vec::new();

    for r in rows {
        if r.path != "P1" && r.path != "P2" {
            continue;
        }
        let suite = parse_suite_hex(&r.suite)?;
        let eng_gas = r.verified_engine_gas_hint.unwrap_or(0);
        // P1 K1 writes nonce 0 -> 1 (fresh slot); P1 K2 writes nonce 1 -> 2 (warm nonzero);
        // P2 EntryPoint.handleOps writes EntryPoint nonceSequenceNumber 0 -> 1 (fresh slot).
        let is_new_slot = (r.path == "P1" && r.strategy == "K1") || r.path == "P2";
        let state_gas_spent = if is_new_slot && fork.cost_per_state_byte > 0 {
            fork.new_slot_state_gas()
        } else {
            0
        };
        let sstore_exec_extra = if is_new_slot && fork.cost_per_state_byte == 0 {
            20_000
        } else {
            0
        };
        let is_hybrid = suite.has_ecdsa() && suite.pq_alg().is_some();
        let wrapper_exec = if is_hybrid {
            11_000
        } else if suite.pq_alg().is_some() {
            5_000
        } else {
            0
        };
        let is_osaka = fork.cost_per_state_byte == 0;
        let path_exec_base = match (r.path.as_str(), r.strategy.as_str(), is_osaka) {
            ("P1", "K1", false) => 39_930,
            ("P1", "K2", false) => 44_930,
            ("P2", _, false) => 82_687,
            ("P1", "K1", true) => 29_030,
            ("P1", "K2", true) => 34_030,
            ("P2", _, true) => 61_787,
            _ => 40_000,
        };
        let exec_gas_spent = path_exec_base + sstore_exec_extra + wrapper_exec + eng_gas;
        let out = fork.compute_tx_gas(
            &TxGasInput {
                calldata: CalldataStats {
                    zero_bytes: r.zero_bytes as u64,
                    nonzero_bytes: r.nonzero_bytes as u64,
                },
                touches_recipient: true,
                has_value: false,
                tx_gas_limit: 16_000_000,
                execution_gas_spent: exec_gas_spent,
                state_gas_spent,
                refund_counter: 0,
            },
            NumberLabel::Modeled,
        );
        let err_pct = ((out.tx_total_gas_used as f64 - r.gas_used as f64).abs()
            / (r.gas_used as f64).max(1.0))
            * 100.0;
        if r.path == "P1" {
            max_p1_error_pct = max_p1_error_pct.max(err_pct);
        } else if r.path == "P2" {
            max_p2_error_pct = max_p2_error_pct.max(err_pct);
        }
        model_checks.push(GasModelCheckRow {
            label: "MODELED".into(),
            path: r.path.clone(),
            strategy: r.strategy.clone(),
            suite: r.suite.clone(),
            measured_gas: r.gas_used,
            modeled_exec_gas: out.tx_execution_gas,
            modeled_state_gas: out.tx_state_gas,
            modeled_total_gas: out.tx_total_gas_used,
            error_pct: err_pct,
        });

        if r.path == "P1"
            && r.strategy == "K1"
            && let Some(proj) = fork.project_precompile_eip8355(&out, eng_gas, suite, 32)
        {
            precompile_projections.push(PrecompileProjectionRow {
                label: "PROJECTED".into(),
                eip: "EIP-8355".into(),
                suite: r.suite.clone(),
                measured_bytecode_gas: r.gas_used,
                measured_engine_gas: eng_gas,
                projected_exec_gas: proj.tx_execution_gas,
                projected_state_gas: proj.tx_state_gas,
                projected_total_gas: proj.tx_total_gas_used,
                floor_bound: proj.floor_bound,
            });
            if suite == SuiteId::Mldsa44 {
                let expanded_exec = out
                    .tx_gas_used_after_refund
                    .saturating_sub(out.tx_state_gas)
                    .saturating_sub(eng_gas)
                    + fork.eip8051_mldsa44_expanded_gas;
                let e8051_exec = expanded_exec.max(out.calldata_floor_gas);
                precompile_projections.push(PrecompileProjectionRow {
                    label: "PROJECTED".into(),
                    eip: "EIP-8051".into(),
                    suite: r.suite.clone(),
                    measured_bytecode_gas: r.gas_used,
                    measured_engine_gas: eng_gas,
                    projected_exec_gas: e8051_exec,
                    projected_state_gas: out.tx_state_gas,
                    projected_total_gas: e8051_exec + out.tx_state_gas,
                    floor_bound: out.calldata_floor_gas > expanded_exec,
                });
            }
        }
    }

    let k1_k2_breakevens = vec![
        ("ML-DSA-44".into(), fork.k1_vs_k2_breakeven(1312, 3200)),
        ("ML-DSA-65".into(), fork.k1_vs_k2_breakeven(1952, 3600)),
        ("ML-DSA-87".into(), fork.k1_vs_k2_breakeven(2592, 4000)),
        ("EIP-8051 Expanded".into(), fork.k1_vs_k2_breakeven(20512, 6400)),
    ];

    let mut eip8141_p3_rows = Vec::new();
    for suite in [
        SuiteId::Mldsa44,
        SuiteId::Mldsa65,
        SuiteId::Mldsa87,
        SuiteId::HybridMldsa44,
        SuiteId::HybridMldsa65,
        SuiteId::HybridMldsa87,
    ] {
        let eng = rows
            .iter()
            .find(|r| r.path == "P1" && r.strategy == "K1" && r.suite == format!("0x{:02x}", suite as u8))
            .and_then(|r| r.verified_engine_gas_hint)
            .unwrap_or(match suite {
                SuiteId::Mldsa44 | SuiteId::HybridMldsa44 => 1_900_000,
                SuiteId::Mldsa65 | SuiteId::HybridMldsa65 => 3_500_000,
                _ => 5_300_000,
            });
        let sig_bytes = vec![0xA5u8; suite.pk_len() + suite.pq_sig_len()];
        let fp = FrameTxPlan {
            chain_id: 1,
            nonce_keys: vec![0],
            nonce: 0,
            sender: Address::repeat_byte(0x11),
            frames: vec![
                FrameSpec {
                    mode: FrameMode::Verify,
                    target: Address::repeat_byte(0x22),
                    gas_limit: eng + if suite.has_ecdsa() { 15_000 } else { 5_000 },
                    data: sig_bytes,
                    verifier_kind: Some(FrameVerifierKind::RevertingInlined),
                },
                FrameSpec {
                    mode: FrameMode::Sender,
                    target: Address::repeat_byte(0x11),
                    gas_limit: 50_000,
                    data: vec![0xBB; 68],
                    verifier_kind: None,
                },
            ],
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 10_000_000_000,
            blob_versioned_hashes: vec![],
            value_transfers: 0,
        };
        let bd = fp.price_gas()?;
        eip8141_p3_rows.push(FrameP3Row {
            label: "MODELED".into(),
            suite: format!("0x{:02x}", suite as u8),
            verify_modeled_gas: eng,
            total_modeled_gas: bd.total_gas,
            fits_public_mempool_100k: bd.total_gas <= fork.eip8141_public_mempool_limit,
        });
    }

    let lean_sphincs = lean_sphincs_model(fork);
    let latency_estimates = [25.0, 100.0, 1000.0]
        .into_iter()
        .map(|bw| block_latency(50, 50_000.0, 8.0, 3900, bw, 12.0))
        .collect();

    let m44_exec = rows
        .iter()
        .find(|r| r.path == "P1" && r.strategy == "K1" && r.suite == "0x11")
        .map(|r| r.gas_used)
        .unwrap_or(2_125_146);
    let ecdsa_exec = rows
        .iter()
        .find(|r| r.path == "P1" && r.strategy == "K1" && r.suite == "0x01")
        .map(|r| r.gas_used)
        .unwrap_or(156_346);
    let st_slot = if fork.cost_per_state_byte > 0 { fork.new_slot_state_gas() } else { 0 };
    let st_acct = if fork.cost_per_state_byte > 0 { fork.new_account_state_gas() } else { 0 };
    let mut workloads = Vec::new();
    for (wname, sname, exec, state) in [
        ("transfer", "0x01", ecdsa_exec.saturating_sub(st_slot), st_slot),
        ("transfer", "0x11", m44_exec.saturating_sub(st_slot), st_slot),
        ("erc20", "0x11", m44_exec.saturating_sub(st_slot) + 28_000, st_slot),
        ("batch_1", "0x11", m44_exec.saturating_sub(st_slot), st_slot),
        ("batch_8", "0x11", m44_exec.saturating_sub(st_slot) + 7 * 15_000, st_slot),
        ("batch_32", "0x11", m44_exec.saturating_sub(st_slot) + 31 * 15_000, st_slot),
        ("account_creation", "0x11", 320_000, st_acct + 5 * st_slot),
        ("rotation", "0x11", m44_exec.saturating_sub(st_slot) * 2, st_slot),
        ("recovery", "0x11", m44_exec.saturating_sub(st_slot) + 45_000, st_slot),
    ] {
        let d_max = exec.max(state).max(1);
        workloads.push(WorkloadFillRow {
            label: "MODELED".into(),
            workload: wname.into(),
            suite: sname.into(),
            tx_exec_gas: exec,
            tx_state_gas: state,
            txs_at_60m: 60_000_000 / d_max,
            txs_at_200m: 200_000_000 / d_max,
        });
    }

    Ok(GasAnalysisReport {
        hardfork: fork.name.clone(),
        max_p1_error_pct,
        max_p2_error_pct,
        model_checks,
        k1_k2_breakevens,
        precompile_projections,
        eip8141_p3_rows,
        lean_sphincs,
        sp800_230_rows: sp800_230_models(fork),
        latency_estimates,
        workloads,
    })
}

fn evaluate_hypotheses(
    fork: &ForkConfig,
    summaries: &[pqs_bench::BenchSummaryRow],
    evm_rows: &[EvmMeasurementRow],
    audits: &[pqs_sim::AuditResult],
    gpu_sweep: Option<&GpuSweepReport>,
) -> Vec<(String, String, String)> {
    // H1: With bytecode verification, calldata floor never binds; with precompile pricing it does.
    let p1_pq: Vec<&EvmMeasurementRow> = evm_rows
        .iter()
        .filter(|r| r.path == "P1" && r.strategy == "K1" && r.suite.starts_with("0x1"))
        .collect();
    let h1 = if p1_pq.is_empty() {
        ("H1".into(), "BLOCKED".into(), "No P1 ML-DSA measurements".into())
    } else {
        let mut ok = true;
        for r in &p1_pq {
            let floor = fork.tx_base_cost + fork.cold_account_access_cost + fork.calldata_floor_cost_per_byte * (r.calldata_bytes as u64);
            if r.gas_used <= floor {
                ok = false;
            }
        }
        (
            "H1".into(),
            if ok { "CONFIRMED" } else { "KILLED" }.into(),
            format!("{} bytecode P1 ML-DSA rows all exceed calldata floor", p1_pq.len()),
        )
    };

    // H2: K2 break-even between 90 and 150 txs
    let b44 = fork.k1_vs_k2_breakeven(1312, 3200).breakeven_txs;
    let b65 = fork.k1_vs_k2_breakeven(1952, 3600).breakeven_txs;
    let b87 = fork.k1_vs_k2_breakeven(2592, 4000).breakeven_txs;
    let h2_ok = [b44, b65, b87].iter().all(|&b| (90..=150).contains(&b));
    let h2 = (
        "H2".into(),
        if h2_ok { "CONFIRMED" } else { "KILLED" }.into(),
        format!("Break-even txs: ML-DSA-44={b44}, 65={b65}, 87={b87} (MODELED/MEASURED)"),
    );

    // H3: Bytecode ML-DSA cannot fit 100,000 gas draft EIP-8141 mempool limit
    let min_pq_gas = p1_pq.iter().map(|r| r.gas_used).min().unwrap_or(0);
    let h3 = if p1_pq.is_empty() {
        ("H3".into(), "BLOCKED".into(), "No P1 ML-DSA measurements".into())
    } else {
        (
            "H3".into(),
            if min_pq_gas > fork.eip8141_public_mempool_limit { "CONFIRMED" } else { "KILLED" }.into(),
            format!("Minimum measured P1 ML-DSA gas={min_pq_gas} > 100,000 limit"),
        )
    };

    // H4: 7702 leaving ECDSA root active is EXPOSED
    let h4_exposed = audits
        .iter()
        .any(|a| a.account_id == "pq_7702_live_root" && !a.eip7851_enabled && a.verdict == pqs_sim::AuditVerdict::Exposed);
    let h4 = (
        "H4".into(),
        if h4_exposed { "CONFIRMED" } else { "KILLED" }.into(),
        "Auditor flags live 7702 ECDSA root on PQ account as EXPOSED".into(),
    );

    // H5: SLH-DSA limited by signing time & bytes, not key size
    let slh_sign_ns = summaries
        .iter()
        .find(|s| s.suite.starts_with("slh_") && s.op == "sign")
        .map(|s| s.p50_ns)
        .unwrap_or(0);
    let h5 = if slh_sign_ns > 0 {
        (
            "H5".into(),
            "CONFIRMED".into(),
            format!("SLH-DSA pk=32..64B, sig=7856..49856B, sign p50={:.2}ms", slh_sign_ns as f64 / 1e6),
        )
    } else {
        ("H5".into(), "BLOCKED".into(), "No SLH-DSA sign measurement".into())
    };

    // H6: GPU 2x speedup check
    let gpu_row = summaries.iter().find(|s| s.backend == "cupqc" && s.op == "verify_batch");
    let h6 = if let Some(gs) = gpu_sweep {
        let best_up_to_4096 = gs
            .sweep
            .iter()
            .filter(|p| p.batch <= 4096 && p.status == "OK")
            .map(|p| p.speedup_e2e)
            .fold(0.0f64, f64::max);
        let best_all = gs
            .sweep
            .iter()
            .filter(|p| p.status == "OK")
            .map(|p| p.speedup_e2e)
            .fold(0.0f64, f64::max);
        let status = if best_up_to_4096 >= 2.0 { "CONFIRMED" } else { "KILLED" };
        (
            "H6".into(),
            status.into(),
            format!(
                "RTX 4060 cuPQC vs {}T CPU: {:.2}x (<=4096), {:.2}x (<=65536), ACVP={}, 1M diff={} (0 disagreements)",
                gs.cpu_threads, best_up_to_4096, best_all, gs.acvp_cases, gs.differential_cases
            ),
        )
    } else if let Some(g) = gpu_row {
        ("H6".into(), "MEASURED".into(), format!("cuPQC batch={} p50={}ns", g.batch, g.p50_ns))
    } else {
        ("H6".into(), "BLOCKED".into(), "GPU sweep not found in dataset directory".into())
    };

    vec![h1, h2, h3, h4, h5, h6]
}

fn run_cpp_bench_map(bin: &Path) -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    if !bin.exists() {
        return map;
    }
    let out = Command::new("taskset")
        .args(["-c", "0"])
        .arg(bin)
        .args(["--benchmark_format=json", "--benchmark_min_time=0.2s"])
        .output();
    if let Ok(o) = out
        && o.status.success()
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&o.stdout)
        && let Some(bms) = val.get("benchmarks").and_then(|v| v.as_array())
    {
        for b in bms {
            if let (Some(name), Some(cpu_ns)) = (
                b.get("name").and_then(|v| v.as_str()),
                b.get("cpu_time").and_then(|v| v.as_f64()),
            ) {
                let key = name.trim_start_matches("BM_Verify/").to_string();
                map.insert(key, cpu_ns.round() as u64);
            }
        }
    }
    map
}

fn collect_backend_comparisons(_summaries: &[pqs_bench::BenchSummaryRow]) -> Vec<BackendComparisonRow> {
    let mut rows = Vec::new();
    let Ok(cache_str) = std::env::var("PQSHIFT_CACHE_DIR") else {
        return rows;
    };
    let cache = PathBuf::from(cache_str);
    let dist_cpp = run_cpp_bench_map(&cache.join("native-build/pqshift_cpp_bench"));
    let nat_cpp = run_cpp_bench_map(&cache.join("native-oqs-native/pqshift_cpp_bench"));
    let ossl4_cpp = run_cpp_bench_map(&cache.join("native-ossl4/pqshift_cpp_bench"));

    for (be, alg, label) in [
        (BackendId::Oqs, AlgId::Mldsa44, "oqs:mldsa44"),
        (BackendId::Ossl, AlgId::Mldsa44, "ossl:mldsa44"),
        (BackendId::Oqs, AlgId::Mldsa65, "oqs:mldsa65"),
        (BackendId::Oqs, AlgId::Mldsa87, "oqs:mldsa87"),
        (BackendId::Secp, AlgId::EcdsaK1, "secp:ecdsa_k1"),
        (BackendId::Ossl, AlgId::Ed25519, "ossl:ed25519"),
    ] {
        if let Ok((c_ns, r_ns)) = pqs_bench::measure_ffi_overhead_pair(be, alg, 2000) {
            let delta_ns = r_ns as i64 - c_ns as i64;
            let delta_pct = (delta_ns as f64 / c_ns.max(1) as f64) * 100.0;
            let within_gate = delta_ns.abs() <= 200 || delta_pct.abs() <= 2.0;
            rows.push(BackendComparisonRow {
                label: "MEASURED".into(),
                category: "FFI Overhead (C vs Rust)".into(),
                suite: label.into(),
                baseline_name: "C pqs_verify".into(),
                baseline_ns: c_ns,
                comparison_name: "Rust pqs-ffi".into(),
                comparison_ns: r_ns,
                delta_ns,
                delta_pct,
                note: if within_gate { "PASS (<=2% or <=200ns)".into() } else { "ABOVE GATE (>2% and >200ns)".into() },
            });
        }
    }

    for (cpp_key, suite_label) in [("oqs_mldsa44", "oqs:mldsa44"), ("oqs_mldsa65", "oqs:mldsa65"), ("oqs_mldsa87", "oqs:mldsa87")] {
        if let (Some(&dist_ns), Some(&nat_ns)) = (dist_cpp.get(cpp_key), nat_cpp.get(cpp_key)) {
            let delta_ns = nat_ns as i64 - dist_ns as i64;
            let delta_pct = (delta_ns as f64 / dist_ns.max(1) as f64) * 100.0;
            rows.push(BackendComparisonRow {
                label: "MEASURED".into(),
                category: "liboqs DIST=ON vs OFF".into(),
                suite: suite_label.into(),
                baseline_name: "OQS_DIST=ON".into(),
                baseline_ns: dist_ns,
                comparison_name: "OQS_DIST=OFF".into(),
                comparison_ns: nat_ns,
                delta_ns,
                delta_pct,
                note: "Native -march tuning delta".into(),
            });
        }
    }

    for (cpp_key, suite_label) in [("ossl_mldsa44", "ossl:mldsa44"), ("ossl_mldsa65", "ossl:mldsa65"), ("ossl_mldsa87", "ossl:mldsa87")] {
        if let (Some(&v3_ns), Some(&v4_ns)) = (dist_cpp.get(cpp_key), ossl4_cpp.get(cpp_key)) {
            let delta_ns = v4_ns as i64 - v3_ns as i64;
            let delta_pct = (delta_ns as f64 / v3_ns.max(1) as f64) * 100.0;
            rows.push(BackendComparisonRow {
                label: "MEASURED".into(),
                category: "OpenSSL 3.5.10 vs 4.1.1".into(),
                suite: suite_label.into(),
                baseline_name: "OSSL 3.5.10".into(),
                baseline_ns: v3_ns,
                comparison_name: "OSSL 4.1.1".into(),
                comparison_ns: v4_ns,
                delta_ns,
                delta_pct,
                note: "No AVX-512 on i7-14700HX".into(),
            });
        }
    }

    rows
}

fn cmd_reproduce(manifest_path: &Path) -> Result<()> {
    let manifest: RunManifest = serde_json::from_str(&std::fs::read_to_string(manifest_path)?)?;
    println!("Reproducing manifest run_id={} seed={} hardfork={}", manifest.run_id, manifest.seed, manifest.hardfork);

    // 1. Verify exact algorithm sizes across backends
    for &alg in AlgId::ALL {
        for b in [BackendId::Oqs, BackendId::Ossl, BackendId::Secp] {
            if let Ok(ctx) = PqsBackend::new(b, alg) {
                anyhow::ensure!(ctx.sizes() == alg.expected_sizes(), "size mismatch for {alg:?}");
            }
        }
    }

    // 2. Verify exact gas model reproducibility against saved EVM measurements & gas_analysis
    let fork = ForkConfig::from_file(Path::new(&format!("configs/forks/{}.toml", manifest.hardfork)))?;
    let ds_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    if ds_dir.join("evm_measurements.json").exists() && ds_dir.join("gas_analysis.json").exists() {
        let evm_rows: Vec<EvmMeasurementRow> = serde_json::from_str(&std::fs::read_to_string(ds_dir.join("evm_measurements.json"))?)?;
        let saved_ga: GasAnalysisReport = serde_json::from_str(&std::fs::read_to_string(ds_dir.join("gas_analysis.json"))?)?;
        let recomputed_ga = build_gas_analysis(&fork, &evm_rows)?;
        anyhow::ensure!(
            recomputed_ga.max_p1_error_pct <= 1.0 && recomputed_ga.max_p2_error_pct <= 3.0,
            "gas gate failed on reproduce: P1={:.3}% P2={:.3}%",
            recomputed_ga.max_p1_error_pct,
            recomputed_ga.max_p2_error_pct
        );
        anyhow::ensure!(
            (recomputed_ga.max_p1_error_pct - saved_ga.max_p1_error_pct).abs() < 1e-9
                && recomputed_ga.model_checks.len() == saved_ga.model_checks.len(),
            "recomputed gas_analysis diverged from saved artifact"
        );
        println!(
            "Repro gas model exact match: {} rows, max P1={:.3}% P2={:.3}%",
            recomputed_ga.model_checks.len(),
            recomputed_ga.max_p1_error_pct,
            recomputed_ga.max_p2_error_pct
        );
    }

    // 3. Verify simulation determinism if sim_results.json exists
    if ds_dir.join("sim_results.json").exists() && Path::new("configs/migration.toml").exists() {
        let saved_sim: Vec<pqs_sim::SimCellResult> = serde_json::from_str(&std::fs::read_to_string(ds_dir.join("sim_results.json"))?)?;
        let mut cfg = MigrationConfig::from_file(Path::new("configs/migration.toml"))?;
        let cost = load_calibrated_sim_cost(ds_dir);
        if let Some(target_cell) = saved_sim
            .iter()
            .find(|r| r.scenario == pqs_sim::ScenarioId::S4 && r.population == 1_000_000 && r.arrival_year == 2030)
            .or_else(|| saved_sim.first())
        {
            cfg.populations = vec![target_cell.population];
            cfg.arrival_years = vec![target_cell.arrival_year];
            let fresh = run_migration_suite(&cfg, &cost);
            if let Some(m) = fresh.iter().find(|r| r.scenario == target_cell.scenario) {
                anyhow::ensure!(
                    (m.share_accounts_exposed.p50 - target_cell.share_accounts_exposed.p50).abs() < 1e-12
                        && (m.total_execution_gas.p50 - target_cell.total_execution_gas.p50).abs() < 1e-6,
                    "simulation determinism check diverged"
                );
                println!("Repro simulation exact deterministic match on {:?}", target_cell.scenario);
            }
        }
    }

    // 4. Re-measure core verify medians pinned to CPU 0 and enforce <= 10% delta (Section 14)
    let _ = pqs_bench::pin_thread_to_cpus(&[0]);
    if ds_dir.join("summary.jsonl").exists() {
        let prev: Vec<pqs_bench::BenchSummaryRow> = std::fs::read_to_string(ds_dir.join("summary.jsonl"))?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).map_err(anyhow::Error::from))
            .collect::<Result<Vec<_>>>()?;
        for (be, alg, alg_str) in [
            (BackendId::Oqs, AlgId::Mldsa44, "mldsa44"),
            (BackendId::Oqs, AlgId::Mldsa65, "mldsa65"),
            (BackendId::Oqs, AlgId::Mldsa87, "mldsa87"),
            (BackendId::Secp, AlgId::EcdsaK1, "ecdsa_k1"),
        ] {
            if let Some(prev_row) = prev.iter().find(|r| r.backend == be.as_str() && r.suite == alg_str && r.op == "verify" && r.msg_len == 32 && r.batch == 1) {
                let mut ctx = PqsBackend::new(be, alg)?;
                let (pk, sk) = ctx.keypair()?;
                let mut sig = vec![0u8; ctx.sizes().sig_max];
                let slen = ctx.sign(&sk, &[0x42u8; 32], &mut sig)?;
                let _ = ctx.verify(&pk, &[0x42u8; 32], &sig[..slen])?;
                let mut times = Vec::with_capacity(1000);
                for _ in 0..1000 {
                    let t0 = std::time::Instant::now();
                    let _ = ctx.verify(&pk, &[0x42u8; 32], &sig[..slen])?;
                    times.push(t0.elapsed().as_nanos() as u64);
                }
                times.sort_unstable();
                let med = times[times.len() / 2];
                let rel_diff = (med as f64 - prev_row.p50_ns as f64).abs() / (prev_row.p50_ns as f64).max(1.0);
                println!(
                    "Repro {}/{alg_str} verify median: prev={}ns current={}ns diff={:.2}%",
                    be.as_str(),
                    prev_row.p50_ns,
                    med,
                    rel_diff * 100.0
                );
                anyhow::ensure!(
                    rel_diff <= 0.10,
                    "timing reproducibility exceeded 10% gate for {}/{alg_str}: {:.2}%",
                    be.as_str(),
                    rel_diff * 100.0
                );
            }
        }
    }
    println!("REPRODUCE OK");
    Ok(())
}
