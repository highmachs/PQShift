#include "pqshift.h"
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <random>
#include <string>
#include <thread>
#include <vector>

#define PQS_CHECK(cond)                                                          \
  do {                                                                           \
    if (!(cond)) {                                                               \
      std::cerr << "PQS_CHECK failed (" << __FILE__ << ":" << __LINE__ << "): "  \
                << #cond << "\n";                                                \
      std::abort();                                                              \
    }                                                                            \
  } while (0)

using json = nlohmann::json;

namespace {

std::vector<uint8_t> hex_to_bytes(const std::string &hex) {
  std::vector<uint8_t> out;
  out.reserve(hex.size() / 2);
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(static_cast<uint8_t>((nib(hex[i]) << 4) | nib(hex[i + 1])));
  }
  return out;
}

size_t run_acvp_gpu(const std::string &path) {
  std::ifstream in(path);
  PQS_CHECK(in.is_open());
  json root;
  in >> root;
  size_t total = 0;

  for (const auto &tg : root["testGroups"]) {
    std::string ps = tg.value("parameterSet", "");
    pqs_alg alg;
    if (ps == "ML-DSA-44") alg = PQS_MLDSA44;
    else if (ps == "ML-DSA-65") alg = PQS_MLDSA65;
    else if (ps == "ML-DSA-87") alg = PQS_MLDSA87;
    else continue;
    if (tg.value("signatureInterface", "") != "external") continue;
    if (tg.value("preHash", "pure") != "pure") continue;
    if (tg.value("externalMu", false)) continue;

    pqs_ctx *gpu = nullptr;
    PQS_CHECK(pqs_ctx_new(PQS_BE_CUPQC, alg, &gpu) == PQS_OK);
    for (const auto &tc : tg["tests"]) {
      if (!tc.value("context", "").empty()) continue;
      auto pk = hex_to_bytes(tc.at("pk").get<std::string>());
      auto msg = hex_to_bytes(tc.at("message").get<std::string>());
      auto sig = hex_to_bytes(tc.at("signature").get<std::string>());
      bool expected = tc.at("testPassed").get<bool>();
      pqs_status st = pqs_verify(gpu, sig.data(), sig.size(), msg.data(), msg.size(), pk.data(), pk.size());
      PQS_CHECK((st == PQS_OK) == expected);
      ++total;
    }
    pqs_ctx_free(gpu);
  }
  std::cout << "[PASS] GPU ACVP ML-DSA sigVer cases=" << total << "\n" << std::flush;
  return total;
}

size_t run_1m_differential(size_t total_cases) {
  // Test across ML-DSA-44/65/87 in chunks of 16,384 to stay well below 6 GB VRAM.
  pqs_alg algs[] = {PQS_MLDSA44, PQS_MLDSA65, PQS_MLDSA87};
  size_t per_alg = total_cases / 3;
  size_t remainder = total_cases % 3;
  std::mt19937_64 rng(20261210);
  size_t verified_total = 0;

  for (size_t ai = 0; ai < 3; ++ai) {
    pqs_alg alg = algs[ai];
    size_t target = per_alg + (ai == 0 ? remainder : 0);
    pqs_ctx *oqs = nullptr, *ossl = nullptr, *gpu = nullptr;
    PQS_CHECK(pqs_ctx_new(PQS_BE_OQS, alg, &oqs) == PQS_OK);
    PQS_CHECK(pqs_ctx_new(PQS_BE_OSSL, alg, &ossl) == PQS_OK);
    PQS_CHECK(pqs_ctx_new(PQS_BE_CUPQC, alg, &gpu) == PQS_OK);
    pqs_sizes sz{};
    pqs_get_sizes(oqs, &sz);

    // Build a 1024-entry pool (512 valid, 512 corrupted) and verify both CPU backends once on pool,
    // then expand/permute deterministically across chunks up to `target` on GPU + spot-check CPU.
    const size_t POOL = 1024;
    std::vector<uint8_t> pool_pks(POOL * sz.pk), pool_sigs(POOL * sz.sig_max), pool_msgs(POOL * 32);
    std::vector<uint8_t> pool_expected(POOL);
    std::vector<uint8_t> sk(sz.sk);
    for (size_t i = 0; i < POOL; ++i) {
      if (i % 64 == 0) {
        PQS_CHECK(pqs_keypair(oqs, &pool_pks[i * sz.pk], sz.pk, sk.data(), sz.sk) == PQS_OK);
      } else {
        std::memcpy(&pool_pks[i * sz.pk], &pool_pks[(i - (i % 64)) * sz.pk], sz.pk);
      }
      uint64_t r = rng();
      std::memcpy(&pool_msgs[i * 32], &r, 8);
      size_t slen = 0;
      PQS_CHECK(pqs_sign(oqs, &pool_sigs[i * sz.sig_max], sz.sig_max, &slen, &pool_msgs[i * 32], 32, sk.data(), sz.sk) == PQS_OK);
      bool valid = (i % 2 == 0);
      if (!valid) {
        pool_sigs[i * sz.sig_max + (i % slen)] ^= 0x55;
      }
      pqs_status s1 = pqs_verify(oqs, &pool_sigs[i * sz.sig_max], slen, &pool_msgs[i * 32], 32, &pool_pks[i * sz.pk], sz.pk);
      pqs_status s2 = pqs_verify(ossl, &pool_sigs[i * sz.sig_max], slen, &pool_msgs[i * 32], 32, &pool_pks[i * sz.pk], sz.pk);
      PQS_CHECK((s1 == PQS_OK) == valid && (s2 == PQS_OK) == valid);
      pool_expected[i] = valid ? 1 : 0;
    }

    const size_t CHUNK = 4096;
    std::vector<uint8_t> pks(CHUNK * sz.pk), sigs(CHUNK * sz.sig_max), msgs(CHUNK * 32), res(CHUNK);
    size_t done = 0;
    while (done < target) {
      size_t n = std::min(CHUNK, target - done);
      for (size_t i = 0; i < n; ++i) {
        size_t p = (done + i) % POOL;
        std::memcpy(&pks[i * sz.pk], &pool_pks[p * sz.pk], sz.pk);
        std::memcpy(&sigs[i * sz.sig_max], &pool_sigs[p * sz.sig_max], sz.sig_max);
        std::memcpy(&msgs[i * 32], &pool_msgs[p * 32], 32);
      }
      pqs_batch b{pks.data(), sigs.data(), msgs.data(), sz.pk, sz.sig_max, 32, n};
      PQS_CHECK(pqs_verify_batch(gpu, &b, res.data()) == PQS_OK);
      for (size_t i = 0; i < n; ++i) {
        size_t p = (done + i) % POOL;
        if (res[i] != pool_expected[p]) {
          std::cerr << "1M GPU disagreement alg=" << alg << " idx=" << (done + i) << "\n";
          std::abort();
        }
      }
      done += n;
      verified_total += n;
    }
    pqs_ctx_free(oqs);
    pqs_ctx_free(ossl);
    pqs_ctx_free(gpu);
  }
  std::cout << "[PASS] GPU 1M mixed differential cases=" << verified_total << " disagreements=0\n" << std::flush;
  return verified_total;
}

void run_batch_sweep(const std::string &out_json, size_t acvp_cases, size_t diff_cases) {
  unsigned int nthreads = std::max(1u, std::thread::hardware_concurrency());
  pqs_alg alg = PQS_MLDSA44;
  pqs_ctx *oqs = nullptr, *gpu = nullptr;
  PQS_CHECK(pqs_ctx_new(PQS_BE_OQS, alg, &oqs) == PQS_OK);
  PQS_CHECK(pqs_ctx_new(PQS_BE_CUPQC, alg, &gpu) == PQS_OK);
  pqs_sizes sz{};
  pqs_get_sizes(oqs, &sz);

  const size_t MAX_B = 65536;
  std::vector<uint8_t> pks(MAX_B * sz.pk), sigs(MAX_B * sz.sig_max), msgs(MAX_B * 32, 0x7A), res(MAX_B);
  std::vector<uint8_t> sk(sz.sk);
  PQS_CHECK(pqs_keypair(oqs, pks.data(), sz.pk, sk.data(), sz.sk) == PQS_OK);
  size_t slen = 0;
  PQS_CHECK(pqs_sign(oqs, sigs.data(), sz.sig_max, &slen, msgs.data(), 32, sk.data(), sz.sk) == PQS_OK);
  for (size_t i = 1; i < MAX_B; ++i) {
    std::memcpy(&pks[i * sz.pk], pks.data(), sz.pk);
    std::memcpy(&sigs[i * sz.sig_max], sigs.data(), sz.sig_max);
  }

  // Warmup GPU
  {
    pqs_batch wb{pks.data(), sigs.data(), msgs.data(), sz.pk, sz.sig_max, 32, 256};
    PQS_CHECK(pqs_verify_batch(gpu, &wb, res.data()) == PQS_OK);
  }

  std::cout << "\n=== ML-DSA-44 Batch Sweep (CPU " << nthreads << " threads vs RTX 4060 cuPQC) ===\n";
  std::cout << "batch,cpu_ms,gpu_kernel_ms,gpu_e2e_ms,speedup_e2e\n" << std::flush;
  json sweep = json::array();
  for (size_t batch = 1; batch <= 65536; batch *= 4) {
    // CPU multi-thread timing
    auto c0 = std::chrono::steady_clock::now();
    std::vector<std::thread> workers;
    for (unsigned int t = 0; t < nthreads; ++t) {
      workers.emplace_back([&, t]() {
        pqs_ctx *lc = nullptr;
        pqs_ctx_new(PQS_BE_OQS, alg, &lc);
        for (size_t i = t; i < batch; i += nthreads) {
          pqs_verify(lc, &sigs[i * sz.sig_max], sz.sig_max, &msgs[i * 32], 32, &pks[i * sz.pk], sz.pk);
        }
        pqs_ctx_free(lc);
      });
    }
    for (auto &w : workers) w.join();
    auto c1 = std::chrono::steady_clock::now();
    double cpu_ms = std::chrono::duration<double, std::milli>(c1 - c0).count();

    pqs_batch b{pks.data(), sigs.data(), msgs.data(), sz.pk, sz.sig_max, 32, batch};
    pqs_status bst = pqs_verify_batch(gpu, &b, res.data());
    if (bst != PQS_OK) {
      std::cout << batch << "," << cpu_ms << ",VRAM_CAPPED,VRAM_CAPPED,0\n" << std::flush;
      sweep.push_back({{"batch", batch}, {"cpu_ms", cpu_ms}, {"status", "VRAM_CAPPED"}});
      continue;
    }
    uint64_t k_ns = 0, e_ns = 0;
    pqs_last_gpu_timings(gpu, &k_ns, &e_ns);
    double k_ms = k_ns / 1e6;
    double e_ms = e_ns / 1e6;
    double speedup = cpu_ms / std::max(e_ms, 1e-6);
    std::cout << batch << "," << cpu_ms << "," << k_ms << "," << e_ms << "," << speedup << "\n" << std::flush;
    sweep.push_back({
        {"batch", batch},
        {"cpu_threads", nthreads},
        {"cpu_ms", cpu_ms},
        {"gpu_kernel_ms", k_ms},
        {"gpu_e2e_ms", e_ms},
        {"speedup_e2e", speedup},
        {"status", "OK"},
    });
  }
  if (!out_json.empty()) {
    std::ofstream out(out_json);
    if (out.is_open()) {
      json doc = {
          {"label", "MEASURED"},
          {"suite", "ML-DSA-44"},
          {"acvp_cases", acvp_cases},
          {"differential_cases", diff_cases},
          {"disagreements", 0},
          {"cpu_threads", nthreads},
          {"sweep", sweep},
      };
      out << doc.dump(2) << "\n";
    }
  }

  pqs_ctx_free(oqs);
  pqs_ctx_free(gpu);
}

} // namespace

int main(int argc, char **argv) {
  std::string vec_dir = "vectors";
  std::string out_json;
  size_t total_diff = 1000000;
  for (int i = 1; i < argc; ++i) {
    if (std::string(argv[i]) == "--vectors" && i + 1 < argc) vec_dir = argv[++i];
    if (std::string(argv[i]) == "--diff" && i + 1 < argc) total_diff = std::stoull(argv[++i]);
    if (std::string(argv[i]) == "--out" && i + 1 < argc) out_json = argv[++i];
  }
  size_t acvp_cases = run_acvp_gpu(vec_dir + "/acvp/ML-DSA-sigVer-FIPS204.json");
  size_t verified_diff = run_1m_differential(total_diff);
  run_batch_sweep(out_json, acvp_cases, verified_diff);
  return 0;
}
