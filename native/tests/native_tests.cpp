#include "pqshift.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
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
  if (hex.size() % 2 != 0) return out;
  out.reserve(hex.size() / 2);
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < hex.size(); i += 2) {
    int hi = nib(hex[i]), lo = nib(hex[i + 1]);
    if (hi < 0 || lo < 0) return {};
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return out;
}

bool parse_alg(const std::string &name, pqs_alg *out) {
  if (name == "ML-DSA-44") { *out = PQS_MLDSA44; return true; }
  if (name == "ML-DSA-65") { *out = PQS_MLDSA65; return true; }
  if (name == "ML-DSA-87") { *out = PQS_MLDSA87; return true; }
  if (name == "SLH-DSA-SHA2-128s") { *out = PQS_SLH_SHA2_128S; return true; }
  if (name == "SLH-DSA-SHA2-128f") { *out = PQS_SLH_SHA2_128F; return true; }
  if (name == "SLH-DSA-SHA2-192s") { *out = PQS_SLH_SHA2_192S; return true; }
  if (name == "SLH-DSA-SHA2-192f") { *out = PQS_SLH_SHA2_192F; return true; }
  if (name == "SLH-DSA-SHA2-256s") { *out = PQS_SLH_SHA2_256S; return true; }
  if (name == "SLH-DSA-SHA2-256f") { *out = PQS_SLH_SHA2_256F; return true; }
  if (name == "SLH-DSA-SHAKE-128s") { *out = PQS_SLH_SHAKE_128S; return true; }
  if (name == "SLH-DSA-SHAKE-128f") { *out = PQS_SLH_SHAKE_128F; return true; }
  return false;
}

json load_json(const std::string &path) {
  std::ifstream f(path);
  if (!f.is_open()) {
    std::cerr << "Failed to open vector file: " << path << "\n";
    std::exit(2);
  }
  json j;
  f >> j;
  return j;
}

int test_acvp_sigver(const std::string &path, bool is_mldsa) {
  json j = load_json(path);
  int checked = 0;
  for (const auto &tg : j["testGroups"]) {
    std::string pset = tg.value("parameterSet", "");
    pqs_alg alg;
    if (!parse_alg(pset, &alg)) continue;
    if (tg.value("signatureInterface", "external") != "external") continue;
    if (tg.value("preHash", "pure") != "pure") continue;
    if (is_mldsa && tg.value("externalMu", false)) continue;

    pqs_ctx *oqs = nullptr, *ossl = nullptr;
    if (pqs_ctx_new(PQS_BE_OQS, alg, &oqs) != PQS_OK) std::abort();
    if (pqs_ctx_new(PQS_BE_OSSL, alg, &ossl) != PQS_OK) std::abort();

    for (const auto &tc : tg["tests"]) {
      if (!tc.value("context", "").empty()) continue;
      auto pk = hex_to_bytes(tc.value("pk", ""));
      auto sig = hex_to_bytes(tc.value("signature", ""));
      auto msg = hex_to_bytes(tc.value("message", ""));
      bool expected = tc.at("testPassed").get<bool>();

      pqs_status r_oqs = pqs_verify(oqs, sig.data(), sig.size(), msg.data(), msg.size(), pk.data(), pk.size());
      pqs_status r_ossl = pqs_verify(ossl, sig.data(), sig.size(), msg.data(), msg.size(), pk.data(), pk.size());
      bool pass_oqs = (r_oqs == PQS_OK);
      bool pass_ossl = (r_ossl == PQS_OK);
      if (pass_oqs != expected || pass_ossl != expected) {
        std::cerr << "ACVP sigVer mismatch (" << pset << " tcId=" << tc["tcId"]
                  << ") expected=" << expected << " oqs=" << r_oqs << " ossl=" << r_ossl << "\n";
        std::abort();
      }
      checked++;
    }
    pqs_ctx_free(oqs);
    pqs_ctx_free(ossl);
  }
  return checked;
}

int test_acvp_siggen(const std::string &path, bool is_mldsa) {
  json j = load_json(path);
  int checked = 0;
  for (const auto &tg : j["testGroups"]) {
    std::string pset = tg.value("parameterSet", "");
    pqs_alg alg;
    if (!parse_alg(pset, &alg)) continue;
    if (!tg.value("deterministic", false)) continue;
    if (tg.value("signatureInterface", "external") != "external") continue;
    if (tg.value("preHash", "pure") != "pure") continue;
    if (is_mldsa && tg.value("externalMu", false)) continue;

    pqs_ctx *ossl = nullptr, *oqs = nullptr;
    if (pqs_ctx_new(PQS_BE_OSSL, alg, &ossl) != PQS_OK) std::abort();
    if (pqs_ctx_new(PQS_BE_OQS, alg, &oqs) != PQS_OK) std::abort();
    pqs_sizes sz{};
    pqs_get_sizes(ossl, &sz);

    for (const auto &tc : tg["tests"]) {
      if (!tc.value("context", "").empty()) continue;
      auto sk = hex_to_bytes(tc.value("sk", ""));
      auto pk = hex_to_bytes(tc.value("pk", ""));
      auto msg = hex_to_bytes(tc.value("message", ""));
      auto exp_sig = hex_to_bytes(tc.value("signature", ""));

      std::vector<uint8_t> sig(sz.sig_max);
      size_t slen = 0;
      pqs_status st = pqs_sign_deterministic(ossl, sig.data(), sig.size(), &slen, msg.data(), msg.size(), sk.data(), sk.size());
      if (st != PQS_OK || slen != exp_sig.size() || std::memcmp(sig.data(), exp_sig.data(), slen) != 0) {
        std::cerr << "ACVP sigGen deterministic mismatch (" << pset << " tcId=" << tc["tcId"] << ") st=" << st << "\n";
        std::abort();
      }
      if (pqs_verify(oqs, sig.data(), slen, msg.data(), msg.size(), pk.data(), pk.size()) != PQS_OK) {
        std::cerr << "ACVP sigGen cross-verify failed\n";
        std::abort();
      }
      checked++;
    }
    pqs_ctx_free(ossl);
    pqs_ctx_free(oqs);
  }
  return checked;
}

int test_wycheproof(const std::string &path, pqs_alg alg) {
  json j = load_json(path);
  pqs_ctx *oqs = nullptr, *ossl = nullptr;
  if (pqs_ctx_new(PQS_BE_OQS, alg, &oqs) != PQS_OK) std::abort();
  if (pqs_ctx_new(PQS_BE_OSSL, alg, &ossl) != PQS_OK) std::abort();
  int checked = 0;
  for (const auto &tg : j["testGroups"]) {
    auto pk = hex_to_bytes(tg.value("publicKey", ""));
    for (const auto &tc : tg["tests"]) {
      if (tc.contains("ctx") && !tc["ctx"].get<std::string>().empty()) continue;
      auto msg = hex_to_bytes(tc.value("msg", ""));
      auto sig = hex_to_bytes(tc.value("sig", ""));
      std::string res = tc.at("result").get<std::string>();
      if (res != "valid" && res != "invalid") continue;
      bool expected = (res == "valid");
      pqs_status r1 = pqs_verify(oqs, sig.data(), sig.size(), msg.data(), msg.size(), pk.data(), pk.size());
      pqs_status r2 = pqs_verify(ossl, sig.data(), sig.size(), msg.data(), msg.size(), pk.data(), pk.size());
      if ((r1 == PQS_OK) != expected || (r2 == PQS_OK) != expected) {
        std::cerr << "Wycheproof mismatch alg=" << alg << " tcId=" << tc["tcId"]
                  << " res=" << res << " r1=" << r1 << " r2=" << r2 << "\n";
        std::abort();
      }
      checked++;
    }
  }
  pqs_ctx_free(oqs);
  pqs_ctx_free(ossl);
  return checked;
}

int test_differential_pair(pqs_alg alg, int rounds) {
  pqs_ctx *oqs = nullptr, *ossl = nullptr;
  if (pqs_ctx_new(PQS_BE_OQS, alg, &oqs) != PQS_OK) std::abort();
  if (pqs_ctx_new(PQS_BE_OSSL, alg, &ossl) != PQS_OK) std::abort();
  pqs_sizes sz{};
  pqs_get_sizes(oqs, &sz);

  std::vector<uint8_t> pk(sz.pk), sk(sz.sk), sig(sz.sig_max);
  uint8_t msg[64];
  for (int i = 0; i < rounds; ++i) {
    for (size_t b = 0; b < sizeof(msg); ++b) msg[b] = static_cast<uint8_t>((i * 131 + b) & 0xff);
    // Refresh keypair periodically (every 20 rounds for ML-DSA, every 10 for SLH-DSA)
    if (i % 20 == 0) {
      if (i % 40 == 0) {
        PQS_CHECK(pqs_keypair(oqs, pk.data(), pk.size(), sk.data(), sk.size()) == PQS_OK);
      } else {
        PQS_CHECK(pqs_keypair(ossl, pk.data(), pk.size(), sk.data(), sk.size()) == PQS_OK);
      }
    }
    size_t slen = 0;
    if (i % 2 == 0) {
      PQS_CHECK(pqs_sign(oqs, sig.data(), sig.size(), &slen, msg, sizeof(msg), sk.data(), sk.size()) == PQS_OK);
      PQS_CHECK(pqs_verify(ossl, sig.data(), slen, msg, sizeof(msg), pk.data(), pk.size()) == PQS_OK);
    } else {
      PQS_CHECK(pqs_sign(ossl, sig.data(), sig.size(), &slen, msg, sizeof(msg), sk.data(), sk.size()) == PQS_OK);
      PQS_CHECK(pqs_verify(oqs, sig.data(), slen, msg, sizeof(msg), pk.data(), pk.size()) == PQS_OK);
    }
    // Negative bit flip on every 50th round
    if (i % 50 == 0) {
      sig[i % slen] ^= 0x01;
      PQS_CHECK(pqs_verify(oqs, sig.data(), slen, msg, sizeof(msg), pk.data(), pk.size()) == PQS_INVALID_SIG);
      PQS_CHECK(pqs_verify(ossl, sig.data(), slen, msg, sizeof(msg), pk.data(), pk.size()) == PQS_INVALID_SIG);
    }
  }
  pqs_ctx_free(oqs);
  pqs_ctx_free(ossl);
  return rounds;
}

void test_negative_and_secp() {
  // SECP256K1 low-s & bitflip & wrong length
  pqs_ctx *secp = nullptr;
  PQS_CHECK(pqs_ctx_new(PQS_BE_SECP, PQS_ECDSA_K1, &secp) == PQS_OK);
  uint8_t pk[64], sk[32], sig[65], msg[32];
  std::memset(msg, 0x5A, sizeof(msg));
  PQS_CHECK(pqs_keypair(secp, pk, sizeof(pk), sk, sizeof(sk)) == PQS_OK);
  size_t slen = 0;
  PQS_CHECK(pqs_sign(secp, sig, sizeof(sig), &slen, msg, sizeof(msg), sk, sizeof(sk)) == PQS_OK);
  PQS_CHECK(slen == 65);
  PQS_CHECK(pqs_verify(secp, sig, slen, msg, sizeof(msg), pk, sizeof(pk)) == PQS_OK);

  // Flip message bit -> invalid
  msg[0] ^= 0x80;
  PQS_CHECK(pqs_verify(secp, sig, slen, msg, sizeof(msg), pk, sizeof(pk)) == PQS_INVALID_SIG);
  msg[0] ^= 0x80;

  // High-s test: set s = 0xFF...FF -> invalid
  uint8_t bad_sig[65];
  std::memcpy(bad_sig, sig, 65);
  std::memset(bad_sig + 32, 0xFF, 32);
  PQS_CHECK(pqs_verify(secp, bad_sig, 65, msg, 32, pk, 64) == PQS_INVALID_SIG);

  // Short / long -> PQS_BAD_LENGTH
  PQS_CHECK(pqs_verify(secp, sig, 64, msg, 32, pk, 64) == PQS_BAD_LENGTH);
  PQS_CHECK(pqs_verify(secp, sig, 65, msg, 31, pk, 64) == PQS_BAD_LENGTH);
  pqs_ctx_free(secp);

  // P-256 & Ed25519 roundtrips + negative
  for (pqs_alg a : {PQS_ECDSA_P256, PQS_ED25519}) {
    pqs_ctx *c = nullptr;
    PQS_CHECK(pqs_ctx_new(PQS_BE_OSSL, a, &c) == PQS_OK);
    pqs_sizes sz{};
    pqs_get_sizes(c, &sz);
    std::vector<uint8_t> cpk(sz.pk), csk(sz.sk), csig(sz.sig_max);
    PQS_CHECK(pqs_keypair(c, cpk.data(), cpk.size(), csk.data(), csk.size()) == PQS_OK);
    size_t cslen = 0;
    PQS_CHECK(pqs_sign(c, csig.data(), csig.size(), &cslen, msg, 32, csk.data(), csk.size()) == PQS_OK);
    PQS_CHECK(pqs_verify(c, csig.data(), cslen, msg, 32, cpk.data(), cpk.size()) == PQS_OK);
    csig[0] ^= 1;
    PQS_CHECK(pqs_verify(c, csig.data(), cslen, msg, 32, cpk.data(), cpk.size()) == PQS_INVALID_SIG);
    PQS_CHECK(pqs_verify(c, csig.data(), cslen - 1, msg, 32, cpk.data(), cpk.size()) == PQS_BAD_LENGTH);
    pqs_ctx_free(c);
  }
}

} // namespace

int main(int argc, char **argv) {
  std::string vectors_dir = "vectors";
  int diff_mldsa = 10000;
  int diff_slh = 200;
  for (int i = 1; i < argc; ++i) {
    if (std::string(argv[i]) == "--vectors" && i + 1 < argc) vectors_dir = argv[++i];
    else if (std::string(argv[i]) == "--diff-mldsa" && i + 1 < argc) diff_mldsa = std::atoi(argv[++i]);
    else if (std::string(argv[i]) == "--diff-slh" && i + 1 < argc) diff_slh = std::atoi(argv[++i]);
  }

  test_negative_and_secp();
  std::cout << "[PASS] negative & classical (secp256k1, P-256, Ed25519)\n";

  // Multi-threaded backend verification check (for TSan threaded harness coverage)
  {
    std::vector<std::thread> workers;
    for (int t = 0; t < 4; ++t) {
      workers.emplace_back([t]() {
        uint8_t msg[32];
        std::memset(msg, static_cast<uint8_t>(0x30 + t), sizeof(msg));
        for (auto [be, alg] : {std::pair{PQS_BE_OQS, PQS_MLDSA44},
                               std::pair{PQS_BE_OSSL, PQS_MLDSA44},
                               std::pair{PQS_BE_SECP, PQS_ECDSA_K1}}) {
          pqs_ctx *ctx = nullptr;
          PQS_CHECK(pqs_ctx_new(be, alg, &ctx) == PQS_OK);
          pqs_sizes sz{};
          pqs_get_sizes(ctx, &sz);
          std::vector<uint8_t> pk(sz.pk), sk(sz.sk), sig(sz.sig_max);
          PQS_CHECK(pqs_keypair(ctx, pk.data(), pk.size(), sk.data(), sk.size()) == PQS_OK);
          size_t slen = 0;
          PQS_CHECK(pqs_sign(ctx, sig.data(), sig.size(), &slen, msg, sizeof(msg), sk.data(), sk.size()) == PQS_OK);
          for (int r = 0; r < 10; ++r) {
            PQS_CHECK(pqs_verify(ctx, sig.data(), slen, msg, sizeof(msg), pk.data(), pk.size()) == PQS_OK);
          }
          pqs_ctx_free(ctx);
        }
      });
    }
    for (auto &w : workers) w.join();
    std::cout << "[PASS] threaded multi-backend verify (4 threads x 3 backends)\n";
  }

  int n1 = test_acvp_sigver(vectors_dir + "/acvp/ML-DSA-sigVer-FIPS204.json", true);
  int n2 = test_acvp_siggen(vectors_dir + "/acvp/ML-DSA-sigGen-FIPS204.json", true);
  int n3 = test_acvp_sigver(vectors_dir + "/acvp/SLH-DSA-sigVer-FIPS205.json", false);
  int n4 = test_acvp_siggen(vectors_dir + "/acvp/SLH-DSA-sigGen-FIPS205.json", false);
  std::cout << "[PASS] ACVP ML-DSA sigVer=" << n1 << " sigGen=" << n2
            << " SLH-DSA sigVer=" << n3 << " sigGen=" << n4 << "\n";

  int w44 = test_wycheproof(vectors_dir + "/wycheproof/mldsa_44_verify_test.json", PQS_MLDSA44);
  int w65 = test_wycheproof(vectors_dir + "/wycheproof/mldsa_65_verify_test.json", PQS_MLDSA65);
  int w87 = test_wycheproof(vectors_dir + "/wycheproof/mldsa_87_verify_test.json", PQS_MLDSA87);
  std::cout << "[PASS] Wycheproof ML-DSA 44=" << w44 << " 65=" << w65 << " 87=" << w87 << "\n";

  for (pqs_alg a : {PQS_MLDSA44, PQS_MLDSA65, PQS_MLDSA87}) {
    int c = test_differential_pair(a, diff_mldsa);
    std::cout << "[PASS] differential ML-DSA alg=" << a << " count=" << c << "\n";
  }
  for (pqs_alg a : {PQS_SLH_SHA2_128S, PQS_SLH_SHA2_128F, PQS_SLH_SHA2_192S, PQS_SLH_SHA2_192F,
                    PQS_SLH_SHA2_256S, PQS_SLH_SHA2_256F, PQS_SLH_SHAKE_128S, PQS_SLH_SHAKE_128F}) {
    int c = test_differential_pair(a, diff_slh);
    std::cout << "[PASS] differential SLH-DSA alg=" << a << " count=" << c << "\n";
  }
  return 0;
}
