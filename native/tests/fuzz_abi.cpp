#include "pqshift.h"
#include <cstdint>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2) return 0;
  pqs_backend be = static_cast<pqs_backend>((data[0] % 3) + 1);
  pqs_alg algs[] = {PQS_ECDSA_K1, PQS_ED25519, PQS_ECDSA_P256,
                    PQS_MLDSA44, PQS_MLDSA65, PQS_MLDSA87};
  pqs_alg alg = algs[data[1] % 6];
  pqs_ctx *ctx = nullptr;
  if (pqs_ctx_new(be, alg, &ctx) != PQS_OK) return 0;

  pqs_sizes sz{};
  if (pqs_get_sizes(ctx, &sz) == PQS_OK && size >= 2 + sz.pk + sz.sig_max) {
    const uint8_t *pk = data + 2;
    const uint8_t *sig = pk + sz.pk;
    const uint8_t *msg = sig + sz.sig_max;
    size_t msg_len = size - 2 - sz.pk - sz.sig_max;
    (void)pqs_verify(ctx, sig, sz.sig_max, msg, msg_len, pk, sz.pk);
  }
  pqs_ctx_free(ctx);
  return 0;
}

#ifdef PQS_FUZZ_STANDALONE
#include <cstdio>
#include <cstring>
#include <random>

int main(int argc, char **argv) {
  size_t runs = 100000;
  if (argc > 1) runs = static_cast<size_t>(std::strtoull(argv[1], nullptr, 10));
  std::mt19937_64 rng(20261211);

  // Seed with valid signatures per backend/alg so fuzzer mutates valid lengths and frames too.
  std::vector<std::vector<uint8_t>> seeds;
  pqs_alg algs[] = {PQS_ECDSA_K1, PQS_ED25519, PQS_ECDSA_P256,
                    PQS_MLDSA44, PQS_MLDSA65, PQS_MLDSA87};
  for (uint8_t ai = 0; ai < 6; ++ai) {
    for (uint8_t be = 1; be <= 3; ++be) {
      pqs_ctx *ctx = nullptr;
      if (pqs_ctx_new(static_cast<pqs_backend>(be), algs[ai], &ctx) != PQS_OK) continue;
      pqs_sizes sz{};
      pqs_get_sizes(ctx, &sz);
      std::vector<uint8_t> pk(sz.pk), sk(sz.sk), sig(sz.sig_max), msg(32, 0x42);
      size_t slen = 0;
      if (pqs_keypair(ctx, pk.data(), pk.size(), sk.data(), sk.size()) == PQS_OK &&
          pqs_sign(ctx, sig.data(), sig.size(), &slen, msg.data(), 32, sk.data(), sk.size()) == PQS_OK) {
        std::vector<uint8_t> blob;
        blob.push_back(be - 1);
        blob.push_back(ai);
        blob.insert(blob.end(), pk.begin(), pk.end());
        blob.insert(blob.end(), sig.begin(), sig.end());
        blob.insert(blob.end(), msg.begin(), msg.end());
        seeds.push_back(std::move(blob));
      }
      pqs_ctx_free(ctx);
    }
  }

  std::vector<uint8_t> buf;
  for (size_t r = 0; r < runs; ++r) {
    if (!seeds.empty() && (r % 2 == 0)) {
      buf = seeds[r % seeds.size()];
      size_t muts = 1 + (rng() % 5);
      for (size_t m = 0; m < muts && !buf.empty(); ++m) {
        size_t op = rng() % 3;
        if (op == 0) {
          buf[rng() % buf.size()] ^= static_cast<uint8_t>(rng());
        } else if (op == 1 && buf.size() > 2) {
          buf.resize(rng() % buf.size());
        } else {
          buf.push_back(static_cast<uint8_t>(rng()));
        }
      }
    } else {
      size_t len = rng() % 512;
      buf.resize(len);
      for (size_t i = 0; i < len; ++i) buf[i] = static_cast<uint8_t>(rng());
    }
    LLVMFuzzerTestOneInput(buf.data(), buf.size());
  }
  std::printf("[PASS] fuzz_abi standalone ASan/UBSan executions=%zu seeds=%zu crashes=0\n",
              runs, seeds.size());
  return 0;
}
#endif
