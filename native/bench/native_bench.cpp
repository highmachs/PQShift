#include "pqshift.h"
#include <benchmark/benchmark.h>
#include <cstring>
#include <vector>

static void BM_Verify(benchmark::State &state, pqs_backend be, pqs_alg alg) {
  pqs_ctx *ctx = nullptr;
  if (pqs_ctx_new(be, alg, &ctx) != PQS_OK) {
    state.SkipWithError("unsupported");
    return;
  }
  pqs_sizes sz{};
  pqs_get_sizes(ctx, &sz);
  std::vector<uint8_t> pk(sz.pk), sk(sz.sk), sig(sz.sig_max);
  uint8_t msg[32] = {0x42};
  pqs_keypair(ctx, pk.data(), sz.pk, sk.data(), sz.sk);
  size_t slen = 0;
  pqs_sign(ctx, sig.data(), sz.sig_max, &slen, msg, sizeof(msg), sk.data(), sz.sk);

  for (auto _ : state) {
    pqs_status st = pqs_verify(ctx, sig.data(), slen, msg, sizeof(msg), pk.data(), sz.pk);
    benchmark::DoNotOptimize(st);
  }
  pqs_ctx_free(ctx);
}

BENCHMARK_CAPTURE(BM_Verify, oqs_mldsa44, PQS_BE_OQS, PQS_MLDSA44);
BENCHMARK_CAPTURE(BM_Verify, ossl_mldsa44, PQS_BE_OSSL, PQS_MLDSA44);
BENCHMARK_CAPTURE(BM_Verify, oqs_mldsa65, PQS_BE_OQS, PQS_MLDSA65);
BENCHMARK_CAPTURE(BM_Verify, ossl_mldsa65, PQS_BE_OSSL, PQS_MLDSA65);
BENCHMARK_CAPTURE(BM_Verify, oqs_mldsa87, PQS_BE_OQS, PQS_MLDSA87);
BENCHMARK_CAPTURE(BM_Verify, ossl_mldsa87, PQS_BE_OSSL, PQS_MLDSA87);
BENCHMARK_CAPTURE(BM_Verify, secp_k1, PQS_BE_SECP, PQS_ECDSA_K1);
BENCHMARK_CAPTURE(BM_Verify, ossl_ed25519, PQS_BE_OSSL, PQS_ED25519);

BENCHMARK_MAIN();
