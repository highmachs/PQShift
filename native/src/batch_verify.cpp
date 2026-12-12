#include "pqshift.h"
#include <cstring>
#include <new>
#include <time.h>

// Internal backend adapter forward declarations
struct pqs_oqs_ctx;
struct pqs_ossl_ctx;
struct pqs_secp_ctx;
struct pqs_cupqc_ctx;

pqs_status pqs_oqs_new(pqs_alg alg, pqs_oqs_ctx **out) noexcept;
void pqs_oqs_free(pqs_oqs_ctx *) noexcept;
pqs_status pqs_oqs_sizes(const pqs_oqs_ctx *, pqs_sizes *out) noexcept;
pqs_status pqs_oqs_keypair(pqs_oqs_ctx *, uint8_t *pk, size_t pk_cap,
                           uint8_t *sk, size_t sk_cap) noexcept;
pqs_status pqs_oqs_sign(pqs_oqs_ctx *, uint8_t *sig, size_t sig_cap,
                        size_t *sig_len, const uint8_t *msg, size_t msg_len,
                        const uint8_t *sk, size_t sk_len) noexcept;
pqs_status pqs_oqs_verify(pqs_oqs_ctx *, const uint8_t *sig, size_t sig_len,
                          const uint8_t *msg, size_t msg_len, const uint8_t *pk,
                          size_t pk_len) noexcept;
const char *pqs_oqs_version_str() noexcept;

pqs_status pqs_ossl_new(pqs_alg alg, pqs_ossl_ctx **out) noexcept;
void pqs_ossl_free(pqs_ossl_ctx *) noexcept;
pqs_status pqs_ossl_sizes(const pqs_ossl_ctx *, pqs_sizes *out) noexcept;
pqs_status pqs_ossl_keypair(pqs_ossl_ctx *, uint8_t *pk, size_t pk_cap,
                            uint8_t *sk, size_t sk_cap) noexcept;
pqs_status pqs_ossl_sign(pqs_ossl_ctx *, uint8_t *sig, size_t sig_cap,
                         size_t *sig_len, const uint8_t *msg, size_t msg_len,
                         const uint8_t *sk, size_t sk_len,
                         bool deterministic) noexcept;
pqs_status pqs_ossl_verify(pqs_ossl_ctx *, const uint8_t *sig, size_t sig_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *pk, size_t pk_len) noexcept;
const char *pqs_ossl_version_str() noexcept;

pqs_status pqs_secp_new(pqs_alg alg, pqs_secp_ctx **out) noexcept;
void pqs_secp_free(pqs_secp_ctx *) noexcept;
pqs_status pqs_secp_keypair(pqs_secp_ctx *, uint8_t *pk, size_t pk_cap,
                            uint8_t *sk, size_t sk_cap) noexcept;
pqs_status pqs_secp_sign(pqs_secp_ctx *, uint8_t *sig, size_t sig_cap,
                         size_t *sig_len, const uint8_t *msg, size_t msg_len,
                         const uint8_t *sk, size_t sk_len) noexcept;
pqs_status pqs_secp_verify(pqs_secp_ctx *, const uint8_t *sig, size_t sig_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *pk, size_t pk_len) noexcept;

#ifdef PQSHIFT_ENABLE_GPU
pqs_status pqs_cupqc_new(pqs_alg alg, pqs_cupqc_ctx **out) noexcept;
void pqs_cupqc_free(pqs_cupqc_ctx *) noexcept;
pqs_status pqs_cupqc_sizes(const pqs_cupqc_ctx *, pqs_sizes *out) noexcept;
pqs_status pqs_cupqc_verify(pqs_cupqc_ctx *, const uint8_t *sig, size_t sig_len,
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t *pk, size_t pk_len) noexcept;
pqs_status pqs_cupqc_verify_batch(pqs_cupqc_ctx *, const pqs_batch *b,
                                  uint8_t *results) noexcept;
void pqs_cupqc_last_timings(const pqs_cupqc_ctx *, uint64_t *kernel_ns,
                            uint64_t *e2e_ns) noexcept;
const char *pqs_cupqc_version_str() noexcept;
#endif

struct pqs_ctx {
  pqs_backend backend;
  pqs_alg alg;
  pqs_oqs_ctx *oqs = nullptr;
  pqs_ossl_ctx *ossl = nullptr;
  pqs_secp_ctx *secp = nullptr;
  pqs_cupqc_ctx *cupqc = nullptr;
};

extern "C" {

pqs_status pqs_ctx_new(pqs_backend backend, pqs_alg alg, pqs_ctx **out) {
  if (!out) return PQS_BAD_LENGTH;
  *out = nullptr;
  try {
    auto *ctx = new (std::nothrow) pqs_ctx{backend, alg};
    if (!ctx) return PQS_BACKEND;
    pqs_status st = PQS_UNSUPPORTED;
    switch (backend) {
    case PQS_BE_OQS:
      st = pqs_oqs_new(alg, &ctx->oqs);
      break;
    case PQS_BE_OSSL:
      st = pqs_ossl_new(alg, &ctx->ossl);
      break;
    case PQS_BE_SECP:
      st = pqs_secp_new(alg, &ctx->secp);
      break;
    case PQS_BE_CUPQC:
#ifdef PQSHIFT_ENABLE_GPU
      st = pqs_cupqc_new(alg, &ctx->cupqc);
#else
      st = PQS_UNSUPPORTED;
#endif
      break;
    default:
      st = PQS_UNSUPPORTED;
      break;
    }
    if (st != PQS_OK) {
      delete ctx;
      return st;
    }
    *out = ctx;
    return PQS_OK;
  } catch (...) {
    return PQS_BACKEND;
  }
}

void pqs_ctx_free(pqs_ctx *ctx) {
  if (!ctx) return;
  try {
    pqs_oqs_free(ctx->oqs);
    pqs_ossl_free(ctx->ossl);
    pqs_secp_free(ctx->secp);
#ifdef PQSHIFT_ENABLE_GPU
    pqs_cupqc_free(ctx->cupqc);
#endif
    delete ctx;
  } catch (...) {
  }
}

pqs_status pqs_get_sizes(const pqs_ctx *ctx, pqs_sizes *out) {
  if (!ctx || !out) return PQS_BAD_LENGTH;
  try {
    switch (ctx->backend) {
    case PQS_BE_OQS:
      return pqs_oqs_sizes(ctx->oqs, out);
    case PQS_BE_OSSL:
      return pqs_ossl_sizes(ctx->ossl, out);
    case PQS_BE_SECP:
      *out = pqs_sizes{64, 32, 65};
      return PQS_OK;
    case PQS_BE_CUPQC:
#ifdef PQSHIFT_ENABLE_GPU
      return pqs_cupqc_sizes(ctx->cupqc, out);
#else
      return PQS_UNSUPPORTED;
#endif
    default:
      return PQS_UNSUPPORTED;
    }
  } catch (...) {
    return PQS_BACKEND;
  }
}

pqs_status pqs_keypair(pqs_ctx *ctx, uint8_t *pk, size_t pk_cap, uint8_t *sk,
                       size_t sk_cap) {
  if (!ctx) return PQS_BAD_LENGTH;
  try {
    switch (ctx->backend) {
    case PQS_BE_OQS:
      return pqs_oqs_keypair(ctx->oqs, pk, pk_cap, sk, sk_cap);
    case PQS_BE_OSSL:
      return pqs_ossl_keypair(ctx->ossl, pk, pk_cap, sk, sk_cap);
    case PQS_BE_SECP:
      return pqs_secp_keypair(ctx->secp, pk, pk_cap, sk, sk_cap);
    default:
      return PQS_UNSUPPORTED;
    }
  } catch (...) {
    return PQS_BACKEND;
  }
}

pqs_status pqs_sign(pqs_ctx *ctx, uint8_t *sig, size_t sig_cap, size_t *sig_len,
                    const uint8_t *msg, size_t msg_len, const uint8_t *sk,
                    size_t sk_len) {
  if (!ctx) return PQS_BAD_LENGTH;
  try {
    switch (ctx->backend) {
    case PQS_BE_OQS:
      return pqs_oqs_sign(ctx->oqs, sig, sig_cap, sig_len, msg, msg_len, sk,
                          sk_len);
    case PQS_BE_OSSL:
      return pqs_ossl_sign(ctx->ossl, sig, sig_cap, sig_len, msg, msg_len, sk,
                           sk_len, false);
    case PQS_BE_SECP:
      return pqs_secp_sign(ctx->secp, sig, sig_cap, sig_len, msg, msg_len, sk,
                           sk_len);
    default:
      return PQS_UNSUPPORTED;
    }
  } catch (...) {
    return PQS_BACKEND;
  }
}

pqs_status pqs_sign_deterministic(pqs_ctx *ctx, uint8_t *sig, size_t sig_cap,
                                  size_t *sig_len, const uint8_t *msg,
                                  size_t msg_len, const uint8_t *sk,
                                  size_t sk_len) {
  if (!ctx) return PQS_BAD_LENGTH;
  try {
    switch (ctx->backend) {
    case PQS_BE_OSSL:
      return pqs_ossl_sign(ctx->ossl, sig, sig_cap, sig_len, msg, msg_len, sk,
                           sk_len, true);
    case PQS_BE_SECP:
      return pqs_secp_sign(ctx->secp, sig, sig_cap, sig_len, msg, msg_len, sk,
                           sk_len);
    default:
      return PQS_UNSUPPORTED;
    }
  } catch (...) {
    return PQS_BACKEND;
  }
}

pqs_status pqs_verify(pqs_ctx *ctx, const uint8_t *sig, size_t sig_len,
                      const uint8_t *msg, size_t msg_len, const uint8_t *pk,
                      size_t pk_len) {
  if (!ctx) return PQS_BAD_LENGTH;
  try {
    switch (ctx->backend) {
    case PQS_BE_OQS:
      return pqs_oqs_verify(ctx->oqs, sig, sig_len, msg, msg_len, pk, pk_len);
    case PQS_BE_OSSL:
      return pqs_ossl_verify(ctx->ossl, sig, sig_len, msg, msg_len, pk,
                             pk_len);
    case PQS_BE_SECP:
      return pqs_secp_verify(ctx->secp, sig, sig_len, msg, msg_len, pk,
                             pk_len);
    case PQS_BE_CUPQC:
#ifdef PQSHIFT_ENABLE_GPU
      return pqs_cupqc_verify(ctx->cupqc, sig, sig_len, msg, msg_len, pk,
                              pk_len);
#else
      return PQS_UNSUPPORTED;
#endif
    default:
      return PQS_UNSUPPORTED;
    }
  } catch (...) {
    return PQS_BACKEND;
  }
}

pqs_status pqs_verify_batch(pqs_ctx *ctx, const pqs_batch *batch,
                            uint8_t *results) {
  if (!ctx || !batch || !results) return PQS_BAD_LENGTH;
  try {
    if (ctx->backend == PQS_BE_CUPQC) {
#ifdef PQSHIFT_ENABLE_GPU
      return pqs_cupqc_verify_batch(ctx->cupqc, batch, results);
#else
      return PQS_UNSUPPORTED;
#endif
    }
    if (batch->count > 0 && (!batch->pks || !batch->sigs || !batch->msgs)) {
      return PQS_BAD_LENGTH;
    }
    for (size_t i = 0; i < batch->count; ++i) {
      const uint8_t *pk = batch->pks + i * batch->pk_len;
      const uint8_t *sig = batch->sigs + i * batch->sig_len;
      const uint8_t *msg = batch->msgs + i * batch->msg_len;
      pqs_status st = pqs_verify(ctx, sig, batch->sig_len, msg, batch->msg_len,
                                 pk, batch->pk_len);
      if (st == PQS_OK) {
        results[i] = 1;
      } else if (st == PQS_INVALID_SIG) {
        results[i] = 0;
      } else {
        return st;
      }
    }
    return PQS_OK;
  } catch (...) {
    return PQS_BACKEND;
  }
}

void pqs_last_gpu_timings(const pqs_ctx *ctx, uint64_t *kernel_ns,
                          uint64_t *e2e_ns) {
  if (kernel_ns) *kernel_ns = 0;
  if (e2e_ns) *e2e_ns = 0;
#ifdef PQSHIFT_ENABLE_GPU
  if (ctx && ctx->backend == PQS_BE_CUPQC) {
    pqs_cupqc_last_timings(ctx->cupqc, kernel_ns, e2e_ns);
  }
#else
  (void)ctx;
#endif
}

const char *pqs_backend_version(pqs_backend backend) {
  switch (backend) {
  case PQS_BE_OQS:
    return pqs_oqs_version_str();
  case PQS_BE_OSSL:
    return pqs_ossl_version_str();
  case PQS_BE_SECP:
    return "libsecp256k1-0.8.0";
  case PQS_BE_CUPQC:
#ifdef PQSHIFT_ENABLE_GPU
    return pqs_cupqc_version_str();
#else
    return "cupqc-disabled";
#endif
  default:
    return "unknown";
  }
}

uint64_t pqs_bench_verify_c_ns(pqs_ctx *ctx, const uint8_t *sig,
                                 size_t sig_len, const uint8_t *msg,
                                 size_t msg_len, const uint8_t *pk,
                                 size_t pk_len, uint32_t iters) {
  if (!ctx || !sig || !msg || !pk || iters == 0) return 0;
  struct timespec t0 {}, t1 {};
  clock_gettime(CLOCK_MONOTONIC, &t0);
  volatile int sink = 0;
  for (uint32_t i = 0; i < iters; ++i) {
    sink += (int)pqs_verify(ctx, sig, sig_len, msg, msg_len, pk, pk_len);
  }
  clock_gettime(CLOCK_MONOTONIC, &t1);
  (void)sink;
  uint64_t s0 = (uint64_t)t0.tv_sec * 1000000000ULL + (uint64_t)t0.tv_nsec;
  uint64_t s1 = (uint64_t)t1.tv_sec * 1000000000ULL + (uint64_t)t1.tv_nsec;
  return s1 >= s0 ? (s1 - s0) : 0;
}

} // extern "C"
