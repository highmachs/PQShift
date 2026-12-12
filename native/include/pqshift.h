#ifndef PQSHIFT_H
#define PQSHIFT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  PQS_OK = 0,
  PQS_INVALID_SIG = 1,
  PQS_BAD_LENGTH = 2,
  PQS_UNSUPPORTED = 3,
  PQS_BACKEND = 4
} pqs_status;

typedef enum {
  PQS_BE_OQS = 1,
  PQS_BE_OSSL = 2,
  PQS_BE_SECP = 3,
  PQS_BE_CUPQC = 4
} pqs_backend;

typedef enum {
  PQS_ECDSA_K1 = 1,
  PQS_ED25519 = 2,
  PQS_ECDSA_P256 = 3,
  PQS_MLDSA44 = 16,
  PQS_MLDSA65 = 17,
  PQS_MLDSA87 = 18,
  PQS_SLH_SHA2_128S = 32,
  PQS_SLH_SHA2_128F = 33,
  PQS_SLH_SHA2_192S = 34,
  PQS_SLH_SHA2_192F = 35,
  PQS_SLH_SHA2_256S = 36,
  PQS_SLH_SHA2_256F = 37,
  PQS_SLH_SHAKE_128S = 38,
  PQS_SLH_SHAKE_128F = 39
} pqs_alg;

typedef struct pqs_ctx pqs_ctx; /* one per thread, never shared */
typedef struct {
  size_t pk, sk, sig_max;
} pqs_sizes;

pqs_status pqs_ctx_new(pqs_backend, pqs_alg, pqs_ctx **out);
void pqs_ctx_free(pqs_ctx *);
pqs_status pqs_get_sizes(const pqs_ctx *, pqs_sizes *out);
pqs_status pqs_keypair(pqs_ctx *, uint8_t *pk, size_t pk_cap, uint8_t *sk,
                       size_t sk_cap);
pqs_status pqs_sign(pqs_ctx *, uint8_t *sig, size_t sig_cap, size_t *sig_len,
                    const uint8_t *msg, size_t msg_len, const uint8_t *sk,
                    size_t sk_len);
pqs_status pqs_verify(pqs_ctx *, const uint8_t *sig, size_t sig_len,
                      const uint8_t *msg, size_t msg_len, const uint8_t *pk,
                      size_t pk_len);

typedef struct {
  const uint8_t *pks, *sigs, *msgs; /* contiguous, fixed stride */
  size_t pk_len, sig_len, msg_len, count;
} pqs_batch;

pqs_status pqs_verify_batch(pqs_ctx *, const pqs_batch *, uint8_t *results);

/* Deterministic signing for KATs (OpenSSL parameter deterministic=1, or RFC6979 for ECDSA). */
pqs_status pqs_sign_deterministic(pqs_ctx *, uint8_t *sig, size_t sig_cap,
                                  size_t *sig_len, const uint8_t *msg,
                                  size_t msg_len, const uint8_t *sk,
                                  size_t sk_len);

/* Last GPU timing (ns) for cupqc backend; 0 on CPU backends. */
void pqs_last_gpu_timings(const pqs_ctx *, uint64_t *kernel_ns,
                          uint64_t *e2e_ns);

/* Human-readable backend version string for manifests. */
const char *pqs_backend_version(pqs_backend);

/* Tight CLOCK_MONOTONIC C verify timing loop (total elapsed ns across iters) for FFI overhead checks. */
uint64_t pqs_bench_verify_c_ns(pqs_ctx *ctx, const uint8_t *sig,
                                 size_t sig_len, const uint8_t *msg,
                                 size_t msg_len, const uint8_t *pk,
                                 size_t pk_len, uint32_t iters);

#ifdef __cplusplus
}
#endif

#endif /* PQSHIFT_H */
