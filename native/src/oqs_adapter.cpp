#include "pqshift.h"
#include <oqs/oqs.h>
#include <new>

namespace {

const char *oqs_alg_name(pqs_alg alg) noexcept {
  switch (alg) {
  case PQS_MLDSA44:
    return OQS_SIG_alg_ml_dsa_44;
  case PQS_MLDSA65:
    return OQS_SIG_alg_ml_dsa_65;
  case PQS_MLDSA87:
    return OQS_SIG_alg_ml_dsa_87;
  case PQS_SLH_SHA2_128S:
    return OQS_SIG_alg_slh_dsa_pure_sha2_128s;
  case PQS_SLH_SHA2_128F:
    return OQS_SIG_alg_slh_dsa_pure_sha2_128f;
  case PQS_SLH_SHA2_192S:
    return OQS_SIG_alg_slh_dsa_pure_sha2_192s;
  case PQS_SLH_SHA2_192F:
    return OQS_SIG_alg_slh_dsa_pure_sha2_192f;
  case PQS_SLH_SHA2_256S:
    return OQS_SIG_alg_slh_dsa_pure_sha2_256s;
  case PQS_SLH_SHA2_256F:
    return OQS_SIG_alg_slh_dsa_pure_sha2_256f;
  case PQS_SLH_SHAKE_128S:
    return OQS_SIG_alg_slh_dsa_pure_shake_128s;
  case PQS_SLH_SHAKE_128F:
    return OQS_SIG_alg_slh_dsa_pure_shake_128f;
  default:
    return nullptr;
  }
}

} // namespace

struct pqs_oqs_ctx {
  OQS_SIG *sig = nullptr;
};

pqs_status pqs_oqs_new(pqs_alg alg, pqs_oqs_ctx **out) noexcept {
  const char *name = oqs_alg_name(alg);
  if (!name) return PQS_UNSUPPORTED;
  OQS_SIG *s = OQS_SIG_new(name);
  if (!s) return PQS_UNSUPPORTED;
  auto *ctx = new (std::nothrow) pqs_oqs_ctx{s};
  if (!ctx) {
    OQS_SIG_free(s);
    return PQS_BACKEND;
  }
  *out = ctx;
  return PQS_OK;
}

void pqs_oqs_free(pqs_oqs_ctx *ctx) noexcept {
  if (!ctx) return;
  if (ctx->sig) OQS_SIG_free(ctx->sig);
  delete ctx;
}

pqs_status pqs_oqs_sizes(const pqs_oqs_ctx *ctx, pqs_sizes *out) noexcept {
  if (!ctx || !ctx->sig || !out) return PQS_BAD_LENGTH;
  out->pk = ctx->sig->length_public_key;
  out->sk = ctx->sig->length_secret_key;
  out->sig_max = ctx->sig->length_signature;
  return PQS_OK;
}

pqs_status pqs_oqs_keypair(pqs_oqs_ctx *ctx, uint8_t *pk, size_t pk_cap,
                           uint8_t *sk, size_t sk_cap) noexcept {
  if (!ctx || !ctx->sig || !pk || !sk) return PQS_BAD_LENGTH;
  if (pk_cap < ctx->sig->length_public_key ||
      sk_cap < ctx->sig->length_secret_key) {
    return PQS_BAD_LENGTH;
  }
  return OQS_SIG_keypair(ctx->sig, pk, sk) == OQS_SUCCESS ? PQS_OK
                                                          : PQS_BACKEND;
}

pqs_status pqs_oqs_sign(pqs_oqs_ctx *ctx, uint8_t *sig, size_t sig_cap,
                        size_t *sig_len, const uint8_t *msg, size_t msg_len,
                        const uint8_t *sk, size_t sk_len) noexcept {
  if (!ctx || !ctx->sig || !sig || !sig_len || !sk) return PQS_BAD_LENGTH;
  if (!msg && msg_len > 0) return PQS_BAD_LENGTH;
  if (sig_cap < ctx->sig->length_signature ||
      sk_len != ctx->sig->length_secret_key) {
    return PQS_BAD_LENGTH;
  }
  size_t out_len = 0;
  // Empty context string pure mode (Section 6.3).
  OQS_STATUS st = OQS_SIG_sign_with_ctx_str(ctx->sig, sig, &out_len, msg,
                                            msg_len, nullptr, 0, sk);
  if (st != OQS_SUCCESS) return PQS_BACKEND;
  *sig_len = out_len;
  return PQS_OK;
}

pqs_status pqs_oqs_verify(pqs_oqs_ctx *ctx, const uint8_t *sig, size_t sig_len,
                          const uint8_t *msg, size_t msg_len, const uint8_t *pk,
                          size_t pk_len) noexcept {
  if (!ctx || !ctx->sig || !sig || !pk) return PQS_BAD_LENGTH;
  if (!msg && msg_len > 0) return PQS_BAD_LENGTH;
  if (pk_len != ctx->sig->length_public_key ||
      sig_len != ctx->sig->length_signature) {
    return PQS_BAD_LENGTH;
  }
  OQS_STATUS st = OQS_SIG_verify_with_ctx_str(ctx->sig, msg, msg_len, sig,
                                              sig_len, nullptr, 0, pk);
  return st == OQS_SUCCESS ? PQS_OK : PQS_INVALID_SIG;
}

const char *pqs_oqs_version_str() noexcept { return OQS_VERSION_TEXT; }
