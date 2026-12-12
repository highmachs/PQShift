#include "pqshift.h"
#include <cstring>
#include <new>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <secp256k1.h>
#include <secp256k1_recovery.h>

namespace {

// Strict low-s check: half-order n/2 of secp256k1.
constexpr uint8_t SECP256K1_HALF_N[32] = {
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D,
    0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
};

bool is_low_s(const uint8_t *s) noexcept {
  bool nonzero = false;
  for (int i = 0; i < 32; ++i) {
    if (s[i] != 0) nonzero = true;
  }
  if (!nonzero) return false;
  return std::memcmp(s, SECP256K1_HALF_N, 32) <= 0;
}

} // namespace

struct pqs_secp_ctx {
  secp256k1_context *ctx = nullptr;
};

pqs_status pqs_secp_new(pqs_alg alg, pqs_secp_ctx **out) noexcept {
  if (alg != PQS_ECDSA_K1) return PQS_UNSUPPORTED;
  auto *c = new (std::nothrow) pqs_secp_ctx();
  if (!c) return PQS_BACKEND;
  c->ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
  if (!c->ctx) {
    delete c;
    return PQS_BACKEND;
  }
  uint8_t seed[32];
  if (RAND_bytes(seed, sizeof(seed)) == 1) {
    (void)secp256k1_context_randomize(c->ctx, seed);
    OPENSSL_cleanse(seed, sizeof(seed));
  }
  *out = c;
  return PQS_OK;
}

void pqs_secp_free(pqs_secp_ctx *c) noexcept {
  if (!c) return;
  if (c->ctx) secp256k1_context_destroy(c->ctx);
  delete c;
}

pqs_status pqs_secp_keypair(pqs_secp_ctx *c, uint8_t *pk, size_t pk_cap,
                            uint8_t *sk, size_t sk_cap) noexcept {
  if (!c || !pk || !sk || pk_cap < 64 || sk_cap < 32) return PQS_BAD_LENGTH;
  for (int attempt = 0; attempt < 64; ++attempt) {
    if (RAND_bytes(sk, 32) != 1) return PQS_BACKEND;
    if (!secp256k1_ec_seckey_verify(c->ctx, sk)) continue;
    secp256k1_pubkey pub;
    if (!secp256k1_ec_pubkey_create(c->ctx, &pub, sk)) return PQS_BACKEND;
    uint8_t uncompressed[65];
    size_t out_len = 65;
    secp256k1_ec_pubkey_serialize(c->ctx, uncompressed, &out_len, &pub,
                                  SECP256K1_EC_UNCOMPRESSED);
    std::memcpy(pk, uncompressed + 1, 64);
    OPENSSL_cleanse(uncompressed, sizeof(uncompressed));
    return PQS_OK;
  }
  return PQS_BACKEND;
}

pqs_status pqs_secp_sign(pqs_secp_ctx *c, uint8_t *sig, size_t sig_cap,
                         size_t *sig_len, const uint8_t *msg, size_t msg_len,
                         const uint8_t *sk, size_t sk_len) noexcept {
  if (!c || !sig || !sig_len || !msg || !sk) return PQS_BAD_LENGTH;
  if (sig_cap < 65 || sk_len != 32 || msg_len != 32) return PQS_BAD_LENGTH;
  if (!secp256k1_ec_seckey_verify(c->ctx, sk)) return PQS_BAD_LENGTH;

  secp256k1_ecdsa_recoverable_signature rsig;
  if (!secp256k1_ecdsa_sign_recoverable(c->ctx, &rsig, msg, sk, nullptr,
                                          nullptr)) {
    return PQS_BACKEND;
  }
  int recid = 0;
  uint8_t compact[64];
  secp256k1_ecdsa_recoverable_signature_serialize_compact(c->ctx, compact,
                                                          &recid, &rsig);
  std::memcpy(sig, compact, 64);
  sig[64] = static_cast<uint8_t>(27 + recid);
  *sig_len = 65;
  OPENSSL_cleanse(compact, sizeof(compact));
  return PQS_OK;
}

pqs_status pqs_secp_verify(pqs_secp_ctx *c, const uint8_t *sig, size_t sig_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *pk, size_t pk_len) noexcept {
  if (!c || !sig || !msg || !pk) return PQS_BAD_LENGTH;
  if (sig_len != 65 || pk_len != 64 || msg_len != 32) return PQS_BAD_LENGTH;

  // Enforce low-s (Section 6.3).
  if (!is_low_s(sig + 32)) return PQS_INVALID_SIG;

  uint8_t v = sig[64];
  int recid = (v == 27 || v == 28) ? (v - 27) : (v <= 1 ? v : -1);
  if (recid < 0) return PQS_INVALID_SIG;

  uint8_t uncompressed[65];
  uncompressed[0] = 0x04;
  std::memcpy(uncompressed + 1, pk, 64);
  secp256k1_pubkey pub;
  if (!secp256k1_ec_pubkey_parse(c->ctx, &pub, uncompressed, 65)) {
    return PQS_INVALID_SIG;
  }

  secp256k1_ecdsa_signature nsig;
  if (!secp256k1_ecdsa_signature_parse_compact(c->ctx, &nsig, sig)) {
    return PQS_INVALID_SIG;
  }
  if (secp256k1_ecdsa_verify(c->ctx, &nsig, msg, &pub) != 1) {
    return PQS_INVALID_SIG;
  }

  // Also ensure recovery ID matches the claimed public key.
  secp256k1_ecdsa_recoverable_signature rsig;
  if (!secp256k1_ecdsa_recoverable_signature_parse_compact(c->ctx, &rsig, sig,
                                                           recid)) {
    return PQS_INVALID_SIG;
  }
  secp256k1_pubkey rec_pub;
  if (!secp256k1_ecdsa_recover(c->ctx, &rec_pub, &rsig, msg)) {
    return PQS_INVALID_SIG;
  }
  if (secp256k1_ec_pubkey_cmp(c->ctx, &pub, &rec_pub) != 0) {
    return PQS_INVALID_SIG;
  }
  return PQS_OK;
}
