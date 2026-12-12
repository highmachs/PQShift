#include "pqshift.h"
#include <cstring>
#include <new>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/param_build.h>

namespace {

const char *ossl_pqc_name(pqs_alg alg) noexcept {
  switch (alg) {
  case PQS_MLDSA44:
    return "ML-DSA-44";
  case PQS_MLDSA65:
    return "ML-DSA-65";
  case PQS_MLDSA87:
    return "ML-DSA-87";
  case PQS_SLH_SHA2_128S:
    return "SLH-DSA-SHA2-128s";
  case PQS_SLH_SHA2_128F:
    return "SLH-DSA-SHA2-128f";
  case PQS_SLH_SHA2_192S:
    return "SLH-DSA-SHA2-192s";
  case PQS_SLH_SHA2_192F:
    return "SLH-DSA-SHA2-192f";
  case PQS_SLH_SHA2_256S:
    return "SLH-DSA-SHA2-256s";
  case PQS_SLH_SHA2_256F:
    return "SLH-DSA-SHA2-256f";
  case PQS_SLH_SHAKE_128S:
    return "SLH-DSA-SHAKE-128s";
  case PQS_SLH_SHAKE_128F:
    return "SLH-DSA-SHAKE-128f";
  default:
    return nullptr;
  }
}

pqs_sizes alg_sizes(pqs_alg alg) noexcept {
  switch (alg) {
  case PQS_ECDSA_P256:
    return {64, 32, 64};
  case PQS_ED25519:
    return {32, 32, 64};
  case PQS_MLDSA44:
    return {1312, 2560, 2420};
  case PQS_MLDSA65:
    return {1952, 4032, 3309};
  case PQS_MLDSA87:
    return {2592, 4896, 4627};
  case PQS_SLH_SHA2_128S:
  case PQS_SLH_SHAKE_128S:
    return {32, 64, 7856};
  case PQS_SLH_SHA2_128F:
  case PQS_SLH_SHAKE_128F:
    return {32, 64, 17088};
  case PQS_SLH_SHA2_192S:
    return {48, 96, 16224};
  case PQS_SLH_SHA2_192F:
    return {48, 96, 35664};
  case PQS_SLH_SHA2_256S:
    return {64, 128, 29792};
  case PQS_SLH_SHA2_256F:
    return {64, 128, 49856};
  default:
    return {0, 0, 0};
  }
}

EVP_PKEY *import_pqc_key(const char *alg_name, bool is_priv, const uint8_t *buf,
                         size_t len) noexcept {
  EVP_PKEY *pkey = nullptr;
  if (is_priv) {
    pkey = EVP_PKEY_new_raw_private_key_ex(nullptr, alg_name, nullptr, buf, len);
    if (pkey) return pkey;
  } else {
    pkey = EVP_PKEY_new_raw_public_key_ex(nullptr, alg_name, nullptr, buf, len);
    if (pkey) return pkey;
  }
  // Fallback via OSSL_PARAM_BLD for providers using priv/pub octet params
  OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
  if (!bld) return nullptr;
  const char *param_key = is_priv ? OSSL_PKEY_PARAM_PRIV_KEY : OSSL_PKEY_PARAM_PUB_KEY;
  if (!OSSL_PARAM_BLD_push_octet_string(bld, param_key, buf, len)) {
    OSSL_PARAM_BLD_free(bld);
    return nullptr;
  }
  OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
  OSSL_PARAM_BLD_free(bld);
  if (!params) return nullptr;
  EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(nullptr, alg_name, nullptr);
  if (kctx && EVP_PKEY_fromdata_init(kctx) == 1) {
    EVP_PKEY_fromdata(kctx, &pkey,
                      is_priv ? EVP_PKEY_PRIVATE_KEY : EVP_PKEY_PUBLIC_KEY,
                      params);
  }
  EVP_PKEY_CTX_free(kctx);
  OSSL_PARAM_free(params);
  return pkey;
}

EVP_PKEY *import_p256_key(bool is_priv, const uint8_t *buf,
                          size_t len) noexcept {
  OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
  if (!bld) return nullptr;
  if (!OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "P-256",
                                       0)) {
    OSSL_PARAM_BLD_free(bld);
    return nullptr;
  }
  uint8_t unc[65];
  BIGNUM *priv = nullptr;
  if (is_priv) {
    priv = BN_bin2bn(buf, static_cast<int>(len), nullptr);
    if (!priv || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv)) {
      BN_clear_free(priv);
      OSSL_PARAM_BLD_free(bld);
      return nullptr;
    }
  } else {
    unc[0] = 0x04;
    std::memcpy(unc + 1, buf, 64);
    if (!OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, unc,
                                          65)) {
      OSSL_PARAM_BLD_free(bld);
      return nullptr;
    }
  }
  OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
  OSSL_PARAM_BLD_free(bld);
  BN_clear_free(priv);
  if (!params) return nullptr;
  EVP_PKEY *pkey = nullptr;
  EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
  if (kctx && EVP_PKEY_fromdata_init(kctx) == 1) {
    EVP_PKEY_fromdata(kctx, &pkey,
                      is_priv ? EVP_PKEY_PRIVATE_KEY : EVP_PKEY_PUBLIC_KEY,
                      params);
  }
  EVP_PKEY_CTX_free(kctx);
  OSSL_PARAM_free(params);
  return pkey;
}

} // namespace

struct pqs_ossl_ctx {
  pqs_alg alg;
  pqs_sizes sizes;
  const char *name = nullptr;
  EVP_SIGNATURE *sig_alg = nullptr;
};

pqs_status pqs_ossl_new(pqs_alg alg, pqs_ossl_ctx **out) noexcept {
  pqs_sizes sz = alg_sizes(alg);
  if (sz.pk == 0) return PQS_UNSUPPORTED;

  auto *ctx = new (std::nothrow) pqs_ossl_ctx{alg, sz, nullptr, nullptr};
  if (!ctx) return PQS_BACKEND;

  if (alg == PQS_ECDSA_P256) {
    ctx->name = "EC";
  } else if (alg == PQS_ED25519) {
    ctx->name = "ED25519";
  } else {
    ctx->name = ossl_pqc_name(alg);
    if (!ctx->name) {
      delete ctx;
      return PQS_UNSUPPORTED;
    }
    ctx->sig_alg = EVP_SIGNATURE_fetch(nullptr, ctx->name, nullptr);
    if (!ctx->sig_alg) {
      delete ctx;
      return PQS_UNSUPPORTED;
    }
  }
  *out = ctx;
  return PQS_OK;
}

void pqs_ossl_free(pqs_ossl_ctx *ctx) noexcept {
  if (!ctx) return;
  if (ctx->sig_alg) EVP_SIGNATURE_free(ctx->sig_alg);
  delete ctx;
}

pqs_status pqs_ossl_sizes(const pqs_ossl_ctx *ctx, pqs_sizes *out) noexcept {
  if (!ctx || !out) return PQS_BAD_LENGTH;
  *out = ctx->sizes;
  return PQS_OK;
}

pqs_status pqs_ossl_keypair(pqs_ossl_ctx *ctx, uint8_t *pk, size_t pk_cap,
                            uint8_t *sk, size_t sk_cap) noexcept {
  if (!ctx || !pk || !sk) return PQS_BAD_LENGTH;
  if (pk_cap < ctx->sizes.pk || sk_cap < ctx->sizes.sk) return PQS_BAD_LENGTH;

  EVP_PKEY *pkey = nullptr;
  if (ctx->alg == PQS_ECDSA_P256) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    if (!kctx) return PQS_BACKEND;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                         const_cast<char *>("P-256"), 0),
        OSSL_PARAM_construct_end()};
    if (EVP_PKEY_keygen_init(kctx) <= 0 ||
        EVP_PKEY_CTX_set_params(kctx, params) <= 0 ||
        EVP_PKEY_generate(kctx, &pkey) <= 0) {
      EVP_PKEY_CTX_free(kctx);
      return PQS_BACKEND;
    }
    EVP_PKEY_CTX_free(kctx);

    uint8_t unc[65];
    size_t unc_len = sizeof(unc);
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, unc,
                                        sizeof(unc), &unc_len) != 1 ||
        unc_len != 65) {
      EVP_PKEY_free(pkey);
      return PQS_BACKEND;
    }
    std::memcpy(pk, unc + 1, 64);

    BIGNUM *priv = nullptr;
    if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &priv) != 1 ||
        !priv) {
      EVP_PKEY_free(pkey);
      return PQS_BACKEND;
    }
    BN_bn2binpad(priv, sk, 32);
    BN_clear_free(priv);
    EVP_PKEY_free(pkey);
    return PQS_OK;
  }

  if (ctx->alg == PQS_ED25519) {
    pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
    if (!pkey) return PQS_BACKEND;
    size_t pk_len = pk_cap, sk_len = sk_cap;
    if (EVP_PKEY_get_raw_public_key(pkey, pk, &pk_len) != 1 ||
        EVP_PKEY_get_raw_private_key(pkey, sk, &sk_len) != 1) {
      EVP_PKEY_free(pkey);
      return PQS_BACKEND;
    }
    EVP_PKEY_free(pkey);
    return PQS_OK;
  }

  // ML-DSA / SLH-DSA
  pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, ctx->name);
  if (!pkey) return PQS_BACKEND;
  size_t pk_len = pk_cap, sk_len = sk_cap;
  bool ok = (EVP_PKEY_get_raw_public_key(pkey, pk, &pk_len) == 1 &&
             pk_len == ctx->sizes.pk &&
             EVP_PKEY_get_raw_private_key(pkey, sk, &sk_len) == 1 &&
             sk_len == ctx->sizes.sk);
  if (!ok) {
    ok = (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pk,
                                          pk_cap, &pk_len) == 1 &&
          pk_len == ctx->sizes.pk &&
          EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, sk,
                                          sk_cap, &sk_len) == 1 &&
          sk_len == ctx->sizes.sk);
  }
  EVP_PKEY_free(pkey);
  return ok ? PQS_OK : PQS_BACKEND;
}

pqs_status pqs_ossl_sign(pqs_ossl_ctx *ctx, uint8_t *sig, size_t sig_cap,
                         size_t *sig_len, const uint8_t *msg, size_t msg_len,
                         const uint8_t *sk, size_t sk_len,
                         bool deterministic) noexcept {
  if (!ctx || !sig || !sig_len || !sk) return PQS_BAD_LENGTH;
  if (!msg && msg_len > 0) return PQS_BAD_LENGTH;
  if (sig_cap < ctx->sizes.sig_max || sk_len != ctx->sizes.sk) {
    return PQS_BAD_LENGTH;
  }

  if (ctx->alg == PQS_ECDSA_P256) {
    EVP_PKEY *pkey = import_p256_key(true, sk, sk_len);
    if (!pkey) return PQS_BACKEND;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    uint8_t der[96];
    size_t der_len = sizeof(der);
    bool ok = mctx &&
              EVP_DigestSignInit_ex(mctx, nullptr, "SHA256", nullptr, nullptr,
                                    pkey, nullptr) == 1 &&
              EVP_DigestSign(mctx, der, &der_len, msg, msg_len) == 1;
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    if (!ok) return PQS_BACKEND;
    const unsigned char *p = der;
    ECDSA_SIG *esig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der_len));
    if (!esig) return PQS_BACKEND;
    const BIGNUM *r = nullptr, *s = nullptr;
    ECDSA_SIG_get0(esig, &r, &s);
    BN_bn2binpad(r, sig, 32);
    BN_bn2binpad(s, sig + 32, 32);
    ECDSA_SIG_free(esig);
    *sig_len = 64;
    return PQS_OK;
  }

  if (ctx->alg == PQS_ED25519) {
    EVP_PKEY *pkey =
        EVP_PKEY_new_raw_private_key_ex(nullptr, "ED25519", nullptr, sk, sk_len);
    if (!pkey) return PQS_BACKEND;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    size_t out_len = sig_cap;
    bool ok = mctx &&
              EVP_DigestSignInit_ex(mctx, nullptr, nullptr, nullptr, nullptr,
                                    pkey, nullptr) == 1 &&
              EVP_DigestSign(mctx, sig, &out_len, msg, msg_len) == 1;
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    if (!ok) return PQS_BACKEND;
    *sig_len = out_len;
    return PQS_OK;
  }

  EVP_PKEY *pkey = import_pqc_key(ctx->name, true, sk, sk_len);
  if (!pkey) return PQS_BACKEND;
  EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);
  if (!pctx) {
    EVP_PKEY_free(pkey);
    return PQS_BACKEND;
  }
  int det_val = deterministic ? 1 : 0;
  uint8_t empty_ctx[1] = {0};
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det_val),
      OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                        empty_ctx, 0),
      OSSL_PARAM_construct_end()};
  size_t out_len = sig_cap;
  bool ok = EVP_PKEY_sign_message_init(pctx, ctx->sig_alg, params) == 1 &&
            EVP_PKEY_sign(pctx, sig, &out_len, msg, msg_len) == 1;
  EVP_PKEY_CTX_free(pctx);
  EVP_PKEY_free(pkey);
  if (!ok) return PQS_BACKEND;
  *sig_len = out_len;
  return PQS_OK;
}

pqs_status pqs_ossl_verify(pqs_ossl_ctx *ctx, const uint8_t *sig, size_t sig_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *pk, size_t pk_len) noexcept {
  if (!ctx || !sig || !pk) return PQS_BAD_LENGTH;
  if (!msg && msg_len > 0) return PQS_BAD_LENGTH;
  if (pk_len != ctx->sizes.pk || sig_len != ctx->sizes.sig_max) {
    return PQS_BAD_LENGTH;
  }

  if (ctx->alg == PQS_ECDSA_P256) {
    EVP_PKEY *pkey = import_p256_key(false, pk, pk_len);
    if (!pkey) return PQS_INVALID_SIG;
    ECDSA_SIG *esig = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(sig, 32, nullptr);
    BIGNUM *s = BN_bin2bn(sig + 32, 32, nullptr);
    if (!esig || !r || !s || ECDSA_SIG_set0(esig, r, s) != 1) {
      BN_free(r);
      BN_free(s);
      ECDSA_SIG_free(esig);
      EVP_PKEY_free(pkey);
      return PQS_BACKEND;
    }
    unsigned char der[96];
    unsigned char *p = der;
    int der_len = i2d_ECDSA_SIG(esig, &p);
    ECDSA_SIG_free(esig);
    if (der_len <= 0) {
      EVP_PKEY_free(pkey);
      return PQS_INVALID_SIG;
    }
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int rc = 0;
    if (mctx &&
        EVP_DigestVerifyInit_ex(mctx, nullptr, "SHA256", nullptr, nullptr, pkey,
                                nullptr) == 1) {
      rc = EVP_DigestVerify(mctx, der, static_cast<size_t>(der_len), msg,
                            msg_len);
    }
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc == 1 ? PQS_OK : PQS_INVALID_SIG;
  }

  if (ctx->alg == PQS_ED25519) {
    EVP_PKEY *pkey =
        EVP_PKEY_new_raw_public_key_ex(nullptr, "ED25519", nullptr, pk, pk_len);
    if (!pkey) return PQS_INVALID_SIG;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int rc = 0;
    if (mctx &&
        EVP_DigestVerifyInit_ex(mctx, nullptr, nullptr, nullptr, nullptr, pkey,
                                nullptr) == 1) {
      rc = EVP_DigestVerify(mctx, sig, sig_len, msg, msg_len);
    }
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return rc == 1 ? PQS_OK : PQS_INVALID_SIG;
  }

  EVP_PKEY *pkey = import_pqc_key(ctx->name, false, pk, pk_len);
  if (!pkey) return PQS_INVALID_SIG;
  EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);
  if (!pctx) {
    EVP_PKEY_free(pkey);
    return PQS_BACKEND;
  }
  uint8_t empty_ctx[1] = {0};
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                        empty_ctx, 0),
      OSSL_PARAM_construct_end()};
  int rc = 0;
  if (EVP_PKEY_verify_message_init(pctx, ctx->sig_alg, params) == 1) {
    rc = EVP_PKEY_verify(pctx, sig, sig_len, msg, msg_len);
  }
  EVP_PKEY_CTX_free(pctx);
  EVP_PKEY_free(pkey);
  return rc == 1 ? PQS_OK : PQS_INVALID_SIG;
}

const char *pqs_ossl_version_str() noexcept { return OPENSSL_VERSION_TEXT; }
