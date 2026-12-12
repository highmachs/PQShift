#include "pqshift.h"
#include <new>
#if defined(__linux__)
#include <dlfcn.h>
#include <glob.h>
#include <mutex>

// Under WSL2, /lib/x86_64-linux-gnu/libnvidia-ptxjitcompiler.so.1 from distro packages
// can shadow the Windows host WDDM driver's newer library in /usr/lib/wsl/drivers/*/
// when libcuda.so dlopen()s it by soname, causing PTX JIT crashes. Preloading the WSL
// driver library globally keeps host driver and JIT compiler versions aligned.
static void ensure_wsl_ptxjit_loaded() noexcept {
  static std::once_flag once;
  std::call_once(once, []() {
    glob_t g{};
    if (glob("/usr/lib/wsl/drivers/*/libnvidia-ptxjitcompiler.so.1", 0, nullptr, &g) == 0) {
      for (size_t i = 0; i < g.gl_pathc; ++i) {
        if (dlopen(g.gl_pathv[i], RTLD_NOW | RTLD_GLOBAL) != nullptr) {
          break;
        }
      }
      globfree(&g);
    }
  });
}
#else
static void ensure_wsl_ptxjit_loaded() noexcept {}
#endif

extern "C" pqs_status pqs_cupqc_verify_batch_cuda(
    pqs_alg alg, const pqs_batch *b, uint8_t *results, uint64_t *kernel_ns,
    uint64_t *e2e_ns) noexcept;

struct pqs_cupqc_ctx {
  pqs_alg alg;
  pqs_sizes sizes;
  uint64_t last_kernel_ns = 0;
  uint64_t last_e2e_ns = 0;
};

pqs_status pqs_cupqc_new(pqs_alg alg, pqs_cupqc_ctx **out) noexcept {
  ensure_wsl_ptxjit_loaded();
  pqs_sizes sz{};
  switch (alg) {
  case PQS_MLDSA44:
    sz = {1312, 2560, 2420};
    break;
  case PQS_MLDSA65:
    sz = {1952, 4032, 3309};
    break;
  case PQS_MLDSA87:
    sz = {2592, 4896, 4627};
    break;
  default:
    return PQS_UNSUPPORTED;
  }
  auto *c = new (std::nothrow) pqs_cupqc_ctx{alg, sz, 0, 0};
  if (!c) return PQS_BACKEND;
  *out = c;
  return PQS_OK;
}

void pqs_cupqc_free(pqs_cupqc_ctx *c) noexcept { delete c; }

pqs_status pqs_cupqc_sizes(const pqs_cupqc_ctx *c, pqs_sizes *out) noexcept {
  if (!c || !out) return PQS_BAD_LENGTH;
  *out = c->sizes;
  return PQS_OK;
}

pqs_status pqs_cupqc_verify(pqs_cupqc_ctx *c, const uint8_t *sig, size_t sig_len,
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t *pk, size_t pk_len) noexcept {
  if (!c) return PQS_BAD_LENGTH;
  pqs_batch b{pk, sig, msg, pk_len, sig_len, msg_len, 1};
  uint8_t res = 0;
  pqs_status st = pqs_cupqc_verify_batch_cuda(
      c->alg, &b, &res, &c->last_kernel_ns, &c->last_e2e_ns);
  if (st != PQS_OK) return st;
  return res == 1 ? PQS_OK : PQS_INVALID_SIG;
}

pqs_status pqs_cupqc_verify_batch(pqs_cupqc_ctx *c, const pqs_batch *b,
                                  uint8_t *results) noexcept {
  if (!c) return PQS_BAD_LENGTH;
  return pqs_cupqc_verify_batch_cuda(
      c->alg, b, results, &c->last_kernel_ns, &c->last_e2e_ns);
}

void pqs_cupqc_last_timings(const pqs_cupqc_ctx *c, uint64_t *kernel_ns,
                            uint64_t *e2e_ns) noexcept {
  if (!c) return;
  if (kernel_ns) *kernel_ns = c->last_kernel_ns;
  if (e2e_ns) *e2e_ns = c->last_e2e_ns;
}

const char *pqs_cupqc_version_str() noexcept { return "cuPQC-0.6.1"; }
