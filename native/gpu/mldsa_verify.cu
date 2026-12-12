#include "pqshift.h"
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cuda_runtime.h>
#include <cupqc/pk.hpp>
#include <new>

using MLDSA44Verify = decltype(cupqc::ML_DSA_44() + cupqc::Function<cupqc::function::Verify>() +
                               cupqc::Block() + cupqc::BlockDim<128>());
using MLDSA65Verify = decltype(cupqc::ML_DSA_65() + cupqc::Function<cupqc::function::Verify>() +
                               cupqc::Block() + cupqc::BlockDim<128>());
using MLDSA87Verify = decltype(cupqc::ML_DSA_87() + cupqc::Function<cupqc::function::Verify>() +
                               cupqc::Block() + cupqc::BlockDim<128>());

constexpr size_t align16(size_t v) noexcept { return (v + 15) & ~size_t(15); }

template <typename VerifyDesc>
__global__ void mldsa_verify_kernel(const uint8_t *pks, size_t pk_stride,
                                    const uint8_t *sigs, size_t sig_stride,
                                    const uint8_t *msgs, size_t msg_len,
                                    size_t msg_stride, uint8_t *workspace,
                                    uint8_t *results, size_t count) {
  __shared__ alignas(16) uint8_t smem[VerifyDesc::shared_memory_size];
  size_t idx = blockIdx.x;
  if (idx >= count) return;
  const uint8_t *pk = pks + idx * pk_stride;
  const uint8_t *sig = sigs + idx * sig_stride;
  const uint8_t *msg = msgs + idx * msg_stride;
  uint8_t *work = workspace + idx * align16(VerifyDesc::workspace_size);
  bool ok = VerifyDesc().execute(msg, msg_len, nullptr, 0, sig, pk, work, smem);
  if (threadIdx.x == 0) {
    results[idx] = ok ? 1 : 0;
  }
}

template <typename VerifyDesc>
static pqs_status run_gpu_batch(const pqs_batch *b, uint8_t *results,
                                uint64_t *kernel_ns, uint64_t *e2e_ns) noexcept {
  if (!b || !results) return PQS_BAD_LENGTH;
  if (b->count == 0) {
    if (kernel_ns) *kernel_ns = 0;
    if (e2e_ns) *e2e_ns = 0;
    return PQS_OK;
  }
  if (b->pk_len != VerifyDesc::public_key_size ||
      b->sig_len != VerifyDesc::signature_size) {
    return PQS_BAD_LENGTH;
  }
  if (!b->pks || !b->sigs || (!b->msgs && b->msg_len > 0)) {
    return PQS_BAD_LENGTH;
  }

  const size_t pk_stride = align16(b->pk_len);
  const size_t sig_stride = align16(b->sig_len);
  const size_t msg_stride = align16(b->msg_len);
  const size_t work_stride = align16(VerifyDesc::workspace_size);
  size_t pks_bytes = b->count * pk_stride;
  size_t sigs_bytes = b->count * sig_stride;
  size_t msgs_bytes = b->count * msg_stride;
  size_t res_bytes = b->count;
  size_t work_bytes = b->count * work_stride;
  // Section 12/13 memory budget: GPU allocation at most 6 GB and within free VRAM.
  size_t total_req = pks_bytes + sigs_bytes + msgs_bytes + res_bytes + work_bytes;
  size_t free_vram = 0, total_vram = 0;
  cudaError_t ce = cudaMemGetInfo(&free_vram, &total_vram);
  if (ce != cudaSuccess) {
    std::fprintf(stderr, "cupqc cudaMemGetInfo err=%d (%s)\n", (int)ce, cudaGetErrorString(ce));
    return PQS_BACKEND;
  }
  size_t budget = 6ULL * 1024ULL * 1024ULL * 1024ULL;
  if ((free_vram * 85) / 100 < budget) budget = (free_vram * 85) / 100;
  if (total_req > budget) {
    std::fprintf(stderr, "cupqc budget exceeded req=%zu budget=%zu free=%zu\n", total_req, budget, free_vram);
    return PQS_BACKEND;
  }

  uint8_t *d_pks = nullptr, *d_sigs = nullptr, *d_msgs = nullptr,
          *d_res = nullptr, *d_work = nullptr;
  cudaEvent_t ev_start = nullptr, ev_stop = nullptr;
  auto cleanup = [&]() {
    if (ev_start) cudaEventDestroy(ev_start);
    if (ev_stop) cudaEventDestroy(ev_stop);
    if (d_pks) cudaFree(d_pks);
    if (d_sigs) cudaFree(d_sigs);
    if (d_msgs) cudaFree(d_msgs);
    if (d_res) cudaFree(d_res);
    if (d_work) cudaFree(d_work);
  };

  if ((ce = cudaMalloc(&d_pks, pks_bytes)) != cudaSuccess ||
      (ce = cudaMalloc(&d_sigs, sigs_bytes)) != cudaSuccess ||
      (msgs_bytes > 0 && (ce = cudaMalloc(&d_msgs, msgs_bytes)) != cudaSuccess) ||
      (ce = cudaMalloc(&d_res, res_bytes)) != cudaSuccess ||
      (work_bytes > 0 && (ce = cudaMalloc(&d_work, work_bytes)) != cudaSuccess) ||
      (ce = cudaEventCreate(&ev_start)) != cudaSuccess ||
      (ce = cudaEventCreate(&ev_stop)) != cudaSuccess) {
    std::fprintf(stderr, "cupqc cudaMalloc/Event err=%d (%s) req=%zu\n", (int)ce, cudaGetErrorString(ce), total_req);
    cleanup();
    return PQS_BACKEND;
  }

  auto t0 = std::chrono::steady_clock::now();
  if ((ce = cudaMemcpy2D(d_pks, pk_stride, b->pks, b->pk_len, b->pk_len, b->count,
                         cudaMemcpyHostToDevice)) != cudaSuccess ||
      (ce = cudaMemcpy2D(d_sigs, sig_stride, b->sigs, b->sig_len, b->sig_len, b->count,
                         cudaMemcpyHostToDevice)) != cudaSuccess ||
      (b->msg_len > 0 &&
       (ce = cudaMemcpy2D(d_msgs, msg_stride, b->msgs, b->msg_len, b->msg_len, b->count,
                          cudaMemcpyHostToDevice)) != cudaSuccess)) {
    std::fprintf(stderr, "cupqc cudaMemcpy2D H2D err=%d (%s)\n", (int)ce, cudaGetErrorString(ce));
    cleanup();
    return PQS_BACKEND;
  }

  cudaEventRecord(ev_start);
  mldsa_verify_kernel<VerifyDesc><<<static_cast<unsigned int>(b->count), VerifyDesc::BlockDim>>>(
      d_pks, pk_stride, d_sigs, sig_stride, d_msgs, b->msg_len, msg_stride, d_work, d_res, b->count);
  cudaEventRecord(ev_stop);

  if ((ce = cudaGetLastError()) != cudaSuccess ||
      (ce = cudaMemcpy(results, d_res, res_bytes, cudaMemcpyDeviceToHost)) != cudaSuccess) {
    std::fprintf(stderr, "cupqc kernel/D2H err=%d (%s) count=%zu\n", (int)ce, cudaGetErrorString(ce), b->count);
    cleanup();
    return PQS_BACKEND;
  }
  cudaEventSynchronize(ev_stop);
  auto t1 = std::chrono::steady_clock::now();

  float ms = 0.0f;
  cudaEventElapsedTime(&ms, ev_start, ev_stop);
  if (kernel_ns) *kernel_ns = static_cast<uint64_t>(ms * 1e6f);
  if (e2e_ns) {
    *e2e_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
  }

  cleanup();
  return PQS_OK;
}

extern "C" pqs_status pqs_cupqc_verify_batch_cuda(
    pqs_alg alg, const pqs_batch *b, uint8_t *results, uint64_t *kernel_ns,
    uint64_t *e2e_ns) noexcept {
  switch (alg) {
  case PQS_MLDSA44:
    return run_gpu_batch<MLDSA44Verify>(b, results, kernel_ns, e2e_ns);
  case PQS_MLDSA65:
    return run_gpu_batch<MLDSA65Verify>(b, results, kernel_ns, e2e_ns);
  case PQS_MLDSA87:
    return run_gpu_batch<MLDSA87Verify>(b, results, kernel_ns, e2e_ns);
  default:
    return PQS_UNSUPPORTED;
  }
}
