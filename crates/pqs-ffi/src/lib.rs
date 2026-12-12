#![allow(non_upper_case_globals, non_camel_case_types, non_snake_case)]

use std::ffi::CStr;
use std::ptr::NonNull;

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

/// Safe RAII wrapper around `*mut pqs_ctx` confining all `unsafe` to `pqs-ffi`.
pub struct RawContext {
    ptr: NonNull<pqs_ctx>,
}

// Each `pqs_ctx` is thread-confined when owned by `&mut self` (`SignatureBackend: Send`).
unsafe impl Send for RawContext {}

impl RawContext {
    pub fn new(backend: pqs_backend, alg: pqs_alg) -> Result<Self, pqs_status> {
        let mut out: *mut pqs_ctx = std::ptr::null_mut();
        let st = unsafe { pqs_ctx_new(backend, alg, &mut out) };
        if st != pqs_status::PQS_OK {
            return Err(st);
        }
        NonNull::new(out).map(|ptr| Self { ptr }).ok_or(pqs_status::PQS_BACKEND)
    }

    pub fn sizes(&self) -> Result<pqs_sizes, pqs_status> {
        let mut out = pqs_sizes { pk: 0, sk: 0, sig_max: 0 };
        let st = unsafe { pqs_get_sizes(self.ptr.as_ptr(), &mut out) };
        if st == pqs_status::PQS_OK {
            Ok(out)
        } else {
            Err(st)
        }
    }

    pub fn keypair(&mut self, pk: &mut [u8], sk: &mut [u8]) -> pqs_status {
        unsafe { pqs_keypair(self.ptr.as_ptr(), pk.as_mut_ptr(), pk.len(), sk.as_mut_ptr(), sk.len()) }
    }

    pub fn sign(&mut self, sig: &mut [u8], msg: &[u8], sk: &[u8]) -> Result<usize, pqs_status> {
        let mut sig_len: usize = 0;
        let st = unsafe {
            pqs_sign(
                self.ptr.as_ptr(),
                sig.as_mut_ptr(),
                sig.len(),
                &mut sig_len,
                msg.as_ptr(),
                msg.len(),
                sk.as_ptr(),
                sk.len(),
            )
        };
        if st == pqs_status::PQS_OK {
            Ok(sig_len)
        } else {
            Err(st)
        }
    }

    pub fn sign_deterministic(
        &mut self,
        sig: &mut [u8],
        msg: &[u8],
        sk: &[u8],
    ) -> Result<usize, pqs_status> {
        let mut sig_len: usize = 0;
        let st = unsafe {
            pqs_sign_deterministic(
                self.ptr.as_ptr(),
                sig.as_mut_ptr(),
                sig.len(),
                &mut sig_len,
                msg.as_ptr(),
                msg.len(),
                sk.as_ptr(),
                sk.len(),
            )
        };
        if st == pqs_status::PQS_OK {
            Ok(sig_len)
        } else {
            Err(st)
        }
    }

    pub fn verify(&mut self, sig: &[u8], msg: &[u8], pk: &[u8]) -> pqs_status {
        unsafe {
            pqs_verify(
                self.ptr.as_ptr(),
                sig.as_ptr(),
                sig.len(),
                msg.as_ptr(),
                msg.len(),
                pk.as_ptr(),
                pk.len(),
            )
        }
    }

    pub fn bench_verify_c_loop_ns(&mut self, sig: &[u8], msg: &[u8], pk: &[u8], iters: u32) -> u64 {
        unsafe {
            pqs_bench_verify_c_ns(
                self.ptr.as_ptr(),
                sig.as_ptr(),
                sig.len(),
                msg.as_ptr(),
                msg.len(),
                pk.as_ptr(),
                pk.len(),
                iters,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_batch(
        &mut self,
        pks: &[u8],
        sigs: &[u8],
        msgs: &[u8],
        pk_len: usize,
        sig_len: usize,
        msg_len: usize,
        results: &mut [u8],
    ) -> pqs_status {
        let count = results.len();
        if pks.len() < count.saturating_mul(pk_len)
            || sigs.len() < count.saturating_mul(sig_len)
            || msgs.len() < count.saturating_mul(msg_len)
        {
            return pqs_status::PQS_BAD_LENGTH;
        }
        let batch = pqs_batch {
            pks: pks.as_ptr(),
            sigs: sigs.as_ptr(),
            msgs: msgs.as_ptr(),
            pk_len,
            sig_len,
            msg_len,
            count,
        };
        unsafe { pqs_verify_batch(self.ptr.as_ptr(), &batch, results.as_mut_ptr()) }
    }

    pub fn last_gpu_timings(&self) -> (u64, u64) {
        let mut k: u64 = 0;
        let mut e: u64 = 0;
        unsafe { pqs_last_gpu_timings(self.ptr.as_ptr(), &mut k, &mut e) };
        (k, e)
    }
}

impl Drop for RawContext {
    fn drop(&mut self) {
        unsafe { pqs_ctx_free(self.ptr.as_ptr()) };
    }
}

pub fn backend_version(backend: pqs_backend) -> String {
    let ptr = unsafe { pqs_backend_version(backend) };
    if ptr.is_null() {
        return "unknown".to_string();
    }
    unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned()
}

/// Pins the calling OS thread to the exact logical CPU IDs parsed from `lscpu -e`.
pub fn pin_thread_to_cpus(cpus: &[usize]) -> Result<(), std::io::Error> {
    if cpus.is_empty() {
        return Ok(());
    }
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        for &cpu in cpus {
            if cpu < libc::CPU_SETSIZE as usize {
                libc::CPU_SET(cpu, &mut set);
            }
        }
        let rc = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Returns glibc allocator heap high-water (`uordblks` / `hblkhd` via `mallinfo2`) when available.
pub fn heap_allocated_bytes() -> usize {
    #[cfg(target_os = "linux")]
    unsafe {
        let mi = libc::mallinfo2();
        (mi.uordblks + mi.hblkhd) as usize
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Measures stack high-water mark on a dedicated thread by painting up to 512 KiB below RSP with 0xA5.
pub fn measure_stack_high_water<F: FnOnce() + Send + 'static>(f: F) -> usize {
    let handle = std::thread::Builder::new()
        .name("pqs-stack-probe".into())
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            #[inline(never)]
            fn paint_and_run<G: FnOnce()>(g: G) -> usize {
                #[cfg(target_os = "linux")]
                unsafe {
                    let mut attr: libc::pthread_attr_t = std::mem::zeroed();
                    if libc::pthread_getattr_np(libc::pthread_self(), &mut attr) == 0 {
                        let mut stack_addr: *mut libc::c_void = std::ptr::null_mut();
                        let mut stack_size: usize = 0;
                        let rc = libc::pthread_attr_getstack(&attr, &mut stack_addr, &mut stack_size);
                        libc::pthread_attr_destroy(&mut attr);
                        if rc == 0 && !stack_addr.is_null() && stack_size > 16384 {
                            let anchor: u8 = 0;
                            let rsp = (&anchor as *const u8) as usize;
                            let low = (stack_addr as usize) + 8192;
                            if rsp > low + 2048 {
                                let region_len = (rsp - low - 512).min(512 * 1024);
                                let start = (rsp - 512 - region_len) as *mut u8;
                                for off in 0..region_len {
                                    std::ptr::write_volatile(start.add(off), 0xA5);
                                }
                                g();
                                for off in 0..region_len {
                                    if std::ptr::read_volatile(start.add(off)) != 0xA5 {
                                        return (region_len - off) + 512;
                                    }
                                }
                                return 512;
                            }
                        }
                    }
                }
                g();
                0
            }
            paint_and_run(f)
        });
    match handle {
        Ok(h) => h.join().unwrap_or(0),
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_context_roundtrip_and_memory_probes() {
        assert!(!backend_version(pqs_backend::PQS_BE_OQS).is_empty());
        assert!(!backend_version(pqs_backend::PQS_BE_OSSL).is_empty());
        assert!(!backend_version(pqs_backend::PQS_BE_SECP).is_empty());
        assert!(!backend_version(pqs_backend::PQS_BE_CUPQC).is_empty());

        let mut ctx = RawContext::new(pqs_backend::PQS_BE_OQS, pqs_alg::PQS_MLDSA44).unwrap();
        let sz = ctx.sizes().unwrap();
        assert_eq!((sz.pk, sz.sk, sz.sig_max), (1312, 2560, 2420));

        let mut pk = vec![0u8; sz.pk];
        let mut sk = vec![0u8; sz.sk];
        assert_eq!(ctx.keypair(&mut pk, &mut sk), pqs_status::PQS_OK);
        assert_eq!(ctx.keypair(&mut pk[..10], &mut sk), pqs_status::PQS_BAD_LENGTH);

        let mut sig = vec![0u8; sz.sig_max];
        let msg = b"ffi test message";
        let slen = ctx.sign(&mut sig, msg, &sk).unwrap();
        assert_eq!(ctx.verify(&sig[..slen], msg, &pk), pqs_status::PQS_OK);
        sig[0] ^= 0xff;
        assert_eq!(ctx.verify(&sig[..slen], msg, &pk), pqs_status::PQS_INVALID_SIG);
        assert!(ctx.sign(&mut sig[..8], msg, &sk).is_err());

        let mut ossl = RawContext::new(pqs_backend::PQS_BE_OSSL, pqs_alg::PQS_MLDSA44).unwrap();
        let slen_det = ossl.sign_deterministic(&mut sig, msg, &sk).unwrap();
        assert_eq!(ossl.verify(&sig[..slen_det], msg, &pk), pqs_status::PQS_OK);

        let mut res = [0u8; 2];
        let mut pks = Vec::with_capacity(2 * sz.pk);
        pks.extend_from_slice(&pk);
        pks.extend_from_slice(&pk);
        let mut sigs = Vec::with_capacity(2 * slen_det);
        sigs.extend_from_slice(&sig[..slen_det]);
        sigs.extend_from_slice(&sig[..slen_det]);
        sigs[slen_det] ^= 0x55;
        let mut msgs = Vec::new();
        msgs.extend_from_slice(msg);
        msgs.extend_from_slice(msg);
        assert_eq!(ctx.verify_batch(&pks, &sigs, &msgs, sz.pk, slen_det, msg.len(), &mut res), pqs_status::PQS_OK);
        assert_eq!(res, [1, 0]);
        assert_eq!(ctx.last_gpu_timings(), (0, 0));

        assert!(RawContext::new(pqs_backend::PQS_BE_SECP, pqs_alg::PQS_MLDSA44).is_err());
        let _ = pin_thread_to_cpus(&[0]);
        let _ = heap_allocated_bytes();
        let stack_used = measure_stack_high_water(|| {
            let mut local = [0x33u8; 4096];
            std::hint::black_box(&mut local);
        });
        assert!(stack_used >= 4096, "expected >=4096 stack bytes measured, got {stack_used}");
    }
}
