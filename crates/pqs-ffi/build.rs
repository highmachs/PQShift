use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest_dir.parent().unwrap().parent().unwrap();
    let native_dir = root.join("native");
    let header = native_dir.join("include").join("pqshift.h");

    println!("cargo:rerun-if-changed={}", header.display());
    println!("cargo:rerun-if-changed={}", native_dir.join("CMakeLists.txt").display());
    for sub in ["src", "gpu"] {
        let dir = native_dir.join(sub);
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for e in entries.flatten() {
                println!("cargo:rerun-if-changed={}", e.path().display());
            }
        }
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let build_dir = out_dir.join("native-build");
    let deps_prefix = env::var("PQSHIFT_DEPS_DIR")
        .expect("PQSHIFT_DEPS_DIR environment variable must be set (see .env.example)");

    let enable_gpu = if env::var_os("CARGO_FEATURE_GPU").is_some() {
        "ON"
    } else {
        "OFF"
    };

    let ossl_profile = env::var("PQSHIFT_OSSL_PROFILE").unwrap_or_else(|_| "3.5.10".to_string());
    let oqs_profile = env::var("PQSHIFT_OQS_PROFILE").unwrap_or_else(|_| "dist".to_string());

    let mut cmake = Command::new("cmake");
    cmake
        .arg("-S")
        .arg(&native_dir)
        .arg("-B")
        .arg(&build_dir)
        .arg("-G")
        .arg("Ninja")
        .arg("-DCMAKE_BUILD_TYPE=Release")
        .arg(format!("-DPQSHIFT_DEPS_DIR={deps_prefix}"))
        .arg(format!("-DPQSHIFT_OSSL_PROFILE={ossl_profile}"))
        .arg(format!("-DPQSHIFT_OQS_PROFILE={oqs_profile}"))
        .arg(format!("-DPQSHIFT_ENABLE_GPU={enable_gpu}"));

    if let Ok(asan) = env::var("PQSHIFT_SANITIZER") {
        cmake.arg(format!("-DPQSHIFT_SANITIZER={asan}"));
    }

    let status = cmake.status().expect("failed to configure native CMake");
    assert!(status.success(), "native CMake configure failed");

    let build_status = Command::new("cmake")
        .arg("--build")
        .arg(&build_dir)
        .arg("--target")
        .arg("pqshift_native")
        .status()
        .expect("failed to build native library");
    assert!(build_status.success(), "native CMake build failed");

    println!("cargo:rustc-link-search=native={}", build_dir.display());
    println!("cargo:rustc-link-lib=static=pqshift_native");

    // Link dependency archives from PQSHIFT_DEPS_DIR
    let oqs_dir = if oqs_profile == "native" {
        "liboqs-0.16.0-native"
    } else {
        "liboqs-0.16.0"
    };
    let oqs_lib = format!("{deps_prefix}/{oqs_dir}/lib");
    let ossl_lib_dir = format!("{deps_prefix}/openssl-{ossl_profile}/lib64");
    let ossl_lib_fallback = format!("{deps_prefix}/openssl-{ossl_profile}/lib");
    let secp_lib = format!("{deps_prefix}/libsecp256k1/lib");

    println!("cargo:rustc-link-search=native={oqs_lib}");
    println!("cargo:rustc-link-search=native={ossl_lib_dir}");
    println!("cargo:rustc-link-search=native={ossl_lib_fallback}");
    println!("cargo:rustc-link-search=native={secp_lib}");

    println!("cargo:rustc-link-lib=static=oqs");
    println!("cargo:rustc-link-lib=static=secp256k1");
    println!("cargo:rustc-link-lib=static=crypto");
    println!("cargo:rustc-link-lib=stdc++");
    println!("cargo:rustc-link-lib=pthread");
    println!("cargo:rustc-link-lib=dl");

    if env::var_os("CARGO_FEATURE_GPU").is_some() {
        let cuda_home = env::var("PQSHIFT_CUDA_HOME")
            .expect("PQSHIFT_CUDA_HOME environment variable must be set when GPU feature is enabled (see .env.example)");
        let cupqc_lib = format!("{deps_prefix}/cupqc-0.6.1/lib");
        println!("cargo:rustc-link-search=native={cuda_home}/lib64");
        println!("cargo:rustc-link-search=native={cuda_home}/targets/x86_64-linux/lib");
        println!("cargo:rustc-link-search=native={cupqc_lib}");
        println!("cargo:rustc-link-lib=static=cupqc-pk");
        println!("cargo:rustc-link-lib=static=cupqc-hash");
        println!("cargo:rustc-link-lib=static=cupqc-ntt");
        println!("cargo:rustc-link-lib=cudadevrt");
        println!("cargo:rustc-link-lib=cudart");
        println!("cargo:rustc-link-arg=-Wl,-rpath,{cuda_home}/targets/x86_64-linux/lib");
    }

    let bindings = bindgen::Builder::default()
        .header(header.to_string_lossy())
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .allowlist_function("pqs_.*")
        .allowlist_type("pqs_.*")
        .rustified_enum("pqs_.*")
        .generate()
        .expect("Unable to generate bindings for pqshift.h");

    bindings
        .write_to_file(out_dir.join("bindings.rs"))
        .expect("Couldn't write bindings!");
}
