fn main() {
    if std::env::var_os("CARGO_FEATURE_GPU").is_some()
        && let Ok(cuda_lib) = std::env::var("PQSHIFT_CUDA_LIB")
        && std::path::Path::new(&cuda_lib).exists()
    {
        println!("cargo:rustc-link-arg=-Wl,-rpath,{cuda_lib}");
    }
}
