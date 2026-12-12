cmake_minimum_required(VERSION 3.22)
project(pqshift_native LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(PQSHIFT_DEPS_DIR "$ENV{PQSHIFT_DEPS_DIR}" CACHE PATH "Pinned dependency prefix")
set(PQSHIFT_OSSL_PROFILE "3.5.10" CACHE STRING "OpenSSL profile (3.5.10 or 4.1.1)")
set(PQSHIFT_OQS_PROFILE "dist" CACHE STRING "liboqs profile: dist (OQS_DIST_BUILD=ON) or native (OFF)")
option(PQSHIFT_ENABLE_GPU "Enable cuPQC CUDA verification backend" OFF)
set(PQSHIFT_SANITIZER "" CACHE STRING "Optional sanitizer: asan, ubsan, tsan")

if(PQSHIFT_OQS_PROFILE STREQUAL "native")
  set(OQS_ROOT "${PQSHIFT_DEPS_DIR}/liboqs-0.16.0-native")
else()
  set(OQS_ROOT "${PQSHIFT_DEPS_DIR}/liboqs-0.16.0")
endif()
set(OSSL_ROOT "${PQSHIFT_DEPS_DIR}/openssl-${PQSHIFT_OSSL_PROFILE}")
set(SECP_ROOT "${PQSHIFT_DEPS_DIR}/libsecp256k1")
set(GBENCH_ROOT "${PQSHIFT_DEPS_DIR}/gbenchmark-1.9.5")
set(CUDA_ROOT "${PQSHIFT_DEPS_DIR}/cuda-13.5.1")
set(CUPQC_ROOT "${PQSHIFT_DEPS_DIR}/cupqc-0.6.1")

if(EXISTS "${OSSL_ROOT}/lib64/libcrypto.a")
  set(OSSL_LIB "${OSSL_ROOT}/lib64/libcrypto.a")
else()
  set(OSSL_LIB "${OSSL_ROOT}/lib/libcrypto.a")
endif()

set(NATIVE_SOURCES
  src/oqs_adapter.cpp
  src/ossl_adapter.cpp
  src/secp_adapter.cpp
  src/batch_verify.cpp
)

if(PQSHIFT_ENABLE_GPU)
  set(NVCC_BIN "${CUDA_ROOT}/bin/nvcc")
  set(MLDSA_CU_OBJ "${CMAKE_CURRENT_BINARY_DIR}/mldsa_verify.cu.o")
  set(MLDSA_CU_DLINK "${CMAKE_CURRENT_BINARY_DIR}/mldsa_verify_dlink.o")
  add_custom_command(
    OUTPUT "${MLDSA_CU_OBJ}" "${MLDSA_CU_DLINK}"
    COMMAND "${NVCC_BIN}" -O3 -std=c++17 -arch=sm_89 -rdc=true -dlto --expt-relaxed-constexpr -DPQSHIFT_ENABLE_GPU=1
      "-I${CMAKE_CURRENT_SOURCE_DIR}/include"
      "-I${CUPQC_ROOT}/include"
      "-I${CUPQC_ROOT}/include/cupqc"
      "-I${CUDA_ROOT}/include"
      -c "${CMAKE_CURRENT_SOURCE_DIR}/gpu/mldsa_verify.cu" -o "${MLDSA_CU_OBJ}"
    COMMAND "${NVCC_BIN}" -dlink -O3 -arch=sm_89 -dlto
      "${MLDSA_CU_OBJ}"
      "${CUPQC_ROOT}/lib/libcupqc-pk.a"
      "${CUPQC_ROOT}/lib/libcupqc-hash.a"
      "${CUPQC_ROOT}/lib/libcupqc-ntt.a"
      -o "${MLDSA_CU_DLINK}"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/gpu/mldsa_verify.cu" "${CMAKE_CURRENT_SOURCE_DIR}/include/pqshift.h"
    COMMENT "Compiling and LTO device-linking mldsa_verify.cu for sm_89"
  )
  list(APPEND NATIVE_SOURCES gpu/gpu_api.cpp "${MLDSA_CU_OBJ}" "${MLDSA_CU_DLINK}")
  set_source_files_properties("${MLDSA_CU_OBJ}" "${MLDSA_CU_DLINK}" PROPERTIES EXTERNAL_OBJECT TRUE GENERATED TRUE)
endif()

add_library(pqshift_native STATIC ${NATIVE_SOURCES})
target_include_directories(pqshift_native PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
  "${OQS_ROOT}/include"
  "${OSSL_ROOT}/include"
  "${SECP_ROOT}/include"
)

target_compile_options(pqshift_native PRIVATE
  $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wpedantic>
)

if(PQSHIFT_ENABLE_GPU)
  target_compile_definitions(pqshift_native PRIVATE PQSHIFT_ENABLE_GPU=1)
  find_library(CUDART_LIB cudart HINTS "${CUDA_ROOT}/lib64" "${CUDA_ROOT}/targets/x86_64-linux/lib" REQUIRED)
  find_library(CUDADEVRT_LIB cudadevrt HINTS "${CUDA_ROOT}/lib64" "${CUDA_ROOT}/targets/x86_64-linux/lib" REQUIRED)

  add_executable(pqshift_gpu_tests tests/gpu_tests.cpp)
  target_include_directories(pqshift_gpu_tests PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${PQSHIFT_DEPS_DIR}/include"
    "${CUDA_ROOT}/include"
  )
  target_link_libraries(pqshift_gpu_tests PRIVATE
    pqshift_native
    "${CUPQC_ROOT}/lib/libcupqc-pk.a"
    "${CUPQC_ROOT}/lib/libcupqc-hash.a"
    "${CUPQC_ROOT}/lib/libcupqc-ntt.a"
    "${OQS_ROOT}/lib/liboqs.a"
    "${SECP_ROOT}/lib/libsecp256k1.a"
    "${OSSL_LIB}"
    "${CUDADEVRT_LIB}"
    "${CUDART_LIB}"
    pthread dl
  )
endif()

if(PQSHIFT_SANITIZER STREQUAL "asan")
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
elseif(PQSHIFT_SANITIZER STREQUAL "tsan")
  add_compile_options(-fsanitize=thread -fno-omit-frame-pointer)
  add_link_options(-fsanitize=thread)
endif()

# Native tests (KAT + differential + negative)
add_executable(pqshift_native_tests tests/native_tests.cpp)
target_include_directories(pqshift_native_tests PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
  "${PQSHIFT_DEPS_DIR}/include"
)
target_link_libraries(pqshift_native_tests PRIVATE
  pqshift_native
  "${OQS_ROOT}/lib/liboqs.a"
  "${SECP_ROOT}/lib/libsecp256k1.a"
  "${OSSL_LIB}"
  pthread dl
)

# Google Benchmark C++ runner (Section 12)
if(EXISTS "${GBENCH_ROOT}/lib/libbenchmark.a")
  add_executable(pqshift_cpp_bench bench/native_bench.cpp)
  target_include_directories(pqshift_cpp_bench PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${GBENCH_ROOT}/include"
  )
  target_link_libraries(pqshift_cpp_bench PRIVATE
    pqshift_native
    "${GBENCH_ROOT}/lib/libbenchmark.a"
    "${OQS_ROOT}/lib/liboqs.a"
    "${SECP_ROOT}/lib/libsecp256k1.a"
    "${OSSL_LIB}"
    pthread dl
  )
endif()

add_executable(pqshift_fuzz_abi tests/fuzz_abi.cpp)
target_compile_definitions(pqshift_fuzz_abi PRIVATE PQS_FUZZ_STANDALONE=1)
target_include_directories(pqshift_fuzz_abi PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(pqshift_fuzz_abi PRIVATE
  pqshift_native
  "${OQS_ROOT}/lib/liboqs.a"
  "${SECP_ROOT}/lib/libsecp256k1.a"
  "${OSSL_LIB}"
  pthread dl
)

if(PQSHIFT_OSSL_PROFILE STREQUAL "4.1.1")
  # OpenSSL 4.1.1 bundles XKCP Keccak AVX512VL symbols that overlap with liboqs 0.16.0 static lib.
  target_link_options(pqshift_native_tests PRIVATE -Wl,--allow-multiple-definition)
  target_link_options(pqshift_fuzz_abi PRIVATE -Wl,--allow-multiple-definition)
  if(TARGET pqshift_cpp_bench)
    target_link_options(pqshift_cpp_bench PRIVATE -Wl,--allow-multiple-definition)
  endif()
endif()
