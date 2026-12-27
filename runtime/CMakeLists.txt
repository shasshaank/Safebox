cmake_minimum_required(VERSION 3.20)
project(safebox_runtime LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(safebox_runtime STATIC
    src/process_launcher.cpp
    src/landlock.cpp
    src/seccomp.cpp
    src/resources.cpp
    src/rootfs.cpp
)
target_include_directories(safebox_runtime PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_options(safebox_runtime PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wshadow
)

add_executable(safebox-run
    src/main.cpp
)
target_link_libraries(safebox-run PRIVATE safebox_runtime)
target_compile_options(safebox-run PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wshadow
)

add_library(safebox_analysis STATIC
    src/git/repository.cpp
    src/git/change_set.cpp
    src/analysis/dependency_graph.cpp
    src/analysis/impact_analyzer.cpp
    src/provenance/test_provenance.cpp
    src/provenance/verification_plan.cpp
)
target_include_directories(safebox_analysis PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(safebox_analysis PUBLIC safebox_runtime)
target_compile_options(safebox_analysis PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wshadow
)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(Threads REQUIRED)

add_library(safebox_evidence STATIC
    src/util/json.cpp
    src/evidence/crypto.cpp
    src/policy/policy.cpp
    src/net/egress_proxy.cpp
    src/execution/test_runner.cpp
    src/evidence/evidence_builder.cpp
    src/evidence/evidence_serializer.cpp
    src/evidence/evidence_verifier.cpp
)
target_include_directories(safebox_evidence PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(safebox_evidence PUBLIC
    safebox_analysis
    OpenSSL::Crypto
    Threads::Threads
)
target_compile_options(safebox_evidence PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wshadow
)

add_library(safebox_lifecycle STATIC
    src/lifecycle/state.cpp
    src/lifecycle/snapshot.cpp
    src/lifecycle/wrap.cpp
    src/lifecycle/approval.cpp
    src/lifecycle/promoter.cpp
)
target_include_directories(safebox_lifecycle PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(safebox_lifecycle PUBLIC safebox_evidence)
target_compile_options(safebox_lifecycle PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wshadow
)

add_executable(safebox
    src/safebox_cli.cpp
)
target_link_libraries(safebox PRIVATE safebox_lifecycle)
target_compile_options(safebox PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wshadow
)

option(SAFEBOX_ENABLE_FUZZING "Build Clang libFuzzer targets with ASan/UBSan" OFF)
option(SAFEBOX_ENABLE_SANITIZERS "Build targets with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

if(SAFEBOX_ENABLE_SANITIZERS AND NOT SAFEBOX_ENABLE_FUZZING)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

add_executable(safebox_fuzz
    src/fuzz/safebox_fuzz.cpp
)
target_link_libraries(safebox_fuzz PRIVATE safebox_lifecycle)
target_compile_options(safebox_fuzz PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wshadow
)

foreach(fuzz_target safebox_fuzz_parser safebox_fuzz_paths safebox_fuzz_evidence)
    add_executable(${fuzz_target}
        src/fuzz/${fuzz_target}.cpp
    )
    target_link_libraries(${fuzz_target} PRIVATE safebox_lifecycle)
    target_compile_options(${fuzz_target} PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wshadow
    )
    if(SAFEBOX_ENABLE_FUZZING)
        target_compile_definitions(${fuzz_target} PRIVATE SAFEBOX_LIBFUZZER=1)
        target_compile_options(${fuzz_target} PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
        target_link_options(${fuzz_target} PRIVATE -fsanitize=fuzzer,address,undefined)
    endif()
endforeach()
