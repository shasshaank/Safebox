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
