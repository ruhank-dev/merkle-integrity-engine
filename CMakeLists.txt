cmake_minimum_required(VERSION 3.16)
project(MerkleIntegrityEngine VERSION 1.0.0 LANGUAGES CXX)

# ── Standard ──────────────────────────────────────────────────────────────────
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ── Build type default ────────────────────────────────────────────────────────
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# ── Compiler warnings ─────────────────────────────────────────────────────────
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  add_compile_options(-Wall -Wextra -Wpedantic -Wno-unused-parameter)
  if(CMAKE_BUILD_TYPE STREQUAL "Release")
    add_compile_options(-O3 -march=native)
  endif()
elseif(MSVC)
  add_compile_options(/W4 /permissive-)
  if(CMAKE_BUILD_TYPE STREQUAL "Release")
    add_compile_options(/O2 /arch:AVX2)
  endif()
endif()

# ── Threads ───────────────────────────────────────────────────────────────────
find_package(Threads REQUIRED)

# ── Source files ──────────────────────────────────────────────────────────────
set(ENGINE_SOURCES
    src/HashUtils.cpp
    src/MerkleTree.cpp
    src/DataLoader.cpp
    src/Benchmarker.cpp
    src/TestSuite.cpp
    src/ReportWriter.cpp
)

# ── Static library ────────────────────────────────────────────────────────────
add_library(merkle_engine STATIC ${ENGINE_SOURCES})
target_include_directories(merkle_engine PUBLIC include)
target_link_libraries(merkle_engine PUBLIC Threads::Threads)

# ── Executable ────────────────────────────────────────────────────────────────
add_executable(merkle-engine src/main.cpp)
target_link_libraries(merkle-engine PRIVATE merkle_engine)

# ── Install ───────────────────────────────────────────────────────────────────
install(TARGETS merkle-engine DESTINATION bin)
install(DIRECTORY include/ DESTINATION include/merkle-engine)

# ── Summary ───────────────────────────────────────────────────────────────────
message(STATUS "Build type  : ${CMAKE_BUILD_TYPE}")
message(STATUS "C++ standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "Compiler    : ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
