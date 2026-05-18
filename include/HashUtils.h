#pragma once
#include <string>
#include <string_view>
#include <vector>

// ─────────────────────────────────────────────────────────────────────────────
//  HashUtils.h
//  SHA-256 hashing utilities used throughout the Merkle engine.
//
//  All functions are stateless and thread-safe.
//  Hex output is lowercase, 64 characters.
// ─────────────────────────────────────────────────────────────────────────────

namespace merkle::hash {

// Hash a single string → 64-char hex SHA-256 digest.
std::string sha256(std::string_view data);

// Hash two child hashes to produce a parent hash.
// Equivalent to sha256(left + right).
std::string combine(std::string_view left, std::string_view right);

// Batch hash: returns one digest per input string.
// Uses the same sequential SHA-256; caller may parallelise over batches.
std::vector<std::string> batch_hash(const std::vector<std::string>& items);

// Parallelised batch hash using std::thread.
// thread_count == 0 → hardware_concurrency().
std::vector<std::string> parallel_batch_hash(
    const std::vector<std::string>& items,
    unsigned int thread_count = 0);

// Throughput benchmark: hashes `count` synthetic strings and returns
// the elapsed wall-clock milliseconds.
double benchmark_hash_throughput(std::size_t count);

} // namespace merkle::hash
