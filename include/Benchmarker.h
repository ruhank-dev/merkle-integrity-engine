#pragma once
#include <string>
#include <vector>
#include <chrono>
#include <functional>
#include <ostream>

// ─────────────────────────────────────────────────────────────────────────────
//  Benchmarker.h
//  Structured micro-benchmark harness for the Merkle integrity engine.
//
//  Measures wall-clock time with std::chrono::steady_clock.
//  Each BenchmarkResult captures: name, elapsed_ms, throughput, dataset_size,
//  thread_count, memory_bytes.
// ─────────────────────────────────────────────────────────────────────────────

namespace merkle {

struct BenchmarkResult {
    std::string  name;
    double       elapsed_ms      = 0.0;
    double       throughput      = 0.0;   // records/sec or hashes/sec
    std::size_t  dataset_size    = 0;
    unsigned int thread_count    = 1;
    std::size_t  memory_bytes    = 0;
    std::string  notes;
};

class Benchmarker {
public:
    // Time a callable once; stores result.
    template<typename Fn>
    BenchmarkResult& time(const std::string& name,
                          std::size_t dataset_size,
                          unsigned int threads,
                          Fn&& fn);

    // ── Suite runners ─────────────────────────────────────────────────────

    // Hash throughput at several dataset sizes.
    void run_hash_scaling(const std::vector<std::size_t>& sizes);

    // Tree build + proof at several dataset sizes.
    void run_tree_scaling(const std::vector<std::size_t>& sizes);

    // Sequential vs N-thread comparison at a fixed size.
    void run_parallel_comparison(std::size_t dataset_size,
                                 const std::vector<unsigned int>& thread_counts);

    // Proof latency distribution over many random proofs.
    void run_proof_latency(std::size_t leaf_count, std::size_t sample_count);

    // ── Reporting ─────────────────────────────────────────────────────────
    void print_scaling_table(std::ostream& out) const;
    void print_parallel_table(std::ostream& out) const;
    void print_proof_stats(std::ostream& out) const;
    void write_csv(const std::string& filepath) const;

    const std::vector<BenchmarkResult>& results() const { return results_; }

private:
    std::vector<BenchmarkResult> results_;
    std::vector<BenchmarkResult> parallel_results_;
    std::vector<double>          proof_latencies_ms_;

    static std::size_t current_rss_bytes();
};

// ── Template implementation ──────────────────────────────────────────────────
template<typename Fn>
BenchmarkResult& Benchmarker::time(const std::string& name,
                                   std::size_t dataset_size,
                                   unsigned int threads,
                                   Fn&& fn) {
    auto t0 = std::chrono::steady_clock::now();
    std::forward<Fn>(fn)();
    auto t1 = std::chrono::steady_clock::now();

    double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    double thr = (ms > 0.0) ? (dataset_size / (ms / 1000.0)) : 0.0;

    results_.push_back({name, ms, thr, dataset_size, threads,
                        current_rss_bytes(), ""});
    return results_.back();
}

} // namespace merkle
