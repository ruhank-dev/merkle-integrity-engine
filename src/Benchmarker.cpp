// Benchmarker.cpp

#include "Benchmarker.h"
#include "MerkleTree.h"
#include "HashUtils.h"
#include <iostream>
#include <fstream>
#include <iomanip>
#include <algorithm>
#include <numeric>
#include <random>
#include <cmath>

#ifdef __linux__
#  include <fstream>
#endif
#ifdef _WIN32
#  include <windows.h>
#  include <psapi.h>
#endif

namespace merkle {

// ── Memory measurement ────────────────────────────────────────────────────────

std::size_t Benchmarker::current_rss_bytes() {
#ifdef __linux__
    std::ifstream f("/proc/self/status");
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("VmRSS:", 0) == 0) {
            std::size_t val = 0;
            std::istringstream ss(line.substr(6));
            ss >> val;
            return val * 1024; // kB → bytes
        }
    }
    return 0;
#elif defined(_WIN32)
    PROCESS_MEMORY_COUNTERS pmc{};
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc)))
        return pmc.WorkingSetSize;
    return 0;
#else
    return 0;
#endif
}

// ── Hash scaling ─────────────────────────────────────────────────────────────

void Benchmarker::run_hash_scaling(const std::vector<std::size_t>& sizes) {
    for (auto sz : sizes) {
        std::vector<std::string> items;
        items.reserve(sz);
        for (std::size_t i = 0; i < sz; ++i)
            items.push_back("record_" + std::to_string(i));

        auto& r = time("Hash Throughput", sz, 1, [&]() {
            for (const auto& item : items)
                (void)hash::sha256(item);
        });
        r.notes = std::to_string(static_cast<uint64_t>(r.throughput)) + " hashes/sec";
    }
}

// ── Tree scaling ─────────────────────────────────────────────────────────────

void Benchmarker::run_tree_scaling(const std::vector<std::size_t>& sizes) {
    for (auto sz : sizes) {
        std::vector<std::string> items;
        items.reserve(sz);
        for (std::size_t i = 0; i < sz; ++i)
            items.push_back("data_record_" + std::to_string(i));

        MerkleTree tree;
        auto& r = time("Tree Build", sz, 1, [&]() {
            tree.build(items);
        });
        r.notes = "height=" + std::to_string(tree.metrics().tree_height);

        // Proof generation
        if (sz > 0) {
            auto& pr = time("Proof Gen", sz, 1, [&]() {
                auto proof = tree.generate_proof(sz / 2);
                (void)proof;
            });
            pr.notes = "single proof, leaf=" + std::to_string(sz/2);
        }
    }
}

// ── Parallel comparison ───────────────────────────────────────────────────────

void Benchmarker::run_parallel_comparison(std::size_t dataset_size,
                                           const std::vector<unsigned int>& thread_counts) {
    std::vector<std::string> items;
    items.reserve(dataset_size);
    for (std::size_t i = 0; i < dataset_size; ++i)
        items.push_back("parallel_record_" + std::to_string(i));

    // Sequential baseline first
    {
        BenchmarkResult r;
        r.name         = "Sequential (1 thread)";
        r.dataset_size = dataset_size;
        r.thread_count = 1;
        auto t0 = std::chrono::steady_clock::now();
        (void)hash::batch_hash(items);
        auto t1 = std::chrono::steady_clock::now();
        r.elapsed_ms  = std::chrono::duration<double,std::milli>(t1-t0).count();
        r.throughput  = (r.elapsed_ms > 0) ? dataset_size / (r.elapsed_ms/1000.0) : 0;
        r.memory_bytes = current_rss_bytes();
        r.notes = "Baseline";
        parallel_results_.push_back(r);
    }

    double baseline_ms = parallel_results_.back().elapsed_ms;

    for (unsigned int tc : thread_counts) {
        if (tc <= 1) continue; // already done above
        BenchmarkResult r;
        r.name         = std::to_string(tc) + " threads";
        r.dataset_size = dataset_size;
        r.thread_count = tc;
        auto t0 = std::chrono::steady_clock::now();
        (void)hash::parallel_batch_hash(items, tc);
        auto t1 = std::chrono::steady_clock::now();
        r.elapsed_ms  = std::chrono::duration<double,std::milli>(t1-t0).count();
        r.throughput  = (r.elapsed_ms > 0) ? dataset_size / (r.elapsed_ms/1000.0) : 0;
        r.memory_bytes = current_rss_bytes();
        double speedup = baseline_ms / r.elapsed_ms;
        r.notes = "Speedup: " + [&](){
            std::ostringstream ss;
            ss << std::fixed << std::setprecision(2) << speedup << "x";
            return ss.str();
        }();
        parallel_results_.push_back(r);
    }
}

// ── Proof latency distribution ────────────────────────────────────────────────

void Benchmarker::run_proof_latency(std::size_t leaf_count, std::size_t sample_count) {
    std::vector<std::string> items;
    items.reserve(leaf_count);
    for (std::size_t i = 0; i < leaf_count; ++i)
        items.push_back("leaf_" + std::to_string(i));

    MerkleTree tree;
    tree.build(items);

    std::mt19937_64 rng(42);
    std::uniform_int_distribution<std::size_t> dist(0, leaf_count - 1);

    proof_latencies_ms_.clear();
    proof_latencies_ms_.reserve(sample_count);

    for (std::size_t i = 0; i < sample_count; ++i) {
        std::size_t idx = dist(rng);
        auto t0 = std::chrono::steady_clock::now();
        auto proof = tree.generate_proof(idx);
        auto t1 = std::chrono::steady_clock::now();
        proof_latencies_ms_.push_back(
            std::chrono::duration<double,std::milli>(t1-t0).count());
    }
}

// ── Reporting ────────────────────────────────────────────────────────────────

static std::string fmt_ms(double ms) {
    std::ostringstream ss;
    ss << std::fixed << std::setprecision(3) << ms;
    return ss.str();
}

static std::string fmt_thr(double t) {
    std::ostringstream ss;
    ss << std::fixed << std::setprecision(0) << t;
    return ss.str();
}

void Benchmarker::print_scaling_table(std::ostream& out) const {
    out << "\n┌─────────────────────────────────────────────────────────────────────┐\n";
    out <<   "│                     SCALING BENCHMARK RESULTS                       │\n";
    out <<   "└─────────────────────────────────────────────────────────────────────┘\n\n";
    out << std::left
        << std::setw(28) << "Operation"
        << std::setw(12) << "Dataset"
        << std::setw(14) << "Time (ms)"
        << std::setw(20) << "Throughput"
        << "Notes\n";
    out << std::string(88, '-') << "\n";
    for (const auto& r : results_) {
        out << std::left
            << std::setw(28) << r.name
            << std::setw(12) << r.dataset_size
            << std::setw(14) << fmt_ms(r.elapsed_ms)
            << std::setw(20) << (fmt_thr(r.throughput) + "/s")
            << r.notes << "\n";
    }
    out << "\n";
}

void Benchmarker::print_parallel_table(std::ostream& out) const {
    out << "\n┌─────────────────────────────────────────────────────────────────────┐\n";
    out <<   "│               PARALLEL vs SEQUENTIAL COMPARISON                     │\n";
    out <<   "└─────────────────────────────────────────────────────────────────────┘\n\n";

    out << "Note: Parallel speedup is often sub-linear for Merkle hashing because:\n"
        << "  • SHA-256 is memory-bandwidth-bound, not compute-bound at small sizes.\n"
        << "  • Thread launch overhead (~50-200µs/thread) dominates for fast ops.\n"
        << "  • Modern CPUs have per-core L1/L2 caches; multi-threaded hashing\n"
        << "    causes cache-line contention on shared output vectors.\n"
        << "  • The OS scheduler may time-slice threads inefficiently on ≤4-core VMs.\n\n";

    out << std::left
        << std::setw(28) << "Configuration"
        << std::setw(14) << "Time (ms)"
        << std::setw(20) << "Throughput"
        << "Notes\n";
    out << std::string(72, '-') << "\n";
    for (const auto& r : parallel_results_) {
        out << std::left
            << std::setw(28) << r.name
            << std::setw(14) << fmt_ms(r.elapsed_ms)
            << std::setw(20) << (fmt_thr(r.throughput) + "/s")
            << r.notes << "\n";
    }
    out << "\n";
}

void Benchmarker::print_proof_stats(std::ostream& out) const {
    if (proof_latencies_ms_.empty()) return;

    auto v = proof_latencies_ms_; // copy for sorting
    std::sort(v.begin(), v.end());

    double sum  = std::accumulate(v.begin(), v.end(), 0.0);
    double mean = sum / v.size();
    double p50  = v[v.size()/2];
    double p95  = v[static_cast<std::size_t>(v.size()*0.95)];
    double p99  = v[static_cast<std::size_t>(v.size()*0.99)];

    out << "\n┌─────────────────────────────────────────────────────┐\n";
    out <<   "│              PROOF LATENCY DISTRIBUTION              │\n";
    out <<   "└─────────────────────────────────────────────────────┘\n";
    out << "  Samples : " << v.size() << "\n"
        << "  Min     : " << fmt_ms(v.front()) << " ms\n"
        << "  P50     : " << fmt_ms(p50)       << " ms\n"
        << "  P95     : " << fmt_ms(p95)       << " ms\n"
        << "  P99     : " << fmt_ms(p99)       << " ms\n"
        << "  Max     : " << fmt_ms(v.back())  << " ms\n"
        << "  Mean    : " << fmt_ms(mean)      << " ms\n\n";
}

void Benchmarker::write_csv(const std::string& filepath) const {
    std::ofstream f(filepath);
    if (!f) return;
    f << "Operation,ElapsedMs,Throughput,DatasetSize,Threads,MemoryBytes,Notes\n";
    for (const auto& r : results_) {
        f << r.name << ","
          << r.elapsed_ms << ","
          << r.throughput << ","
          << r.dataset_size << ","
          << r.thread_count << ","
          << r.memory_bytes << ","
          << r.notes << "\n";
    }
    for (const auto& r : parallel_results_) {
        f << r.name << ","
          << r.elapsed_ms << ","
          << r.throughput << ","
          << r.dataset_size << ","
          << r.thread_count << ","
          << r.memory_bytes << ","
          << r.notes << "\n";
    }
}

} // namespace merkle
