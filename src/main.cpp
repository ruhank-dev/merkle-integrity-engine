// main.cpp
// Merkle Integrity Engine — CLI entry point
//
// Usage:
//   merkle-engine [--mode MODE] [--data FILE] [--threads N] [--records N]
//
//   Modes:
//     demo          Quick demo (default)
//     test          Run full test suite
//     bench         Run full benchmark suite
//     verify FILE   Load dataset, build tree, save root
//     all           Run demo + tests + benchmarks

#include "MerkleTree.h"
#include "HashUtils.h"
#include "DataLoader.h"
#include "Benchmarker.h"
#include "TestSuite.h"
#include "ReportWriter.h"

#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include <algorithm>
#include <filesystem>

namespace fs = std::filesystem;

// ── Formatting helpers ────────────────────────────────────────────────────────

static void banner() {
    std::cout <<
        "\n"
        "┌─────────────────────────────────────────────────────────────────────┐\n"
        "│                                                                     │\n"
        "│   MERKLE INTEGRITY ENGINE  v1.0                                     │\n"
        "│   Large-Scale Merkle Tree Verification & Performance Analysis       │\n"
        "│                                                                     │\n"
        "└─────────────────────────────────────────────────────────────────────┘\n\n";
}

static void section(const std::string& title) {
    std::cout << "\n╔══════════════════════════════════════════════════════════╗\n"
              << "║  " << std::left << std::setw(56) << title << "║\n"
              << "╚══════════════════════════════════════════════════════════╝\n\n";
}

// ── Demo mode ─────────────────────────────────────────────────────────────────

void run_demo() {
    section("DEMO — Merkle Tree Walkthrough");

    // 1. Build a small tree
    std::vector<std::string> records;
    for (int i = 1; i <= 8; ++i)
        records.push_back("transaction_block_" + std::to_string(i));

    std::cout << "  Building Merkle tree from " << records.size() << " records...\n";
    merkle::MerkleTree tree;
    tree.build(records);

    std::cout << "  Root hash  : " << tree.root_hash() << "\n";

    auto m = tree.metrics();
    std::cout << "  Leaf nodes : " << m.leaf_count << "\n"
              << "  Internal   : " << m.internal_count << "\n"
              << "  Height     : " << m.tree_height << "\n"
              << "  Mem (est.) : " << m.total_memory << " bytes\n\n";

    // 2. Generate and verify a proof
    std::cout << "  Generating proof for leaf #3 (\"transaction_block_3\")...\n";
    auto proof = tree.generate_proof(2); // 0-indexed
    if (proof) {
        std::cout << "  Proof steps: " << proof->size() << "\n"
                  << "  Leaf hash  : " << proof->leaf_hash.substr(0,16) << "...\n";
        bool ok = tree.verify_proof(*proof);
        std::cout << "  Verification: " << (ok ? "✓ VALID" : "✗ INVALID") << "\n\n";
    }

    // 3. Tamper simulation
    std::cout << "  Simulating tamper on leaf #5...\n";
    std::string original_root = tree.root_hash();
    std::string tampered_root = tree.simulate_tamper(4, "forged_block");
    std::cout << "  Original root : " << original_root.substr(0,24) << "...\n"
              << "  Tampered root : " << tampered_root.substr(0,24) << "...\n"
              << "  Tamper detected: " << (original_root != tampered_root ? "✓ YES" : "✗ NO")
              << "\n\n";

    // 4. Save root
    fs::create_directories("reports");
    tree.save_root("reports/demo_root.txt");
    std::cout << "  Root hash saved to reports/demo_root.txt\n";
    bool match = tree.load_and_compare("reports/demo_root.txt");
    std::cout << "  Root comparison: " << (match ? "✓ MATCH" : "✗ MISMATCH") << "\n\n";
}

// ── Test mode ─────────────────────────────────────────────────────────────────

void run_tests(const std::string& report_dir) {
    section("TEST SUITE");

    merkle::TestSuite suite;
    suite.register_hash_tests();
    suite.register_tree_construction_tests();
    suite.register_proof_tests();
    suite.register_tamper_detection_tests();
    suite.register_edge_case_tests();
    suite.register_determinism_tests();
    suite.register_stress_tests(200'000);

    suite.run_all(std::cout);

    merkle::ReportWriter writer(report_dir);
    writer.write_test_report(suite, "test_report.txt");
    std::cout << "  Report saved to " << report_dir << "/test_report.txt\n";
}

// ── Benchmark mode ────────────────────────────────────────────────────────────

void run_benchmarks(const std::string& report_dir) {
    section("BENCHMARK SUITE");

    merkle::Benchmarker bench;

    // Hash scaling
    std::cout << "  [1/4] Hash throughput scaling...\n";
    bench.run_hash_scaling({1'000, 5'000, 10'000, 50'000, 100'000});

    // Tree scaling
    std::cout << "  [2/4] Tree build + proof scaling...\n";
    bench.run_tree_scaling({1'000, 10'000, 50'000, 100'000, 500'000});

    // Parallel comparison
    std::cout << "  [3/4] Sequential vs parallel hashing (100k records)...\n";
    bench.run_parallel_comparison(100'000, {1, 2, 4, 8});

    // Proof latency distribution
    std::cout << "  [4/4] Proof latency distribution (10k leaves, 500 samples)...\n";
    bench.run_proof_latency(10'000, 500);

    // Print
    bench.print_scaling_table(std::cout);
    bench.print_parallel_table(std::cout);
    bench.print_proof_stats(std::cout);

    // Write reports
    fs::create_directories(report_dir);
    merkle::ReportWriter writer(report_dir);
    writer.write_performance_report(bench);
    writer.write_scaling_report(bench);
    writer.write_parallel_report(bench);
    writer.write_benchmark_csv(bench, "benchmark_results.csv");
    std::cout << "  Reports saved to " << report_dir << "/\n";
}

// ── Verify mode (dataset file) ────────────────────────────────────────────────

void run_verify(const std::string& filepath, const std::string& report_dir,
                std::size_t max_records) {
    section("DATASET INTEGRITY VERIFICATION");

    std::cout << "  Loading: " << filepath << "\n";
    merkle::DataLoader loader;
    if (max_records > 0) loader.set_max_records(max_records);
    loader.set_dedup(true);

    auto records = loader.load(filepath);
    const auto& ds = loader.stats();

    std::cout << "  Records loaded : " << ds.valid_records << "\n"
              << "  Malformed      : " << ds.malformed_records << "\n"
              << "  Duplicates     : " << ds.duplicate_records << "\n"
              << "  File size      : " << std::fixed << std::setprecision(2)
                                       << ds.file_size_mb << " MB\n"
              << "  Load time      : " << ds.load_time_ms << " ms\n\n";

    if (records.empty()) {
        std::cerr << "  ✗ No valid records found.\n";
        return;
    }

    std::cout << "  Building Merkle tree...\n";
    merkle::Benchmarker bench;
    merkle::MerkleTree tree;

    bench.time("Tree Build", records.size(), 1, [&]() {
        tree.build(records);
    });
    auto tm = tree.metrics();

    std::cout << "  Root hash      : " << tree.root_hash() << "\n"
              << "  Tree height    : " << tm.tree_height << "\n"
              << "  Memory (est.)  : "
              << std::fixed << std::setprecision(1)
              << (tm.total_memory / (1024.0*1024.0)) << " MB\n\n";

    // Tamper test
    std::cout << "  Running tamper detection test...\n";
    std::string orig = tree.root_hash();
    std::string tampered = tree.simulate_tamper(0, "FORGED_DATA");
    std::cout << "  Tamper detection: "
              << (orig != tampered ? "✓ Working" : "✗ Failed") << "\n\n";

    // Save root
    fs::create_directories(report_dir);
    tree.save_root(report_dir + "/verified_root.txt");
    std::cout << "  Root saved to " << report_dir << "/verified_root.txt\n";

    // Reports
    merkle::TestSuite dummy;
    merkle::ReportWriter writer(report_dir);
    writer.write_large_scale_report(ds, tm, bench, tree.root_hash());
    writer.write_dataset_stats(ds);
    writer.write_tree_metrics(tm);
    std::cout << "  Reports saved to " << report_dir << "/\n";
}

// ── Main ──────────────────────────────────────────────────────────────────────

int main(int argc, char* argv[]) {
    banner();

    std::string mode        = "demo";
    std::string data_file;
    std::string report_dir  = "reports";
    std::size_t max_records = 0;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--mode"    && i+1 < argc) { mode       = argv[++i]; }
        else if (arg == "--data"    && i+1 < argc) { data_file  = argv[++i]; }
        else if (arg == "--reports" && i+1 < argc) { report_dir = argv[++i]; }
        else if (arg == "--records" && i+1 < argc) { max_records= std::stoull(argv[++i]); }
        else if (arg == "--help") {
            std::cout << "Usage: merkle-engine [--mode MODE] [--data FILE]\n"
                      << "                     [--reports DIR] [--records N]\n"
                      << "Modes: demo | test | bench | verify | all\n";
            return 0;
        }
    }

    fs::create_directories(report_dir);

    if      (mode == "demo")   { run_demo(); }
    else if (mode == "test")   { run_tests(report_dir); }
    else if (mode == "bench")  { run_benchmarks(report_dir); }
    else if (mode == "verify") {
        if (data_file.empty()) {
            std::cerr << "Error: --data FILE required for verify mode.\n";
            return 1;
        }
        run_verify(data_file, report_dir, max_records);
    }
    else if (mode == "all") {
        run_demo();
        run_tests(report_dir);
        run_benchmarks(report_dir);
        if (!data_file.empty())
            run_verify(data_file, report_dir, max_records);
    }
    else {
        std::cerr << "Unknown mode: " << mode << ". Use --help.\n";
        return 1;
    }

    std::cout << "\nDone. Reports written to: " << report_dir << "/\n\n";
    return 0;
}
