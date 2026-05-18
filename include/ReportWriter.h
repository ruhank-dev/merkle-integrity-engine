#pragma once
#include "Benchmarker.h"
#include "MerkleTree.h"
#include "DataLoader.h"
#include "TestSuite.h"
#include <string>
#include <ostream>

// ─────────────────────────────────────────────────────────────────────────────
//  ReportWriter.h
//  Generates text and CSV reports from benchmark, tree, and test data.
//
//  All write_* methods return true on success.
// ─────────────────────────────────────────────────────────────────────────────

namespace merkle {

class ReportWriter {
public:
    explicit ReportWriter(const std::string& report_dir)
        : report_dir_(report_dir) {}

    // ── Individual reports ────────────────────────────────────────────────
    bool write_performance_report(const Benchmarker& bench,
                                  const std::string& filename = "performance_report.txt") const;

    bool write_scaling_report(const Benchmarker& bench,
                              const std::string& filename = "scaling_report.txt") const;

    bool write_parallel_report(const Benchmarker& bench,
                               const std::string& filename = "parallel_report.txt") const;

    bool write_tree_metrics(const TreeMetrics& m,
                            const std::string& filename = "tree_metrics.txt") const;

    bool write_dataset_stats(const DatasetStats& s,
                             const std::string& filename = "dataset_stats.txt") const;

    bool write_test_report(const TestSuite& suite,
                           const std::string& filename = "test_report.txt") const;

    bool write_large_scale_report(const DatasetStats& ds,
                                  const TreeMetrics& tm,
                                  const Benchmarker& bench,
                                  const std::string& root_hash,
                                  const std::string& filename = "large_scale_report.txt") const;

    // ── CSV exports ───────────────────────────────────────────────────────
    bool write_benchmark_csv(const Benchmarker& bench,
                             const std::string& filename = "benchmark_results.csv") const;

    // ── Full bundle ───────────────────────────────────────────────────────
    bool write_all(const Benchmarker& bench,
                   const TreeMetrics& tm,
                   const DatasetStats& ds,
                   const TestSuite& suite,
                   const std::string& root_hash) const;

private:
    std::string report_dir_;

    std::string full_path(const std::string& filename) const;
    static void write_horizontal_rule(std::ostream& out, const std::string& ch = "-", int width = 72);
    static void write_box_header(std::ostream& out, const std::string& title);
};

} // namespace merkle
