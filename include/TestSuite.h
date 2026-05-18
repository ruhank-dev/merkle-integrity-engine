#pragma once
#include <string>
#include <vector>
#include <functional>
#include <ostream>

// ─────────────────────────────────────────────────────────────────────────────
//  TestSuite.h
//  Deterministic correctness and stress-test harness.
//
//  Tests are self-registering via REGISTER_TEST macro.
//  Each test returns bool (pass/fail) and writes diagnostics to a stream.
// ─────────────────────────────────────────────────────────────────────────────

namespace merkle {

struct TestResult {
    std::string name;
    bool        passed      = false;
    double      elapsed_ms  = 0.0;
    std::string message;     // failure details or extra info
};

class TestSuite {
public:
    using TestFn = std::function<bool(std::ostream&)>;

    void add(const std::string& name, TestFn fn);
    void run_all(std::ostream& out);

    // ── Pre-built test groups ──────────────────────────────────────────────

    // Hash determinism: same input → same output, different input → different.
    void register_hash_tests();

    // Single-leaf, two-leaf, power-of-two, odd-leaf-count trees.
    void register_tree_construction_tests();

    // Valid proof round-trip, tampered proof rejection.
    void register_proof_tests();

    // Insert corrupted bytes; verify detection.
    void register_tamper_detection_tests();

    // Empty data, single byte, 2^20 leaves.
    void register_edge_case_tests();

    // Deterministic: build same tree twice → same root.
    void register_determinism_tests();

    // Large dataset stress (configurable N).
    void register_stress_tests(std::size_t n = 500'000);

    const std::vector<TestResult>& results() const { return results_; }
    void print_summary(std::ostream& out) const;

private:
    std::vector<std::pair<std::string, TestFn>> tests_;
    std::vector<TestResult>                     results_;
};

} // namespace merkle
