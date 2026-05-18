// TestSuite.cpp

#include "TestSuite.h"
#include "MerkleTree.h"
#include "HashUtils.h"
#include <chrono>
#include <iomanip>
#include <ostream>
#include <sstream>
#include <random>

namespace merkle {

// ── Registration and runner ───────────────────────────────────────────────────

void TestSuite::add(const std::string& name, TestFn fn) {
    tests_.emplace_back(name, std::move(fn));
}

void TestSuite::run_all(std::ostream& out) {
    results_.clear();
    out << "\n═══════════════════════════════════════════════════════════\n"
        << "  MERKLE INTEGRITY ENGINE — TEST SUITE\n"
        << "═══════════════════════════════════════════════════════════\n\n";

    for (auto& [name, fn] : tests_) {
        std::ostringstream diag;
        auto t0 = std::chrono::steady_clock::now();
        bool ok = false;
        try { ok = fn(diag); }
        catch (const std::exception& ex) {
            diag << "EXCEPTION: " << ex.what();
            ok = false;
        }
        auto t1 = std::chrono::steady_clock::now();
        double ms = std::chrono::duration<double,std::milli>(t1-t0).count();

        TestResult r{name, ok, ms, diag.str()};
        results_.push_back(r);

        out << (ok ? "  [PASS]" : "  [FAIL]")
            << "  " << std::left << std::setw(50) << name
            << std::fixed << std::setprecision(2) << ms << " ms";
        if (!ok && !r.message.empty()) out << "\n         └─ " << r.message;
        out << "\n";
    }
    out << "\n";
    print_summary(out);
}

void TestSuite::print_summary(std::ostream& out) const {
    std::size_t total  = results_.size();
    std::size_t passed = 0;
    for (const auto& r : results_) if (r.passed) ++passed;
    std::size_t failed = total - passed;

    out << "───────────────────────────────────────────────────────────\n"
        << "  Results: " << passed << "/" << total << " passed";
    if (failed > 0)
        out << "  (" << failed << " FAILED)";
    out << "\n"
        << "═══════════════════════════════════════════════════════════\n\n";
}

// ── Hash tests ────────────────────────────────────────────────────────────────

void TestSuite::register_hash_tests() {
    add("SHA-256 determinism (same input → same output)", [](std::ostream& d) {
        auto h1 = hash::sha256("hello world");
        auto h2 = hash::sha256("hello world");
        if (h1 != h2) { d << "got different hashes"; return false; }
        return true;
    });

    add("SHA-256 known vector (empty string)", [](std::ostream& d) {
        // FIPS 180-4 known answer: SHA-256("") =
        // e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        auto h = hash::sha256("");
        std::string expected = "e3b0c44298fc1c149afbf4c8996fb924"
                               "27ae41e4649b934ca495991b7852b855";
        if (h != expected) { d << "got: " << h; return false; }
        return true;
    });

    add("SHA-256 known vector (abc)", [](std::ostream& d) {
        auto h = hash::sha256("abc");
        std::string expected = "ba7816bf8f01cfea414140de5dae2223"
                               "b00361a396177a9cb410ff61f20015ad";
        if (h != expected) { d << "got: " << h; return false; }
        return true;
    });

    add("SHA-256 avalanche (1-bit change → different hash)", [](std::ostream& d) {
        auto h1 = hash::sha256("data");
        auto h2 = hash::sha256("daTA");
        if (h1 == h2) { d << "no avalanche"; return false; }
        return true;
    });

    add("Hash combine(L,R) != combine(R,L) (order matters)", [](std::ostream& d) {
        auto lr = hash::combine("left_hash", "right_hash");
        auto rl = hash::combine("right_hash", "left_hash");
        if (lr == rl) { d << "combine is commutative (should not be)"; return false; }
        return true;
    });

    add("Batch hash matches sequential", [](std::ostream& d) {
        std::vector<std::string> items{"alpha","beta","gamma","delta"};
        auto batch = hash::batch_hash(items);
        for (std::size_t i = 0; i < items.size(); ++i) {
            if (batch[i] != hash::sha256(items[i])) {
                d << "mismatch at index " << i; return false;
            }
        }
        return true;
    });
}

// ── Tree construction tests ───────────────────────────────────────────────────

void TestSuite::register_tree_construction_tests() {
    add("Single-leaf tree: root == leaf hash", [](std::ostream& d) {
        MerkleTree t;
        t.build({"only_leaf"});
        auto expected = hash::sha256("only_leaf");
        if (t.root_hash() != expected) {
            d << "root=" << t.root_hash() << " expected=" << expected;
            return false;
        }
        return true;
    });

    add("Two-leaf tree: root == combine(h0,h1)", [](std::ostream& d) {
        MerkleTree t;
        t.build({"a","b"});
        auto h0 = hash::sha256("a");
        auto h1 = hash::sha256("b");
        auto expected = hash::combine(h0, h1);
        if (t.root_hash() != expected) {
            d << "root mismatch"; return false;
        }
        return true;
    });

    add("Power-of-two leaf count (16)", [](std::ostream& d) {
        MerkleTree t;
        std::vector<std::string> items(16);
        for (int i = 0; i < 16; ++i) items[i] = "item" + std::to_string(i);
        t.build(items);
        if (t.root_hash().size() != 64) { d << "root length wrong"; return false; }
        auto m = t.metrics();
        if (m.tree_height != 5) { d << "height=" << m.tree_height; return false; }
        return true;
    });

    add("Odd leaf count (7)", [](std::ostream& d) {
        MerkleTree t;
        t.build({"a","b","c","d","e","f","g"});
        if (t.root_hash().empty()) { d << "empty root"; return false; }
        return true;
    });

    add("Tree metrics: leaf + internal == total", [](std::ostream& d) {
        MerkleTree t;
        std::vector<std::string> items(100);
        for (int i = 0; i < 100; ++i) items[i] = std::to_string(i);
        t.build(items);
        auto m = t.metrics();
        if (m.leaf_count + m.internal_count != m.total_nodes) {
            d << "leaf+internal=" << (m.leaf_count+m.internal_count)
              << " total=" << m.total_nodes;
            return false;
        }
        return true;
    });
}

// ── Proof tests ───────────────────────────────────────────────────────────────

void TestSuite::register_proof_tests() {
    add("Proof round-trip: first leaf", [](std::ostream& d) {
        MerkleTree t;
        std::vector<std::string> items(64);
        for (int i = 0; i < 64; ++i) items[i] = "leaf" + std::to_string(i);
        t.build(items);
        auto proof = t.generate_proof(0);
        if (!proof) { d << "no proof"; return false; }
        if (!t.verify_proof(*proof)) { d << "verify failed"; return false; }
        return true;
    });

    add("Proof round-trip: last leaf", [](std::ostream& d) {
        MerkleTree t;
        std::vector<std::string> items(64);
        for (int i = 0; i < 64; ++i) items[i] = "leaf" + std::to_string(i);
        t.build(items);
        auto proof = t.generate_proof(63);
        if (!proof || !t.verify_proof(*proof)) { d << "failed"; return false; }
        return true;
    });

    add("Proof round-trip: random 1000 leaves", [](std::ostream& d) {
        MerkleTree t;
        std::size_t n = 1000;
        std::vector<std::string> items(n);
        for (std::size_t i = 0; i < n; ++i) items[i] = "r" + std::to_string(i);
        t.build(items);
        std::mt19937 rng(99);
        std::uniform_int_distribution<std::size_t> dist(0, n-1);
        for (int attempt = 0; attempt < 50; ++attempt) {
            auto proof = t.generate_proof(dist(rng));
            if (!proof || !t.verify_proof(*proof)) {
                d << "failed at attempt " << attempt; return false;
            }
        }
        return true;
    });

    add("Tampered proof rejected", [](std::ostream& d) {
        MerkleTree t;
        std::vector<std::string> items(32);
        for (int i = 0; i < 32; ++i) items[i] = "item" + std::to_string(i);
        t.build(items);
        auto proof = t.generate_proof(5);
        if (!proof) { d << "no proof"; return false; }
        // Corrupt the leaf hash
        proof->leaf_hash[0] ^= 'X';
        if (t.verify_proof(*proof)) { d << "tampered proof accepted!"; return false; }
        return true;
    });

    add("Wrong root rejected in static verify", [](std::ostream& d) {
        MerkleTree t;
        t.build({"x","y","z"});
        auto proof = t.generate_proof(1);
        if (!proof) return false;
        if (MerkleTree::verify_proof(*proof, std::string(64, 'a'))) {
            d << "wrong root accepted"; return false;
        }
        return true;
    });
}

// ── Tamper detection tests ────────────────────────────────────────────────────

void TestSuite::register_tamper_detection_tests() {
    add("simulate_tamper changes root", [](std::ostream& d) {
        MerkleTree t;
        std::vector<std::string> items(128);
        for (int i = 0; i < 128; ++i) items[i] = "data" + std::to_string(i);
        t.build(items);
        auto tampered = t.simulate_tamper(64, "malicious_data");
        if (tampered == t.root_hash()) { d << "root unchanged after tamper"; return false; }
        return true;
    });

    add("simulate_tamper: original root still valid", [](std::ostream& d) {
        MerkleTree t;
        t.build({"a","b","c","d","e","f","g","h"});
        std::string orig = t.root_hash();
        t.simulate_tamper(3, "X"); // should not mutate tree
        if (t.root_hash() != orig) { d << "tree mutated"; return false; }
        return true;
    });

    add("Single-byte tamper detected across all leaves", [](std::ostream& d) {
        MerkleTree t;
        std::size_t n = 16;
        std::vector<std::string> items(n);
        for (std::size_t i = 0; i < n; ++i) items[i] = "block" + std::to_string(i);
        t.build(items);
        std::string orig = t.root_hash();
        for (std::size_t i = 0; i < n; ++i) {
            auto tampered = t.simulate_tamper(i, items[i] + "!");
            if (tampered == orig) { d << "tamper undetected at leaf " << i; return false; }
        }
        return true;
    });
}

// ── Edge-case tests ───────────────────────────────────────────────────────────

void TestSuite::register_edge_case_tests() {
    add("Empty tree: root_hash() throws", [](std::ostream& d) {
        MerkleTree t;
        t.build({});
        try { t.root_hash(); d << "no exception"; return false; }
        catch (...) { return true; }
    });

    add("Single byte data", [](std::ostream& d) {
        MerkleTree t;
        t.build({"x"});
        return t.root_hash().size() == 64;
    });

    add("Out-of-range proof index returns nullopt", [](std::ostream& d) {
        MerkleTree t;
        t.build({"a","b","c"});
        auto p = t.generate_proof(999);
        if (p.has_value()) { d << "should return nullopt"; return false; }
        return true;
    });

    add("Large dataset (100k leaves): build succeeds", [](std::ostream& d) {
        std::size_t n = 100'000;
        std::vector<std::string> items(n);
        for (std::size_t i = 0; i < n; ++i) items[i] = std::to_string(i);
        MerkleTree t;
        t.build(items);
        if (t.root_hash().size() != 64) { d << "bad root"; return false; }
        if (t.leaf_count() != n) { d << "wrong leaf count"; return false; }
        return true;
    });
}

// ── Determinism tests ─────────────────────────────────────────────────────────

void TestSuite::register_determinism_tests() {
    add("Deterministic root: same input → same root (rebuild)", [](std::ostream& d) {
        std::vector<std::string> items(1000);
        for (int i = 0; i < 1000; ++i) items[i] = "item_" + std::to_string(i);
        MerkleTree t1, t2;
        t1.build(items);
        t2.build(items);
        if (t1.root_hash() != t2.root_hash()) { d << "non-deterministic"; return false; }
        return true;
    });

    add("Different input order → different root", [](std::ostream& d) {
        std::vector<std::string> items{"alpha","beta","gamma","delta"};
        std::vector<std::string> shuffled{"delta","alpha","gamma","beta"};
        MerkleTree t1, t2;
        t1.build(items);
        t2.build(shuffled);
        if (t1.root_hash() == t2.root_hash()) {
            d << "order-independent (should not be)"; return false;
        }
        return true;
    });
}

// ── Stress tests ──────────────────────────────────────────────────────────────

void TestSuite::register_stress_tests(std::size_t n) {
    add("Stress: build tree with " + std::to_string(n) + " leaves",
        [n](std::ostream& d) {
        std::vector<std::string> items(n);
        for (std::size_t i = 0; i < n; ++i)
            items[i] = "stress_record_" + std::to_string(i);
        MerkleTree t;
        t.build(items);
        if (t.root_hash().size() != 64) { d << "bad root"; return false; }
        return true;
    });

    add("Stress: 100 random proofs on " + std::to_string(n) + "-leaf tree",
        [n](std::ostream& d) {
        std::vector<std::string> items(n);
        for (std::size_t i = 0; i < n; ++i)
            items[i] = "proof_record_" + std::to_string(i);
        MerkleTree t;
        t.build(items);
        std::mt19937_64 rng(12345);
        std::uniform_int_distribution<std::size_t> dist(0, n-1);
        for (int i = 0; i < 100; ++i) {
            auto proof = t.generate_proof(dist(rng));
            if (!proof || !t.verify_proof(*proof)) {
                d << "proof failed at sample " << i; return false;
            }
        }
        return true;
    });
}

} // namespace merkle
