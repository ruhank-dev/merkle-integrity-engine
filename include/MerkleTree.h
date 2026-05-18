#pragma once
#include <string>
#include <vector>
#include <memory>
#include <optional>
#include <cstdint>

// ─────────────────────────────────────────────────────────────────────────────
//  MerkleTree.h
//  Core Merkle tree data structures and interface.
//
//  Design philosophy:
//    - Nodes own their children (unique_ptr); no manual memory management.
//    - Proof objects are value types — copy-safe, serialisable.
//    - All public methods are const-correct.
// ─────────────────────────────────────────────────────────────────────────────

namespace merkle {

// ── Proof step: one sibling hash + direction ──────────────────────────────
enum class Side : uint8_t { Left = 0, Right = 1 };

struct ProofStep {
    std::string sibling_hash;
    Side        side;           // which side the sibling sits on
};

// ── Full membership proof for one leaf ────────────────────────────────────
struct MerkleProof {
    std::string              leaf_hash;
    std::vector<ProofStep>   path;        // bottom → root
    std::string              root_hash;   // expected root

    // Convenience
    std::size_t  size()  const noexcept { return path.size(); }
    bool         empty() const noexcept { return path.empty(); }
};

// ── Tree-level structural metrics ─────────────────────────────────────────
struct TreeMetrics {
    std::size_t leaf_count        = 0;
    std::size_t internal_count    = 0;
    std::size_t total_nodes       = 0;
    std::size_t tree_height       = 0;
    double      avg_proof_length  = 0.0;
    std::size_t memory_per_node   = 0;   // bytes (estimated)
    std::size_t total_memory      = 0;   // bytes (estimated)
};

// ── Internal node representation ──────────────────────────────────────────
struct MerkleNode {
    std::string                  hash;
    std::unique_ptr<MerkleNode>  left;
    std::unique_ptr<MerkleNode>  right;
    bool                         is_leaf = false;

    explicit MerkleNode(std::string h, bool leaf = false)
        : hash(std::move(h)), is_leaf(leaf) {}
};

// ── The tree ──────────────────────────────────────────────────────────────
class MerkleTree {
public:
    MerkleTree() = default;

    // Build from pre-hashed leaf strings (hex digests or raw data).
    // Data items are hashed internally; pass raw strings.
    void build(const std::vector<std::string>& data_items);

    // ── Query ──────────────────────────────────────────────────────────────
    const std::string& root_hash()   const;
    bool               empty()       const noexcept { return !root_; }
    std::size_t        leaf_count()  const noexcept { return leaves_.size(); }

    // Generate proof for item at index (0-based).
    std::optional<MerkleProof> generate_proof(std::size_t leaf_index) const;

    // Verify a proof against this tree's root.
    bool verify_proof(const MerkleProof& proof) const;

    // Static: verify a proof against an arbitrary root hash.
    static bool verify_proof(const MerkleProof& proof,
                             const std::string&  expected_root);

    // ── Metrics ───────────────────────────────────────────────────────────
    TreeMetrics metrics() const;

    // ── Tampering simulation ───────────────────────────────────────────────
    // Returns the modified root hash (does not mutate tree).
    std::string simulate_tamper(std::size_t leaf_index,
                                const std::string& new_data) const;

    // ── Serialisation ─────────────────────────────────────────────────────
    bool save_root(const std::string& filepath) const;
    bool load_and_compare(const std::string& filepath) const;

private:
    std::unique_ptr<MerkleNode>  root_;
    std::vector<std::string>     leaves_;  // hashed leaf values (in order)

    // Recursive build helpers
    std::unique_ptr<MerkleNode> build_subtree(
        const std::vector<std::string>& hashes,
        std::size_t lo, std::size_t hi);

    // Recursive proof builder
    bool collect_proof(const MerkleNode* node,
                       std::size_t target_index,
                       std::size_t lo, std::size_t hi,
                       MerkleProof& proof) const;

    // Metric helpers
    void count_nodes(const MerkleNode* node,
                     std::size_t& internal,
                     std::size_t& height_out,
                     std::size_t depth) const;
};

} // namespace merkle
