// MerkleTree.cpp

#include "MerkleTree.h"
#include "HashUtils.h"
#include <fstream>
#include <stdexcept>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <algorithm>
#include <cmath>

namespace merkle {

// ── Build ────────────────────────────────────────────────────────────────────

void MerkleTree::build(const std::vector<std::string>& data_items) {
    if (data_items.empty()) {
        root_.reset();
        leaves_.clear();
        return;
    }

    // Hash every leaf
    leaves_ = hash::batch_hash(data_items);

    // Build tree top-down recursively
    root_ = build_subtree(leaves_, 0, leaves_.size());
}

std::unique_ptr<MerkleNode> MerkleTree::build_subtree(
    const std::vector<std::string>& hashes,
    std::size_t lo, std::size_t hi)
{
    if (hi - lo == 1) {
        return std::make_unique<MerkleNode>(hashes[lo], /*is_leaf=*/true);
    }

    std::size_t mid = lo + (hi - lo) / 2;
    auto left  = build_subtree(hashes, lo,  mid);
    auto right = build_subtree(hashes, mid, hi);

    auto parent = std::make_unique<MerkleNode>(
        hash::combine(left->hash, right->hash));
    parent->left  = std::move(left);
    parent->right = std::move(right);
    return parent;
}

// ── Root hash ────────────────────────────────────────────────────────────────

const std::string& MerkleTree::root_hash() const {
    if (!root_) throw std::runtime_error("MerkleTree: tree is empty");
    return root_->hash;
}

// ── Proof generation ─────────────────────────────────────────────────────────

std::optional<MerkleProof> MerkleTree::generate_proof(std::size_t idx) const {
    if (!root_ || idx >= leaves_.size()) return std::nullopt;

    MerkleProof proof;
    proof.leaf_hash  = leaves_[idx];
    proof.root_hash  = root_->hash;

    collect_proof(root_.get(), idx, 0, leaves_.size(), proof);
    return proof;
}

bool MerkleTree::collect_proof(const MerkleNode* node,
                                std::size_t target,
                                std::size_t lo, std::size_t hi,
                                MerkleProof& proof) const {
    if (hi - lo == 1) return true;  // leaf reached, path complete

    std::size_t mid = lo + (hi - lo) / 2;

    if (target < mid) {
        // target is in left subtree → sibling is right child
        // First recurse deeper (to get the leaf-level steps first)
        bool ok = collect_proof(node->left.get(), target, lo, mid, proof);
        // Then add this level's sibling
        ProofStep step;
        step.sibling_hash = node->right->hash;
        step.side         = Side::Right;
        proof.path.push_back(step);
        return ok;
    } else {
        // target is in right subtree → sibling is left child
        bool ok = collect_proof(node->right.get(), target, mid, hi, proof);
        ProofStep step;
        step.sibling_hash = node->left->hash;
        step.side         = Side::Left;
        proof.path.push_back(step);
        return ok;
    }
}

// ── Proof verification ───────────────────────────────────────────────────────

bool MerkleTree::verify_proof(const MerkleProof& proof) const {
    if (!root_) return false;
    return verify_proof(proof, root_->hash);
}

bool MerkleTree::verify_proof(const MerkleProof& proof,
                               const std::string& expected_root) {
    std::string current = proof.leaf_hash;

    for (const auto& step : proof.path) {
        if (step.side == Side::Right)
            current = hash::combine(current, step.sibling_hash);
        else
            current = hash::combine(step.sibling_hash, current);
    }
    return current == expected_root;
}

// ── Tampering simulation ─────────────────────────────────────────────────────

std::string MerkleTree::simulate_tamper(std::size_t leaf_index,
                                         const std::string& new_data) const {
    if (leaf_index >= leaves_.size())
        throw std::out_of_range("simulate_tamper: leaf_index out of range");

    // Create a copy of leaves and substitute
    std::vector<std::string> modified = leaves_;
    modified[leaf_index] = hash::sha256(new_data);

    // Rebuild a temporary tree and return its root
    MerkleTree tmp;
    // Build directly from already-hashed leaves by wrapping
    // (we skip re-hashing: build from raw leaves then replace)
    tmp.leaves_ = modified;
    tmp.root_   = tmp.build_subtree(modified, 0, modified.size());
    return tmp.root_->hash;
}

// ── Metrics ──────────────────────────────────────────────────────────────────

void MerkleTree::count_nodes(const MerkleNode* node,
                              std::size_t& internal,
                              std::size_t& height_out,
                              std::size_t depth) const {
    if (!node) return;
    height_out = std::max(height_out, depth);
    if (!node->is_leaf) {
        ++internal;
        count_nodes(node->left.get(),  internal, height_out, depth + 1);
        count_nodes(node->right.get(), internal, height_out, depth + 1);
    }
}

TreeMetrics MerkleTree::metrics() const {
    TreeMetrics m;
    if (!root_) return m;

    m.leaf_count = leaves_.size();

    std::size_t height = 0;
    count_nodes(root_.get(), m.internal_count, height, 1);
    m.tree_height  = height;
    m.total_nodes  = m.leaf_count + m.internal_count;
    m.avg_proof_length = (height > 0) ? static_cast<double>(height - 1) : 0.0;

    // Estimated memory: each node holds a 64-char hex string (64 bytes + SSO
    // overhead ~32 bytes) plus two pointers (16 bytes) + bool (1 byte + padding).
    // Round up to 128 bytes per node as a conservative estimate.
    m.memory_per_node = 128;
    m.total_memory    = m.total_nodes * m.memory_per_node;

    return m;
}

// ── Serialisation ─────────────────────────────────────────────────────────────

bool MerkleTree::save_root(const std::string& filepath) const {
    if (!root_) return false;
    std::ofstream f(filepath);
    if (!f) return false;

    std::time_t t = std::time(nullptr);
    char tbuf[32];
    std::strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", std::localtime(&t));

    f << "===========================================\n"
      << "MERKLE ROOT HASH\n"
      << "===========================================\n"
      << "Timestamp: " << tbuf << "\n"
      << "Records:   " << leaves_.size() << "\n"
      << "Root Hash: " << root_->hash << "\n"
      << "===========================================\n";
    return f.good();
}

bool MerkleTree::load_and_compare(const std::string& filepath) const {
    if (!root_) return false;
    std::ifstream f(filepath);
    if (!f) return false;

    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("Root Hash: ", 0) == 0) {
            std::string stored = line.substr(11);
            return stored == root_->hash;
        }
    }
    return false;
}

} // namespace merkle
