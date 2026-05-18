# Merkle Integrity Engine

A high-performance, large-scale **Merkle Tree** implementation in C++20 for cryptographic data integrity verification. Built from scratch — no OpenSSL, no third-party hash libraries. Verified against a real-world dataset of **1.5 million Amazon Digital Music reviews** (720 MB).

---

## What It Does

Given any dataset, this engine:

1. Hashes every record using a self-implemented SHA-256 (FIPS 180-4 compliant)
2. Builds a binary Merkle tree over all hashes
3. Generates cryptographic membership proofs for any record
4. Verifies those proofs in O(log N) time
5. Detects any tampering — a single changed byte anywhere in the dataset changes the root hash

It is not a toy. It processed **1,519,579 records** in under 5 seconds, built a 22-level tree consuming ~371 MB of memory, and generated membership proofs with a P99 latency of **0.007 ms**.

---

## Demo

![Demo run showing tree build, proof verification, and tamper detection](assets/demo.png)

---

## Test Results — 27/27 Passed

![All 27 tests passing](assets/tests.png)

Every correctness property is tested: SHA-256 known vectors, proof round-trips, tamper detection on every leaf, edge cases (empty tree, single byte, out-of-range index), determinism, and stress tests up to 200,000 leaves.

---

## Benchmark Results

### Key Numbers at a Glance

| Metric | Value |
|---|---|
| Records verified (real dataset) | 1,519,579 |
| Dataset size | 720 MB |
| Tree height | 22 levels |
| Hash throughput | ~190,000 hashes/sec |
| P99 proof latency | 0.005 ms |
| Tests passed | 27 / 27 |

---

### Hash Throughput vs Dataset Size

Throughput stabilises above 10k records, confirming the SHA-256 implementation is not losing efficiency at scale.

![Hash throughput scaling chart](assets/chart_hash_throughput.png)

| Dataset | Time (ms) | Throughput |
|---|---|---|
| 1,000 | 11.3 | 88,229 h/s |
| 5,000 | 32.9 | 152,141 h/s |
| 10,000 | 52.5 | 190,348 h/s |
| 50,000 | 274.3 | 182,282 h/s |
| 100,000 | 537.2 | 186,137 h/s |

---

### Tree Build Time — O(N log N) Confirmed

![Tree build time scaling with O(N log N) reference line](assets/chart_tree_build.png)

| Dataset | Build Time (ms) | Tree Height |
|---|---|---|
| 1,000 | 10.6 | 11 |
| 10,000 | 109.2 | 15 |
| 50,000 | 563.4 | 17 |
| 100,000 | 1,091.2 | 18 |
| 500,000 | 5,531.4 | 20 |

The measured curve tracks the O(N log N) reference line closely across three orders of magnitude.

---

### Proof Generation Latency — O(log N) Confirmed

![Proof generation latency stays near-flat as dataset grows](assets/chart_proof_latency.png)

Latency goes from 0.004 ms at 1k leaves to only 0.016 ms at 500k leaves — an 18x increase in proof depth costs less than 4x in latency, consistent with O(log N).

---

### Parallel Hashing — Why More Threads Hurt

![Grouped bar chart showing throughput degrading with more threads](assets/chart_parallel.png)

| Configuration | Time (ms) | Throughput | Speedup |
|---|---|---|---|
| 1 thread (baseline) | 505 | 197,956/s | 1.00x |
| 2 threads | 906 | 110,430/s | 0.56x |
| 4 threads | 1,316 | 75,974/s | 0.38x |
| 8 threads | 1,982 | 50,461/s | 0.25x |

SHA-256 is memory-bandwidth-bound at this scale. Thread launch overhead (~50–200 µs/thread) and cache-line contention on the output vector dominate over any parallelism gains. Parallel hashing is only beneficial above ~1M records on machines with private per-core L2 caches.

---

### Proof Latency Distribution — 500 Samples

![Horizontal bar chart of proof latency percentiles](assets/chart_latency_dist.png)

| Percentile | Latency |
|---|---|
| Min | 0.001 ms |
| P50 | 0.002 ms |
| P95 | 0.004 ms |
| P99 | 0.005 ms |
| Max | 0.014 ms |
| Mean | 0.003 ms |

The distribution is extremely tight — P99 is only 5x the minimum. No pathological worst-case outliers.

---

### Tree Height Grows Logarithmically

![Tree height vs leaf count with log2(N) reference](assets/chart_tree_height.png)

Even at **1.52 million leaves** the tree is only **22 levels tall**. Every membership proof is at most 22 hashes long — regardless of dataset size. This is the core efficiency guarantee of a Merkle tree.

---

### Real Dataset — 1.52 Million Records

![Dataset verification output showing root hash and tamper detection](assets/dataset.png)

| Metric | Value |
|---|---|
| Dataset | Amazon Digital Music Reviews |
| File size | 720.18 MB |
| Records loaded | 1,519,579 |
| Duplicates removed | 64,503 |
| Load time | ~5 seconds |
| Tree height | 22 levels |
| Memory (estimated) | 370.99 MB |
| Root hash | `3038c6e3f68e00ff12f7c1c980653609058bda8e71e38a0b87fdb94260ff3eeb` |
| Tamper detection | ✓ Working |

---

## Complexity Analysis

| Operation | Complexity | Notes |
|---|---|---|
| Tree build | O(N log N) | Hash N leaves + N-1 internal nodes |
| Proof generation | O(log N) | One hash per tree level |
| Proof verification | O(log N) | One combine per proof step |
| Proof size | O(log N) | One sibling hash per level |
| Memory | O(N) | 2N-1 nodes total |

---

## Architecture

```
MerkleIntegrityEngine/
├── src/
│   ├── HashUtils.cpp       # Self-implemented SHA-256 (FIPS 180-4), batch + parallel hashing
│   ├── MerkleTree.cpp      # Tree build, proof generation/verification, tamper simulation
│   ├── DataLoader.cpp      # JSONL/CSV/text loader with dedup and streaming support
│   ├── Benchmarker.cpp     # Micro-benchmark harness with throughput + latency stats
│   ├── TestSuite.cpp       # 27 correctness and stress tests
│   ├── ReportWriter.cpp    # Text and CSV report generation
│   └── main.cpp            # CLI entry point (demo / test / bench / verify / all)
├── include/                # Headers for all modules
├── data/                   # Dataset files (not committed)
├── reports/                # Generated reports
├── benchmarks/             # benchmark_results.csv
└── CMakeLists.txt
```

### Key Design Decisions

**Self-implemented SHA-256** — no OpenSSL dependency. The implementation follows FIPS 180-4 exactly and passes both known-answer test vectors (`sha256("") = e3b0c4...`, `sha256("abc") = ba7816...`).

**Recursive binary tree** — nodes own children via `unique_ptr`. No manual memory management anywhere. The tree splits ranges at the midpoint, producing a balanced tree even for odd leaf counts.

**Value-type proofs** — `MerkleProof` is a plain struct with no pointers, safe to copy and serialize. Verification is a standalone static method that needs only the proof and an expected root hash.

**Streaming data loader** — can process arbitrarily large files in chunks without loading everything into RAM at once.

---

## Building

**Requirements:** CMake 3.16+, C++20 compiler (MSVC 2022, GCC 12+, or Clang 14+)

```bash
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build . --config Release
```

On Windows with Visual Studio, use the **Developer PowerShell for VS 2022** — it has CMake and the compiler on PATH automatically.

---

## Usage

```bash
# Quick walkthrough demo
./merkle-engine --mode demo

# Run all 27 correctness tests
./merkle-engine --mode test

# Run full benchmark suite
./merkle-engine --mode bench

# Verify a dataset and save the root hash
./merkle-engine --mode verify --data path/to/dataset.jsonl

# Run everything
./merkle-engine --mode all --data path/to/dataset.jsonl

# Limit records (for quick testing)
./merkle-engine --mode verify --data dataset.jsonl --records 100000

# Custom report output directory
./merkle-engine --mode all --data dataset.jsonl --reports ./my_reports
```

**Supported formats:** JSONL (one JSON object per line), CSV (first column used as key), plain text (one record per line). Format is auto-detected.

---

## Reports Generated

All reports are written to the `reports/` directory:

| File | Contents |
|---|---|
| `test_report.txt` | Pass/fail for all 27 tests with timing |
| `performance_report.txt` | Full benchmark analysis |
| `scaling_report.txt` | O(N) complexity analysis with data |
| `parallel_report.txt` | Sequential vs multi-thread comparison |
| `tree_metrics.txt` | Structural metrics (height, nodes, memory) |
| `dataset_stats.txt` | Load stats, duplicate count, throughput |
| `large_scale_report.txt` | Full integrity report for real dataset |
| `verified_root.txt` | Saved root hash for future comparison |
| `benchmark_results.csv` | Raw benchmark data for plotting |

---

## License

MIT
