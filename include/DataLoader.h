#pragma once
#include <string>
#include <vector>
#include <functional>
#include <cstdint>

// ─────────────────────────────────────────────────────────────────────────────
//  DataLoader.h
//  Loads and preprocesses datasets for the Merkle integrity engine.
//
//  Supports:
//    - JSONL / newline-delimited JSON (one record per line)
//    - Plain text (one record per line)
//    - CSV (first column used as the record identifier)
//
//  Streaming mode: loads chunks of `chunk_size` records at a time so that
//  arbitrarily large files can be processed without full RAM consumption.
// ─────────────────────────────────────────────────────────────────────────────

namespace merkle {

struct DatasetStats {
    std::string  filepath;
    std::size_t  file_size_bytes   = 0;
    double       file_size_mb      = 0.0;
    std::size_t  total_lines       = 0;
    std::size_t  valid_records     = 0;
    std::size_t  malformed_records = 0;
    std::size_t  duplicate_records = 0;
    double       avg_record_bytes  = 0.0;
    double       load_time_ms      = 0.0;
    double       preprocess_time_ms = 0.0;
};

class DataLoader {
public:
    // ── Configuration ─────────────────────────────────────────────────────
    void set_chunk_size(std::size_t n) { chunk_size_ = n; }
    void set_dedup(bool enabled)       { dedup_ = enabled; }
    void set_max_records(std::size_t n){ max_records_ = n; } // 0 = unlimited

    // ── Full load (fits in memory) ─────────────────────────────────────────
    // Returns all record strings; populates stats_.
    std::vector<std::string> load(const std::string& filepath);

    // ── Streaming load ─────────────────────────────────────────────────────
    // Calls callback(chunk) for each chunk of up to chunk_size_ records.
    // Returns aggregate stats on completion.
    using ChunkCallback = std::function<void(const std::vector<std::string>&)>;
    DatasetStats stream(const std::string& filepath, ChunkCallback callback);

    // ── Stats from last load() ─────────────────────────────────────────────
    const DatasetStats& stats() const { return stats_; }

private:
    std::size_t chunk_size_   = 50'000;
    bool        dedup_        = true;
    std::size_t max_records_  = 0;
    DatasetStats stats_;

    // Format-specific parsers (return normalised record string or "")
    static std::string parse_jsonl_line(const std::string& line);
    static std::string parse_csv_line(const std::string& line);
};

} // namespace merkle
