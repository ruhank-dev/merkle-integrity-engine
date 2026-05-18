// DataLoader.cpp

#include "DataLoader.h"
#include <fstream>
#include <sstream>
#include <chrono>
#include <unordered_set>
#include <algorithm>
#include <sys/stat.h>

namespace merkle {

// ── Helpers ──────────────────────────────────────────────────────────────────

static std::size_t file_size_bytes(const std::string& path) {
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0) return static_cast<std::size_t>(st.st_size);
    return 0;
}

// Trim leading/trailing whitespace
static std::string trim(const std::string& s) {
    auto b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return {};
    auto e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

std::string DataLoader::parse_jsonl_line(const std::string& line) {
    // Minimal validity check: must start with '{' or '[' after trimming
    auto t = trim(line);
    if (t.empty()) return {};
    if (t.front() != '{' && t.front() != '[') return {};
    // Return the trimmed line as the record string
    return t;
}

std::string DataLoader::parse_csv_line(const std::string& line) {
    // Use first comma-separated field as record key
    auto pos = line.find(',');
    auto field = (pos == std::string::npos) ? line : line.substr(0, pos);
    return trim(field);
}

// ── Full load ────────────────────────────────────────────────────────────────

std::vector<std::string> DataLoader::load(const std::string& filepath) {
    stats_ = DatasetStats{};
    stats_.filepath = filepath;

    std::size_t fsz = file_size_bytes(filepath);
    stats_.file_size_bytes = fsz;
    stats_.file_size_mb    = fsz / (1024.0 * 1024.0);

    std::ifstream f(filepath);
    if (!f) return {};

    auto t_load_start = std::chrono::steady_clock::now();

    // Detect format from first non-empty line
    bool is_jsonl = false;
    bool is_csv   = false;
    {
        std::streampos start = f.tellg();
        std::string peek;
        while (std::getline(f, peek)) {
            auto t = trim(peek);
            if (!t.empty()) {
                is_jsonl = (t.front() == '{' || t.front() == '[');
                is_csv   = !is_jsonl; // fallback
                break;
            }
        }
        f.clear();
        f.seekg(start);
    }

    std::vector<std::string> raw_records;
    std::string line;
    std::size_t total_bytes = 0;

    while (std::getline(f, line)) {
        ++stats_.total_lines;
        std::string rec;
        if (is_jsonl)      rec = parse_jsonl_line(line);
        else if (is_csv)   rec = parse_csv_line(line);
        else               rec = trim(line);

        if (rec.empty()) { ++stats_.malformed_records; continue; }
        total_bytes += rec.size();
        raw_records.push_back(std::move(rec));
        if (max_records_ > 0 && raw_records.size() >= max_records_) break;
    }

    auto t_load_end = std::chrono::steady_clock::now();
    stats_.load_time_ms = std::chrono::duration<double,std::milli>(
        t_load_end - t_load_start).count();

    // Deduplication
    auto t_pre_start = std::chrono::steady_clock::now();
    if (dedup_) {
        std::unordered_set<std::string> seen;
        seen.reserve(raw_records.size());
        std::vector<std::string> deduped;
        deduped.reserve(raw_records.size());
        for (auto& r : raw_records) {
            if (seen.insert(r).second)
                deduped.push_back(r);
            else
                ++stats_.duplicate_records;
        }
        raw_records = std::move(deduped);
    }
    auto t_pre_end = std::chrono::steady_clock::now();
    stats_.preprocess_time_ms = std::chrono::duration<double,std::milli>(
        t_pre_end - t_pre_start).count();

    stats_.valid_records = raw_records.size();
    stats_.avg_record_bytes = (stats_.valid_records > 0)
        ? (double)total_bytes / stats_.valid_records : 0.0;

    return raw_records;
}

// ── Streaming load ────────────────────────────────────────────────────────────

DatasetStats DataLoader::stream(const std::string& filepath, ChunkCallback callback) {
    stats_ = DatasetStats{};
    stats_.filepath = filepath;
    stats_.file_size_bytes = file_size_bytes(filepath);
    stats_.file_size_mb    = stats_.file_size_bytes / (1024.0 * 1024.0);

    std::ifstream f(filepath);
    if (!f) return stats_;

    auto t0 = std::chrono::steady_clock::now();
    std::vector<std::string> chunk;
    chunk.reserve(chunk_size_);
    std::string line;

    while (std::getline(f, line)) {
        ++stats_.total_lines;
        std::string rec = trim(line);
        if (rec.empty()) { ++stats_.malformed_records; continue; }
        chunk.push_back(std::move(rec));
        ++stats_.valid_records;

        if (chunk.size() >= chunk_size_) {
            callback(chunk);
            chunk.clear();
            chunk.reserve(chunk_size_);
        }
        if (max_records_ > 0 && stats_.valid_records >= max_records_) break;
    }
    if (!chunk.empty()) callback(chunk);

    auto t1 = std::chrono::steady_clock::now();
    stats_.load_time_ms = std::chrono::duration<double,std::milli>(t1 - t0).count();
    return stats_;
}

} // namespace merkle
