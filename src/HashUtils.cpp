// HashUtils.cpp
// Portable SHA-256 implementation (no OpenSSL dependency).
// Algorithm follows FIPS 180-4.

#include "HashUtils.h"
#include <array>
#include <cstring>
#include <sstream>
#include <iomanip>
#include <thread>
#include <chrono>
#include <stdexcept>

namespace merkle::hash {

// ── SHA-256 constants ────────────────────────────────────────────────────────

static constexpr uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
    0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
    0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
    0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
    0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
    0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static inline uint32_t rotr(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

static std::array<uint8_t,32> sha256_raw(const uint8_t* data, std::size_t len) {
    // Initial hash values (first 32 bits of fractional parts of sqrt of first 8 primes)
    uint32_t h[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };

    // Pre-processing: padding
    std::size_t total = len;
    std::size_t block_count = (total + 8 + 64) / 64;
    std::vector<uint8_t> msg(block_count * 64, 0);
    std::memcpy(msg.data(), data, total);
    msg[total] = 0x80;
    uint64_t bit_len = static_cast<uint64_t>(total) * 8;
    for (int i = 0; i < 8; ++i)
        msg[block_count * 64 - 1 - i] = static_cast<uint8_t>(bit_len >> (i * 8));

    // Process each 512-bit block
    for (std::size_t b = 0; b < block_count; ++b) {
        uint32_t w[64];
        const uint8_t* blk = msg.data() + b * 64;
        for (int i = 0; i < 16; ++i) {
            w[i] = (uint32_t(blk[i*4])   << 24) |
                   (uint32_t(blk[i*4+1]) << 16) |
                   (uint32_t(blk[i*4+2]) <<  8) |
                   (uint32_t(blk[i*4+3]));
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15]>>3);
            uint32_t s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19)  ^ (w[i-2]>>10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }

        uint32_t a=h[0],b2=h[1],c=h[2],d=h[3],
                 e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1  = rotr(e,6)^rotr(e,11)^rotr(e,25);
            uint32_t ch  = (e&f)^(~e&g);
            uint32_t tmp1= hh + S1 + ch + K[i] + w[i];
            uint32_t S0  = rotr(a,2)^rotr(a,13)^rotr(a,22);
            uint32_t maj = (a&b2)^(a&c)^(b2&c);
            uint32_t tmp2= S0 + maj;
            hh=g; g=f; f=e; e=d+tmp1;
            d=c; c=b2; b2=a; a=tmp1+tmp2;
        }
        h[0]+=a; h[1]+=b2; h[2]+=c; h[3]+=d;
        h[4]+=e; h[5]+=f;  h[6]+=g; h[7]+=hh;
    }

    std::array<uint8_t,32> digest{};
    for (int i = 0; i < 8; ++i) {
        digest[i*4+0] = (h[i]>>24)&0xFF;
        digest[i*4+1] = (h[i]>>16)&0xFF;
        digest[i*4+2] = (h[i]>> 8)&0xFF;
        digest[i*4+3] = (h[i]    )&0xFF;
    }
    return digest;
}

static std::string to_hex(const std::array<uint8_t,32>& digest) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (auto byte : digest)
        oss << std::setw(2) << static_cast<int>(byte);
    return oss.str();
}

// ── Public API ───────────────────────────────────────────────────────────────

std::string sha256(std::string_view data) {
    auto d = sha256_raw(
        reinterpret_cast<const uint8_t*>(data.data()), data.size());
    return to_hex(d);
}

std::string combine(std::string_view left, std::string_view right) {
    std::string cat;
    cat.reserve(left.size() + right.size());
    cat.append(left);
    cat.append(right);
    return sha256(cat);
}

std::vector<std::string> batch_hash(const std::vector<std::string>& items) {
    std::vector<std::string> out;
    out.reserve(items.size());
    for (const auto& item : items)
        out.push_back(sha256(item));
    return out;
}

std::vector<std::string> parallel_batch_hash(
    const std::vector<std::string>& items,
    unsigned int thread_count)
{
    if (thread_count == 0)
        thread_count = std::thread::hardware_concurrency();
    if (thread_count == 0) thread_count = 4;

    std::size_t n = items.size();
    std::vector<std::string> out(n);

    std::size_t chunk = (n + thread_count - 1) / thread_count;
    std::vector<std::thread> threads;
    threads.reserve(thread_count);

    for (unsigned int t = 0; t < thread_count; ++t) {
        std::size_t lo = t * chunk;
        std::size_t hi = std::min(lo + chunk, n);
        if (lo >= hi) break;
        threads.emplace_back([&items, &out, lo, hi]() {
            for (std::size_t i = lo; i < hi; ++i)
                out[i] = sha256(items[i]);
        });
    }
    for (auto& th : threads) th.join();
    return out;
}

double benchmark_hash_throughput(std::size_t count) {
    // Generate synthetic strings once
    std::vector<std::string> items;
    items.reserve(count);
    for (std::size_t i = 0; i < count; ++i)
        items.push_back("benchmark_item_" + std::to_string(i));

    auto t0 = std::chrono::steady_clock::now();
    for (const auto& item : items)
        (void)sha256(item);
    auto t1 = std::chrono::steady_clock::now();

    return std::chrono::duration<double, std::milli>(t1 - t0).count();
}

} // namespace merkle::hash
