#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace fs = std::filesystem;

class SHA256 {
public:
    SHA256() { reset(); }

    // Feed the algorithm data in chunks (suitable for large files)
    void update(const uint8_t* data, size_t len) {
        totalLen_ += len;
        while (len > 0) {
            // Fill the buffer up to 64 bytes, then process it
            size_t space = 64 - bufLen_;
            size_t take = std::min(space, len);
            std::copy(data, data + take, buffer_ + bufLen_);
            bufLen_ += take;
            data += take;
            len -= take;
            if (bufLen_ == 64) {
                transform(buffer_);
                bufLen_ = 0;
            }
        }
    }

    // Finish the computation (padding) and return the hash as a hex string
    std::string finalHex() {
        uint64_t bitLen = totalLen_ * 8;
        buffer_[bufLen_++] = 0x80;  // a single 1 bit followed by zeros
        if (bufLen_ > 56) {
            while (bufLen_ < 64) buffer_[bufLen_++] = 0;
            transform(buffer_);
            bufLen_ = 0;
        }
        while (bufLen_ < 56) buffer_[bufLen_++] = 0;
        for (int i = 7; i >= 0; --i) buffer_[bufLen_++] = (bitLen >> (i * 8)) & 0xff;
        transform(buffer_);

        std::ostringstream out;
        for (uint32_t s : state_) out << std::hex << std::setw(8) << std::setfill('0') << s;
        return out.str();
    }

private:
    uint32_t state_[8];
    uint8_t buffer_[64];
    size_t bufLen_ = 0;
    uint64_t totalLen_ = 0;

    void reset() {
        // Fixed initial values from the SHA-256 specification
        const uint32_t init[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
        std::copy(init, init + 8, state_);
    }

    static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

    void transform(const uint8_t* block) {
        static const uint32_t K[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

        // 1) Convert the 64 bytes into 16 32-bit words, then expand them to 64 words
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = (uint32_t(block[i * 4]) << 24) | (uint32_t(block[i * 4 + 1]) << 16) |
                   (uint32_t(block[i * 4 + 2]) << 8) | uint32_t(block[i * 4 + 3]);
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        // 2) 64 rounds that mix the 8 variables
        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = h + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }

        // 3) Add the result back into the state
        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
    }
};

// Read the file in 1 MB chunks (not all at once) so RAM doesn't fill up
// if the file is, say, a 4 GB video.
std::string hashFile(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return "";  // e.g. no read permission
    SHA256 sha;
    std::vector<uint8_t> buf(1 << 20);
    while (file) {
        file.read(reinterpret_cast<char*>(buf.data()), buf.size());
        std::streamsize got = file.gcount();
        if (got > 0) sha.update(buf.data(), static_cast<size_t>(got));
    }
    return sha.finalHex();
}

// Convert bytes to a human-readable form (KB / MB / GB)
std::string humanSize(uintmax_t bytes) {
    const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    double size = static_cast<double>(bytes);
    int u = 0;
    while (size >= 1024 && u < 4) { size /= 1024; ++u; }
    std::ostringstream out;
    out << std::fixed << std::setprecision(u == 0 ? 0 : 2) << size << " " << units[u];
    return out.str();
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <folder> [--threads N]\n";
        return 1;
    }
    fs::path root = argv[1];
    unsigned numThreads = std::max(1u, std::thread::hardware_concurrency());
    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--threads" && i + 1 < argc) numThreads = std::max(1, std::stoi(argv[++i]));
    }
    if (!fs::is_directory(root)) {
        std::cerr << "Error: '" << root.string() << "' is not a folder\n";
        return 1;
    }

    auto startTime = std::chrono::steady_clock::now();

    // -------- Step 1: walk the folder and group files by size --------
    std::unordered_map<uintmax_t, std::vector<fs::path>> bySize;
    size_t totalFiles = 0;
    std::error_code ec;  // we use error_code so one problematic file doesn't stop the program
    for (auto it = fs::recursive_directory_iterator(root, fs::directory_options::skip_permission_denied, ec);
         it != fs::recursive_directory_iterator(); it.increment(ec)) {
        if (ec) { ec.clear(); continue; }
        std::error_code e2;
        if (!it->is_regular_file(e2) || it->is_symlink(e2)) continue;  // ignore symlinks
        uintmax_t size = it->file_size(e2);
        if (e2 || size == 0) continue;  // empty files are all "identical", so there's no point
        bySize[size].push_back(it->path());
        ++totalFiles;
    }

    // -------- Step 2: keep only files that have a "twin" with the same size --------
    std::vector<std::pair<fs::path, uintmax_t>> candidates;
    for (auto& [size, paths] : bySize)
        if (paths.size() > 1)
            for (auto& p : paths) candidates.emplace_back(p, size);

    std::cout << "Scanned " << totalFiles << " files, " << candidates.size()
              << " need hashing (same size as another file)\n";

    // -------- Step 3: compute hashes in parallel --------
    std::vector<std::string> hashes(candidates.size());
    std::atomic<size_t> nextIndex{0};  // atomic so threads can grab work without conflicting
    auto worker = [&]() {
        while (true) {
            size_t i = nextIndex.fetch_add(1);  // each thread takes "the next number in line"
            if (i >= candidates.size()) break;
            hashes[i] = hashFile(candidates[i].first);  // each thread writes only to its own slot => no race
        }
    };
    std::vector<std::thread> threads;
    for (unsigned t = 0; t < numThreads; ++t) threads.emplace_back(worker);
    for (auto& t : threads) t.join();

    // -------- Step 4: group by hash and print the duplicates --------
    std::map<std::string, std::vector<size_t>> byHash;
    for (size_t i = 0; i < candidates.size(); ++i)
        if (!hashes[i].empty()) byHash[hashes[i]].push_back(i);

    uintmax_t wasted = 0;
    size_t groupCount = 0;
    for (auto& [hash, idxs] : byHash) {
        if (idxs.size() < 2) continue;
        ++groupCount;
        uintmax_t size = candidates[idxs[0]].second;
        wasted += size * (idxs.size() - 1);  // one copy has to stay, the rest is extra
        std::cout << "\n[" << humanSize(size) << " x " << idxs.size() << "]  sha256=" << hash.substr(0, 12) << "...\n";
        for (size_t i : idxs) std::cout << "   " << candidates[i].first.string() << "\n";
    }

    double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - startTime).count();
    std::cout << "\n==============================\n"
              << "Duplicate groups : " << groupCount << "\n"
              << "Wasted space     : " << humanSize(wasted) << "\n"
              << "Threads used     : " << numThreads << "\n"
              << "Time             : " << std::fixed << std::setprecision(2) << secs << " s\n";
    return 0;
}