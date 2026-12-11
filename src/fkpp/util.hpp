// Small process / filesystem / concurrency utilities used by both binaries.
#pragma once
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <functional>
#include <queue>
#include <filesystem>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>

namespace fkpp {

namespace fs = std::filesystem;

// Read-only mmap of a regular file. Used by the batch verifier's binary
// container path so 100k frames can be parsed as views into one mapping
// instead of copying every frame into its own string. The mapping is freed
// on destruction; sharing one instance via shared_ptr keeps it alive until
// the last queued frame task has finished.
struct MappedFile {
    void* base = nullptr;
    size_t size = 0;
    int fd = -1;

    MappedFile() = default;
    explicit MappedFile(const std::string& path) {
        fd = ::open(path.c_str(), O_RDONLY);
        if (fd < 0) throw std::runtime_error("cannot open (mmap): " + path);
        struct stat st{};
        if (::fstat(fd, &st) != 0) {
            ::close(fd); fd = -1;
            throw std::runtime_error("fstat failed: " + path);
        }
        size = (size_t)st.st_size;
        if (size != 0) {
            base = ::mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
            if (base == MAP_FAILED) {
                base = nullptr;
                ::close(fd); fd = -1;
                throw std::runtime_error("mmap failed: " + path);
            }
        }
    }
    ~MappedFile() {
        if (base && size) ::munmap(base, size);
        if (fd >= 0) ::close(fd);
    }
    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;

    const char* data() const { return static_cast<const char*>(base); }
    std::string_view view(size_t off, size_t len) const {
        if (off + len > size) throw std::runtime_error("mapped view out of range");
        return std::string_view(data() + off, len);
    }
};

inline std::string readFile(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open file: " + p.string());
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

inline void writeFile(const fs::path& p, const std::string& data) {
    fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("cannot write file: " + p.string());
    out.write(data.data(), (std::streamsize)data.size());
    if (!out) throw std::runtime_error("write failed: " + p.string());
}

inline bool fileExists(const fs::path& p) {
    std::error_code ec;
    return fs::exists(p, ec);
}

inline uint64_t nowNanos() {
    return (uint64_t)std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

// Peak resident set size of this process, in bytes (Linux ru_maxrss is KiB).
inline uint64_t peakRssBytes() {
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0) return (uint64_t)ru.ru_maxrss * 1024ULL;
    return 0;
}

// Current RSS from /proc/self/status (VmRSS), bytes.
inline uint64_t currentRssBytes() {
    std::ifstream in("/proc/self/status");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("VmRSS:", 0) == 0) {
            long kb = 0;
            std::sscanf(line.c_str(), "VmRSS: %ld kB", &kb);
            return (uint64_t)kb * 1024ULL;
        }
    }
    return 0;
}

// Detect available CPU quota: cgroup v2 cpu.max, cgroup v1 cpu.cfs_quota_us /
// cpu.cfs_period_us, cpuset, then hardware concurrency. Returns >= 1.
inline unsigned detectJobs(unsigned requested = 0) {
    if (requested > 0) return requested;
    unsigned hw = std::thread::hardware_concurrency();
    if (hw == 0) hw = 1;
    // cgroup v2
    {
        std::ifstream in("/sys/fs/cgroup/cpu.max");
        if (in) {
            std::string quota, period;
            in >> quota >> period;
            if (quota != "max" && !period.empty()) {
                long q = std::stol(quota), p = std::stol(period);
                if (q > 0 && p > 0) return std::max(1u, (unsigned)((q + p - 1) / p));
            }
        }
    }
    // cgroup v1
    {
        std::ifstream qf("/sys/fs/cgroup/cpu/cpu.cfs_quota_us");
        std::ifstream pf("/sys/fs/cgroup/cpu/cpu.cfs_period_us");
        long q = -1, p = 100000;
        if (qf) qf >> q;
        if (pf) pf >> p;
        if (q > 0 && p > 0) return std::max(1u, (unsigned)((q + p - 1) / p));
    }
    // cpuset
    {
        std::ifstream in("/sys/fs/cgroup/cpuset/cpuset.cpus.effective");
        if (!in) in.open("/sys/fs/cgroup/cpuset/cpuset.cpus");
        if (in) {
            std::string s; std::getline(in, s);
            unsigned count = 0;
            size_t i = 0;
            while (i < s.size()) {
                size_t dash = s.find('-', i);
                size_t comma = s.find(',', i);
                if (dash != std::string::npos && dash < comma) {
                    int a = std::stoi(s.substr(i, dash - i));
                    size_t end = (comma == std::string::npos ? s.size() : comma);
                    int b = std::stoi(s.substr(dash + 1, end - dash - 1));
                    count += (unsigned)(b - a + 1);
                    i = end + 1;
                } else {
                    size_t end = (comma == std::string::npos ? s.size() : comma);
                    if (end > i) ++count;
                    i = end + 1;
                }
            }
            if (count > 0) return std::min(hw, count);
        }
    }
    const char* env = std::getenv("FKPP_JOBS");
    if (env && *env) {
        int j = std::atoi(env);
        if (j > 0) return (unsigned)j;
    }
    return hw;
}

// Minimal fixed-size worker pool for independent certificate verification.
class ThreadPool {
public:
    explicit ThreadPool(unsigned n) {
        if (n == 0) n = 1;
        workers_.reserve(n);
        for (unsigned i = 0; i < n; ++i)
            workers_.emplace_back([this] { workerLoop(); });
    }
    ~ThreadPool() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& t : workers_) if (t.joinable()) t.join();
    }
    template <class F>
    void submit(F&& job) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            jobs_.push(std::function<void()>(std::forward<F>(job)));
        }
        cv_.notify_one();
    }
    void waitIdle() {
        std::unique_lock<std::mutex> lk(mu_);
        doneCv_.wait(lk, [&] { return jobs_.empty() && active_ == 0; });
    }
    unsigned workerCount() const { return (unsigned)workers_.size(); }
private:
    void workerLoop() {
        while (true) {
            std::function<void()> job;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait(lk, [&] { return stop_ || !jobs_.empty(); });
                if (stop_ && jobs_.empty()) return;
                job = std::move(jobs_.front());
                jobs_.pop();
                ++active_;
            }
            try { job(); } catch (...) { /* jobs must handle their own errors */ }
            {
                std::lock_guard<std::mutex> lk(mu_);
                --active_;
                if (jobs_.empty() && active_ == 0) doneCv_.notify_all();
            }
        }
    }
    std::vector<std::thread> workers_;
    std::mutex mu_;
    std::condition_variable cv_, doneCv_;
    std::queue<std::function<void()>> jobs_;
    bool stop_ = false;
    unsigned active_ = 0;
};

// Expand an input path (file or directory) into certificate-bearing files.
// Extensions: .json, .fkcert, .cert, .jsonl, .fkcb, .fkc1 ; JSONL and bundle
// files are handled as multi-cert inputs by the caller.
inline std::vector<fs::path> enumerateInputs(const std::vector<std::string>& paths,
                                              bool recursive = false) {
    std::vector<fs::path> out;
    auto goodExt = [](const fs::path& p) {
        std::string e = p.extension().string();
        std::string name = p.filename().string();
        if (e == ".json" || e == ".fkcert" || e == ".cert" || e == ".jsonl" ||
            e == ".fkcb" || e == ".fkc1") return true;
        // Our emitted certificates sometimes use ".fkcert.json".
        if (name.size() >= 10 && name.compare(name.size() - 10, 10, ".fkcert.json") == 0) return true;
        return false;
    };
    for (const std::string& ps : paths) {
        fs::path p(ps);
        std::error_code ec;
        if (!fs::exists(p, ec)) throw std::runtime_error("input path not found: " + ps);
        if (fs::is_regular_file(p)) { out.push_back(p); continue; }
        if (fs::is_directory(p)) {
            if (recursive) {
                for (const auto& e : fs::recursive_directory_iterator(p, ec))
                    if (e.is_regular_file() && goodExt(e.path())) out.push_back(e.path());
            } else {
                for (const auto& e : fs::directory_iterator(p, ec))
                    if (e.is_regular_file() && goodExt(e.path())) out.push_back(e.path());
            }
        }
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

} // namespace fkpp
