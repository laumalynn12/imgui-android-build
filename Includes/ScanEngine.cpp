#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

#include "ScanEngine.hpp"

namespace {

constexpr size_t kPage = 4096;
constexpr size_t kChunk = 1 << 20;

enum class JobMode { kExactSearch, kOffsetFilter, kWriteAll };

struct MemoryRegion {
    uintptr_t start;
    uintptr_t end;
    RegionType regionType;
};

struct HitRecord {
    uintptr_t address;
    ValueType valueType;
    uint8_t valueBytes[8] = {};
};

struct FreezeRecord {
    uintptr_t address;
    ValueType valueType;
    uint8_t valueBytes[8];
};

struct ScannerEngine {
    std::mutex mutex_;
    std::vector<HitRecord> hits_;
    LegacyResultNode* legacyList_ = nullptr;
    bool legacyListStale_ = false;
    size_t maxResults_ = 500000;
    RegionType regionFilter_ = RegionType::All;

    std::atomic<bool> running_{false};
    std::atomic<bool> cancelRequested_{false};
    std::atomic<size_t> progressDone_{0};
    std::atomic<size_t> progressTotal_{0};

    JobMode jobMode_ = JobMode::kExactSearch;
    ValueType valueType_ = ValueType::DWord;
    size_t valueSize_ = 4;
    long addressOffset_ = 0;
    uint8_t searchPattern_[8] = {};

    std::mutex callbackMutex_;
    std::function<void(float, bool)> progressCallback_;

    std::vector<FreezeRecord> frozenValues_;
    std::atomic<bool> freezeEnabled_{false};
    std::atomic<bool> freezeThreadStarted_{false};
};

// Never destroyed: detached workers must not outlive it.
ScannerEngine& Instance() {
    static ScannerEngine* instance = new ScannerEngine;
    return *instance;
}

size_t SizeOfValue(ValueType t) {
    switch (t) {
        case ValueType::Byte:   return 1;
        case ValueType::Word:   return 2;
        case ValueType::DWord:
        case ValueType::Float:  return 4;
        case ValueType::QWord:
        case ValueType::Double: return 8;
    }
    return 4;
}

bool ParseValue(const char* s, ValueType t, uint8_t* out) {
    if (!s || !*s) return false;
    char* end = nullptr;
    memset(out, 0, 8);
    switch (t) {
        case ValueType::Float: {
            float v = strtof(s, &end);
            memcpy(out, &v, sizeof(v));
            break;
        }
        case ValueType::Double: {
            double v = strtod(s, &end);
            memcpy(out, &v, sizeof(v));
            break;
        }
        default: {
            long long v = strtoll(s, &end, 10);
            memcpy(out, &v, SizeOfValue(t));
            break;
        }
    }
    if (end == s) return false;
    while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') ++end;
    return *end == '\0';
}

void EmitProgress(ScannerEngine& engine, float progress, bool busy) {
    std::function<void(float, bool)> callback;
    {
        std::lock_guard<std::mutex> lk(engine.callbackMutex_);
        callback = engine.progressCallback_;
    }
    if (callback) callback(progress, busy);
}

void EmitProgressFromCounters(ScannerEngine& engine, bool busy) {
    const size_t total = engine.progressTotal_.load();
    const float progress =
        total == 0 ? (busy ? 0.0f : 1.0f)
                   : std::min(1.0f, static_cast<float>(engine.progressDone_.load()) /
                                        static_cast<float>(total));
    EmitProgress(engine, progress, busy);
}

int GetMemoryFd() {
    static const int fd = open("/proc/self/mem", O_RDWR | O_CLOEXEC);
    return fd;
}

ssize_t ReadProcessMemory(uintptr_t addr, void* dst, size_t n) {
    return pread64(GetMemoryFd(), dst, n, static_cast<off64_t>(addr));
}

ssize_t WriteProcessMemory(uintptr_t addr, const void* src, size_t n) {
    return pwrite64(GetMemoryFd(), src, n, static_cast<off64_t>(addr));
}

bool StartsWith(const std::string& s, const char* prefix) {
    return s.compare(0, strlen(prefix), prefix) == 0;
}

bool EndsWith(const std::string& s, const char* suffix) {
    const size_t n = strlen(suffix);
    return s.size() >= n && s.compare(s.size() - n, n, suffix) == 0;
}

RegionType ClassifyRegion(const std::string& p, const char* perms, bool afterData) {
    const bool readable = perms[0] == 'r';
    const bool writable = perms[1] == 'w';
    const bool executable = perms[2] == 'x';
    auto has = [&p](const char* s) { return p.find(s) != std::string::npos; };

    if (!readable || has("[vvar") || has("[vsyscall") || has("[vectors") || has("[uprobes"))
        return RegionType::Bad;
    if (has("[stack")) return RegionType::Stack;
    if (has("[heap]")) return RegionType::CHeap;
    if (has("RegionType::Ppsspp") || has("ppsspp")) return RegionType::Ppsspp;

    if (has("/dev/kgsl") || has("/dev/mali") || has("/dev/dri") ||
        has("/dev/nvhost") || has("/dev/pvr"))
        return RegionType::Video;

    if (has("dalvik-") && !has("dalvik-cache")) return RegionType::JavaHeap;
    if (has("jit-cache") || has("jit-zygote")) return RegionType::Other;
    if (has("/dev/ashmem") || has("/memfd:")) return RegionType::Ashmem;
    if (StartsWith(p, "/dev/")) return RegionType::Bad;

    if (has("libc_malloc") || has("scudo") || has("GWP-ASan")) return RegionType::CAlloc;
    if (has(".bss") || has("[anon:bss")) return RegionType::CBss;

    if (StartsWith(p, "/")) {
        if (EndsWith(p, ".oat") || EndsWith(p, ".odex") || EndsWith(p, ".vdex") ||
            EndsWith(p, ".art") || EndsWith(p, ".jar") || EndsWith(p, ".dex") ||
            EndsWith(p, ".apk"))
            return RegionType::Java;
        if (executable) return StartsWith(p, "/data/") ? RegionType::CodeApp : RegionType::CodeSys;
        return writable ? RegionType::CData : RegionType::Other;
    }

    if (p.empty() && writable && afterData) return RegionType::CBss;
    return RegionType::Anonymous;
}

bool MatchesRegionFilter(RegionType want, RegionType t) {
    if (t == RegionType::Bad) return want == RegionType::Bad;
    if (want == RegionType::All) return t != RegionType::Video;
    return want == t;
}

std::vector<MemoryRegion> LoadMemoryRegions() {
    std::vector<MemoryRegion> out;
    FILE* mapsFile = fopen("/proc/self/maps", "re");
    if (!mapsFile) return out;

    char line[1024];
    uintptr_t prevEnd = 0;
    bool prevData = false;

    while (fgets(line, sizeof(line), mapsFile)) {
        unsigned long long rangeStart = 0, rangeEnd = 0;
        char perms[8] = {};
        int pathOffset = -1;
        if (sscanf(line, "%llx-%llx %7s %*s %*s %*s %n", &rangeStart, &rangeEnd, perms, &pathOffset) < 3) continue;

        std::string path = pathOffset > 0 ? line + pathOffset : "";
        while (!path.empty() && (path.back() == '\n' || path.back() == ' ')) path.pop_back();

        const uintptr_t start = static_cast<uintptr_t>(rangeStart);
        const uintptr_t end = static_cast<uintptr_t>(rangeEnd);
        const RegionType regionType = ClassifyRegion(path, perms, prevData && start == prevEnd);
        prevData = regionType == RegionType::CData;
        prevEnd = end;

        out.push_back({start, end, regionType});
    }
    fclose(mapsFile);
    return out;
}

std::vector<MemoryRegion> LoadFilteredRegions(RegionType want) {
    std::vector<MemoryRegion> out;
    for (const MemoryRegion& r : LoadMemoryRegions()) {
        if (MatchesRegionFilter(want, r.regionType)) out.push_back(r);
    }
    return out;
}

std::vector<HitRecord> CopyHits(ScannerEngine& engine) {
    std::lock_guard<std::mutex> lk(engine.mutex_);
    return engine.hits_;
}

// Cancelled jobs keep previous results.
void PublishHits(ScannerEngine& engine, std::vector<HitRecord>&& found) {
    if (engine.cancelRequested_) return;
    std::lock_guard<std::mutex> lk(engine.mutex_);
    if (found.size() > engine.maxResults_) found.resize(engine.maxResults_);
    engine.hits_.swap(found);
    engine.legacyListStale_ = true;
}

template <typename T>
void ScanExactAs(const ScannerEngine& engine, const uint8_t* buf, size_t n, uintptr_t base,
            size_t cap, std::vector<HitRecord>& out) {
    T want;
    memcpy(&want, engine.searchPattern_, sizeof(T));

    const uintptr_t selfBegin = reinterpret_cast<uintptr_t>(&engine);
    const uintptr_t selfEnd = selfBegin + sizeof(ScannerEngine);

    for (size_t i = 0; i + sizeof(T) <= n; i += sizeof(T)) {
        T v;
        memcpy(&v, buf + i, sizeof(T));
        if (v != want) continue;

        const uintptr_t addr = base + i;
        if (addr >= selfBegin && addr < selfEnd) continue;

        HitRecord hit;
        hit.address = addr;
        hit.valueType = engine.valueType_;
        memcpy(hit.valueBytes, &v, sizeof(T));
        out.push_back(hit);
        if (out.size() >= cap) return;
    }
}

void ScanExactBuffer(const ScannerEngine& engine, const uint8_t* buf, size_t n, uintptr_t base,
                size_t cap, std::vector<HitRecord>& out) {
    switch (engine.valueSize_) {
        case 1:  ScanExactAs<uint8_t>(engine, buf, n, base, cap, out); break;
        case 2:  ScanExactAs<uint16_t>(engine, buf, n, base, cap, out); break;
        case 4:  ScanExactAs<uint32_t>(engine, buf, n, base, cap, out); break;
        default: ScanExactAs<uint64_t>(engine, buf, n, base, cap, out); break;
    }
}

bool ScanRegionExact(ScannerEngine& engine, const MemoryRegion& r, size_t cap,
                uint8_t* buf, std::vector<HitRecord>& found) {
    for (uintptr_t a = r.start; a < r.end;) {
        if (engine.cancelRequested_) return false;

        const size_t want = static_cast<size_t>(std::min<uintptr_t>(kChunk, r.end - a));
        const ssize_t got = ReadProcessMemory(a, buf, want);
        size_t step = want;

        if (got <= 0) {
            step = kPage;
        } else {
            const size_t n = static_cast<size_t>(got);
            ScanExactBuffer(engine, buf, n, a, cap, found);
            if (found.size() >= cap) return false;
            if (n < want) step = (n & ~(kPage - 1)) + kPage;
        }

        a += step;
        engine.progressDone_ += step;
        EmitProgressFromCounters(engine, true);
    }
    return true;
}

void ScanAllRegions(ScannerEngine& engine) {
    RegionType range;
    size_t cap;
    {
        std::lock_guard<std::mutex> lk(engine.mutex_);
        range = engine.regionFilter_;
        cap = engine.maxResults_;
    }

    const std::vector<MemoryRegion> regions = LoadFilteredRegions(range);
    size_t total = 0;
    for (const MemoryRegion& r : regions) total += r.end - r.start;
    engine.progressTotal_ = total;

    const unsigned hardware = std::thread::hardware_concurrency();
    const size_t workerCount = std::min<size_t>(
        regions.size(), std::max<size_t>(1, std::min<unsigned>(hardware, 8u)));

    std::vector<HitRecord> found;
    if (workerCount <= 1) {
        std::vector<uint8_t> buf(kChunk);
        for (const MemoryRegion& r : regions) {
            if (!ScanRegionExact(engine, r, cap, buf.data(), found)) break;
        }
    } else {
        std::mutex foundMu;
        std::atomic<size_t> nextRegion{0};
        std::atomic<bool> full{false};
        std::vector<std::thread> pool;
        pool.reserve(workerCount);
        for (size_t t = 0; t < workerCount; ++t) {
            pool.emplace_back([&]() {
                std::vector<uint8_t> buf(kChunk);
                std::vector<HitRecord> local;
                local.reserve(4096);
                while (!engine.cancelRequested_ && !full.load()) {
                    const size_t index = nextRegion.fetch_add(1);
                    if (index >= regions.size()) break;
                    local.clear();
                    ScanRegionExact(engine, regions[index], cap, buf.data(), local);
                    std::lock_guard<std::mutex> lk(foundMu);
                    for (const HitRecord& hit : local) {
                        if (found.size() >= cap) break;
                        found.push_back(hit);
                    }
                    if (found.size() >= cap) full = true;
                }
            });
        }
        for (std::thread& thread : pool) thread.join();
        std::sort(found.begin(), found.end(),
                  [](const HitRecord& a, const HitRecord& b) { return a.address < b.address; });
    }
    PublishHits(engine, std::move(found));
}

bool ReadValueAt(uintptr_t addr, ValueType type, uint8_t* out) {
    const size_t size = SizeOfValue(type);
    return ReadProcessMemory(addr, out, size) == static_cast<ssize_t>(size);
}

void FilterHitsByValue(ScannerEngine& engine, uintptr_t offset, bool retype) {
    const std::vector<HitRecord> src = CopyHits(engine);
    engine.progressTotal_ = src.size();

    std::vector<HitRecord> keep;
    keep.reserve(src.size());

    for (size_t i = 0; i < src.size(); ++i) {
        if ((i & 0xFFF) == 0) {
            if (engine.cancelRequested_) return;
            engine.progressDone_ = i;
            EmitProgressFromCounters(engine, true);
        }
        HitRecord h = src[i];
        uint8_t cur[8] = {};
        if (!ReadValueAt(h.address + offset, engine.valueType_, cur)) continue;
        if (memcmp(cur, engine.searchPattern_, engine.valueSize_) != 0) continue;
        if (retype) {
            h.valueType = engine.valueType_;
            memcpy(h.valueBytes, cur, engine.valueSize_);
        }
        keep.push_back(h);
    }
    PublishHits(engine, std::move(keep));
}

void WriteAllHits(ScannerEngine& engine, uintptr_t offset) {
    const std::vector<HitRecord> src = CopyHits(engine);
    engine.progressTotal_ = src.size();

    for (size_t i = 0; i < src.size(); ++i) {
        if ((i & 0xFFF) == 0) {
            if (engine.cancelRequested_) return;
            engine.progressDone_ = i;
            EmitProgressFromCounters(engine, true);
        }
        WriteProcessMemory(src[i].address + offset, engine.searchPattern_, engine.valueSize_);
    }
    if (!engine.cancelRequested_ && offset == 0) {
        std::lock_guard<std::mutex> lk(engine.mutex_);
        for (HitRecord& hit : engine.hits_) {
            memset(hit.valueBytes, 0, sizeof(hit.valueBytes));
            memcpy(hit.valueBytes, engine.searchPattern_, std::min(engine.valueSize_, SizeOfValue(hit.valueType)));
        }
        engine.legacyListStale_ = true;
    }
}

void WorkerMain() {
    ScannerEngine& engine = Instance();
    const uintptr_t offset = static_cast<uintptr_t>(engine.addressOffset_);

    EmitProgress(engine, 0.0f, true);
    try {
        switch (engine.jobMode_) {
            case JobMode::kExactSearch:
                if (CopyHits(engine).empty()) ScanAllRegions(engine);
                else FilterHitsByValue(engine, 0, true);
                break;
            case JobMode::kOffsetFilter:
                FilterHitsByValue(engine, offset, false);
                break;
            case JobMode::kWriteAll:
                WriteAllHits(engine, offset);
                break;
        }
    } catch (...) {
    }
    EmitProgress(engine, 1.0f, false);
    engine.running_ = false;
}

void StartJob(JobMode mode, const char* value, ValueType type, long offset) {
    ScannerEngine& engine = Instance();
    bool idle = false;
    if (!engine.running_.compare_exchange_strong(idle, true)) return;

    if (!ParseValue(value, type, engine.searchPattern_)) {
        engine.running_ = false;
        return;
    }
    engine.jobMode_ = mode;
    engine.valueType_ = type;
    engine.valueSize_ = SizeOfValue(type);
    engine.addressOffset_ = offset;
    engine.cancelRequested_ = false;
    engine.progressDone_ = 0;
    engine.progressTotal_ = 0;
    std::thread(WorkerMain).detach();
}

void FreezeWorkerMain() {
    ScannerEngine& engine = Instance();
    while (true) {
        try {
            if (!engine.freezeEnabled_.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                continue;
            }
            std::vector<FreezeRecord> entries;
            {
                std::lock_guard<std::mutex> lk(engine.mutex_);
                entries = engine.frozenValues_;
            }
            if (entries.empty()) {
                engine.freezeEnabled_ = false;
                continue;
            }
            for (const FreezeRecord& entry : entries) {
                WriteProcessMemory(entry.address, entry.valueBytes,
                                   SizeOfValue(entry.valueType));
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        } catch (...) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
}

void StartFreezeThreadIfNeeded(ScannerEngine& engine) {
    if (!engine.freezeThreadStarted_.exchange(true)) {
        std::thread(FreezeWorkerMain).detach();
    }
}

void DeleteLegacyList(ScannerEngine& engine) {
    while (engine.legacyList_) {
        LegacyResultNode* next = engine.legacyList_->nextResult;
        delete engine.legacyList_;
        engine.legacyList_ = next;
    }
}

void BuildLegacyList(ScannerEngine& engine) {
    LegacyResultNode* tail = nullptr;
    for (const HitRecord& h : engine.hits_) {
        LegacyResultNode* node = new LegacyResultNode{h.address, h.address + SizeOfValue(h.valueType), h.valueType, nullptr};
        if (tail) tail->nextResult = node;
        else engine.legacyList_ = node;
        tail = node;
    }
}

}

namespace scanengine {

std::string GetProcessName() {
    std::string name(256, '\0');
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    ssize_t count = read(fd, name.data(), name.size() - 1);
    close(fd);
    if (count <= 0) return {};
    name.resize(static_cast<size_t>(count));
    const size_t terminator = name.find('\0');
    if (terminator != std::string::npos) name.resize(terminator);
    const size_t colon = name.find(':');
    if (colon != std::string::npos) name.resize(colon);
    return name;
}

LegacyResultNode* GetLegacyResults() {
    ScannerEngine& engine = Instance();
    std::lock_guard<std::mutex> lk(engine.mutex_);
    if (engine.legacyListStale_) {
        DeleteLegacyList(engine);
        BuildLegacyList(engine);
        engine.legacyListStale_ = false;
    }
    return engine.legacyList_;
}

RegionType GetRegionType(uintptr_t address) {
    for (const MemoryRegion& r : LoadMemoryRegions()) {
        if (address >= r.start && address < r.end) return r.regionType;
    }
    return RegionType::Other;
}

size_t GetResultCount() {
    ScannerEngine& engine = Instance();
    std::lock_guard<std::mutex> lk(engine.mutex_);
    return engine.hits_.size();
}

namespace {

void FillResultSnapshot(const HitRecord& hit, const std::vector<MemoryRegion>& regions,
                  ResultSnapshot* out) {
    out->address = hit.address;
    out->endExclusive = hit.address + SizeOfValue(hit.valueType);
    out->valueType = hit.valueType;
    out->regionType = RegionType::Other;
    for (const MemoryRegion& r : regions) {
        if (hit.address >= r.start && hit.address < r.end) {
            out->regionType = r.regionType;
            break;
        }
    }
    memset(out->valueBytes, 0, sizeof(out->valueBytes));
    ReadValueAt(hit.address, hit.valueType, out->valueBytes);
}

}

size_t CopyResults(ResultSnapshot* buffer, size_t capacity) {
    if (buffer == nullptr || capacity == 0) return 0;
    ScannerEngine& engine = Instance();
    std::vector<HitRecord> copy;
    {
        std::lock_guard<std::mutex> lk(engine.mutex_);
        const size_t n = std::min(capacity, engine.hits_.size());
        copy.assign(engine.hits_.begin(), engine.hits_.begin() + static_cast<ptrdiff_t>(n));
    }
    const std::vector<MemoryRegion> regions = LoadMemoryRegions();
    for (size_t i = 0; i < copy.size(); ++i) {
        FillResultSnapshot(copy[i], regions, &buffer[i]);
    }
    return copy.size();
}

bool GetResultAt(size_t index, ResultSnapshot* out) {
    if (out == nullptr) return false;
    ScannerEngine& engine = Instance();
    HitRecord hit;
    {
        std::lock_guard<std::mutex> lk(engine.mutex_);
        if (index >= engine.hits_.size()) return false;
        hit = engine.hits_[index];
    }
    const std::vector<MemoryRegion> regions = LoadMemoryRegions();
    FillResultSnapshot(hit, regions, out);
    return true;
}

void SetProgressCallback(std::function<void(float, bool)> callback) {
    ScannerEngine& engine = Instance();
    std::lock_guard<std::mutex> lk(engine.callbackMutex_);
    engine.progressCallback_ = std::move(callback);
}

void AddFreeze(uintptr_t address, const char* value, ValueType type) {
    uint8_t bytes[8] = {};
    if (!ParseValue(value, type, bytes)) return;
    ScannerEngine& engine = Instance();
    {
        std::lock_guard<std::mutex> lk(engine.mutex_);
        bool found = false;
        for (FreezeRecord& entry : engine.frozenValues_) {
            if (entry.address == address) {
                entry.valueType = type;
                memcpy(entry.valueBytes, bytes, sizeof(bytes));
                found = true;
                break;
            }
        }
        if (!found) engine.frozenValues_.push_back(FreezeRecord{address, type, {}});
        if (!found) memcpy(engine.frozenValues_.back().valueBytes, bytes, sizeof(bytes));
    }
    engine.freezeEnabled_ = true;
    StartFreezeThreadIfNeeded(engine);
}

void RemoveFreeze(uintptr_t address) {
    ScannerEngine& engine = Instance();
    std::lock_guard<std::mutex> lk(engine.mutex_);
    engine.frozenValues_.erase(
        std::remove_if(engine.frozenValues_.begin(), engine.frozenValues_.end(),
                       [address](const FreezeRecord& entry) {
                           return entry.address == address;
                       }),
        engine.frozenValues_.end());
    if (engine.frozenValues_.empty()) engine.freezeEnabled_ = false;
}

void ClearFreezes() {
    ScannerEngine& engine = Instance();
    std::lock_guard<std::mutex> lk(engine.mutex_);
    engine.frozenValues_.clear();
    engine.freezeEnabled_ = false;
}

size_t GetFreezeCount() {
    ScannerEngine& engine = Instance();
    std::lock_guard<std::mutex> lk(engine.mutex_);
    return engine.frozenValues_.size();
}

void SetFreezeEnabled(bool enabled) {
    ScannerEngine& engine = Instance();
    if (!enabled) {
        engine.freezeEnabled_ = false;
        return;
    }
    {
        std::lock_guard<std::mutex> lk(engine.mutex_);
        if (engine.frozenValues_.empty()) return;
    }
    engine.freezeEnabled_ = true;
    StartFreezeThreadIfNeeded(engine);
}

void ClearResults() {
    CancelJob();
    WaitForCompletion();

    ScannerEngine& engine = Instance();
    std::lock_guard<std::mutex> lk(engine.mutex_);
    DeleteLegacyList(engine);
    engine.hits_.clear();
    engine.hits_.shrink_to_fit();
    engine.legacyListStale_ = false;
}

void SetMaxResults(int maxResults) {
    ScannerEngine& engine = Instance();
    std::lock_guard<std::mutex> lk(engine.mutex_);
    engine.maxResults_ = maxResults > 0 ? static_cast<size_t>(maxResults) : 1;
    if (engine.hits_.size() > engine.maxResults_) {
        engine.hits_.resize(engine.maxResults_);
        engine.legacyListStale_ = true;
    }
}

int SetRegionFilter(RegionType regionType) {
    ScannerEngine& engine = Instance();
    {
        std::lock_guard<std::mutex> lk(engine.mutex_);
        engine.regionFilter_ = regionType;
    }
    return static_cast<int>(LoadFilteredRegions(regionType).size());
}

void SearchExact(const char* value, ValueType valueType) {
    StartJob(JobMode::kExactSearch, value, valueType, 0);
}

void FilterByOffset(const char* value, long int offset, ValueType valueType) {
    StartJob(JobMode::kOffsetFilter, value, valueType, offset);
}

void WriteAllResults(const char* value, long int offset, ValueType valueType) {
    StartJob(JobMode::kWriteAll, value, valueType, offset);
}

void WriteMemory(uintptr_t address, const void* value, size_t size) {
    if (!value || size == 0) return;
    WriteProcessMemory(address, value, size);
    ScannerEngine& engine = Instance();
    std::lock_guard<std::mutex> lk(engine.mutex_);
    for (HitRecord& hit : engine.hits_) {
        if (hit.address == address) {
            memcpy(hit.valueBytes, value,
                   std::min(static_cast<size_t>(size), sizeof(hit.valueBytes)));
        }
    }
}

long ReadMemory(uintptr_t address, void* buffer, size_t size) {
    if (!buffer || size == 0) return -1;
    return static_cast<long>(ReadProcessMemory(address, buffer, size));
}

bool IsRunning() {
    return Instance().running_;
}

float GetProgress() {
    ScannerEngine& engine = Instance();
    if (!engine.running_) return 1.0f;
    const size_t total = engine.progressTotal_;
    if (total == 0) return 0.0f;
    return std::min(1.0f, static_cast<float>(engine.progressDone_.load()) / static_cast<float>(total));
}

void CancelJob() {
    Instance().cancelRequested_ = true;
}

void WaitForCompletion() {
    while (Instance().running_) std::this_thread::sleep_for(std::chrono::milliseconds(1));
}

}
