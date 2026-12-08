#pragma once

// Memory Tools Internal by foxcheatsid@gmail.com (2023)

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <sys/types.h>

enum class ValueType : int {
    DWord = 0,
    Float = 1,
    Double = 2,
    Word = 3,
    Byte = 4,
    QWord = 5,
};

enum class RegionType : int {
    All,
    JavaHeap,
    CHeap,
    CAlloc,
    CData,
    CBss,
    Ppsspp,
    Anonymous,
    Java,
    Stack,
    Ashmem,
    Video,
    Other,
    Bad,
    CodeApp,
    CodeSys,
};

struct LegacyResultNode {
    uintptr_t start;
    uintptr_t endExclusive;
    ValueType valueType;
    LegacyResultNode* nextResult;
};

struct ResultSnapshot {
    uintptr_t address;
    uintptr_t endExclusive;
    ValueType valueType;
    RegionType regionType;
    uint8_t valueBytes[8];
};

namespace scanengine {

std::string GetProcessName();

[[nodiscard]] LegacyResultNode* GetLegacyResults();
[[nodiscard]] size_t GetResultCount();
[[nodiscard]] RegionType GetRegionType(uintptr_t address);
void ClearResults();
void SetMaxResults(int maxResults);
[[nodiscard]] int SetRegionFilter(RegionType region);

void SearchExact(const char* value, ValueType type);
void FilterByOffset(const char* value, long int offset, ValueType type);
void WriteAllResults(const char* value, long int offset, ValueType type);

[[nodiscard]] size_t CopyResults(ResultSnapshot* buffer, size_t capacity);
[[nodiscard]] bool GetResultAt(size_t index, ResultSnapshot* out);

void SetProgressCallback(std::function<void(float progress, bool busy)> callback);

void AddFreeze(uintptr_t address, const char* value, ValueType type);
void RemoveFreeze(uintptr_t address);
void ClearFreezes();
[[nodiscard]] size_t GetFreezeCount();
void SetFreezeEnabled(bool enabled);

void WriteMemory(uintptr_t address, const void* value, size_t size);
[[nodiscard]] long ReadMemory(uintptr_t address, void* buffer, size_t size);

[[nodiscard]] bool IsRunning();
[[nodiscard]] float GetProgress();
void CancelJob();
void WaitForCompletion();

}  // namespace scanengine
