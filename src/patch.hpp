#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace au {

// The only game build this plugin is written and checked against.
// Keep in sync with game.exe_timestamps in plugin/stl-plugin.json.
constexpr std::uint32_t kTargetTimestamp = 0x6B12A621u;
constexpr wchar_t kTargetBuildLabel[] = L"Stellaris 4.6.2";

struct PeInfo {
    bool readable = false;
    bool isPe = false;
    bool isX64 = false;
    bool isPe32Plus = false;
    std::uint16_t machine = 0;
    std::uint16_t magic = 0;
    std::uint32_t timestamp = 0;
    std::uintptr_t base = 0;
    std::uint64_t imageSize = 0;
};

PeInfo inspectModule(HMODULE module);

enum class PatchState {
    NeedsPatch,
    AlreadyPatched,
    NotFound,
    Ambiguous,
    Inconsistent,
    Unsupported,
};

const char* patchStateName(PatchState state);

struct PlannedPatch {
    std::string id;
    PatchState state = PatchState::Unsupported;
    std::uintptr_t match = 0;
    std::uintptr_t target = 0;
    std::uintptr_t block = 0;
    std::uint64_t oldBlock = 0;
    std::uint64_t newBlock = 0;
    std::size_t length = 0;
    std::string detail;
};

struct ScanReport {
    std::vector<PlannedPatch> patches;

    bool allUsable() const;
    std::size_t needsPatchCount() const;
    std::size_t alreadyPatchedCount() const;
};

// Locate all four primary signatures in the main module image and prepare
// atomic block updates. This only reads memory; it never changes protection
// or bytes.
ScanReport planPatches(std::uintptr_t imageBase, std::uint64_t imageSize);

struct WriteOutcome {
    bool applied = false;
    bool casAttempted = false;
    bool protectionRestored = true;
    bool flushed = true;
    // The page protection observed before publishBlock requested RWX.
    // rollbackBlock uses it so a failed restore cannot make RWX permanent.
    DWORD originalProtect = 0;
    DWORD protectError = 0;
    DWORD casError = 0;
    DWORD flushError = 0;
    DWORD restoreError = 0;
    std::uint64_t observed = 0;
};

// Atomically publish one aligned 8-byte code block when its current value is
// exactly 'expected'. On success (or on a failed compare-exchange), restore
// the protection observed before this call.
WriteOutcome publishBlock(std::uintptr_t block, std::uint64_t expected,
                          std::uint64_t desired);

// Atomically put back 'expected' bytes with 'desired'. Unlike publishBlock,
// this restores the explicitly recorded protection from the forward write,
// even if that forward write could not restore it.
WriteOutcome rollbackBlock(std::uintptr_t block, std::uint64_t expected,
                           std::uint64_t desired, DWORD originalProtection);

} // namespace au
