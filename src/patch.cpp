#include "patch.hpp"

#include <windows.h>

#if !defined(_MSC_VER) || !defined(_M_X64)
#error "achievement-unlock requires MSVC x64: raw reads and compare-exchange must be guarded by SEH"
#endif

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace au {
namespace {

bool safeRead(void* destination, const void* source, std::size_t size) {
    if (size == 0) {
        return true;
    }
    __try {
        std::memcpy(destination, source, size);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool atomicCas64(void* address, std::uint64_t expected,
                 std::uint64_t desired, std::uint64_t* observed,
                 DWORD* exceptionCode) {
    __try {
        const LONG64 previous = InterlockedCompareExchange64(
            reinterpret_cast<volatile LONG64*>(address),
            static_cast<LONG64>(desired), static_cast<LONG64>(expected));
        *observed = static_cast<std::uint64_t>(previous);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *exceptionCode = GetExceptionCode();
        return false;
    }
}

std::string hexValue(std::uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%016llX",
                  static_cast<unsigned long long>(value));
    return buffer;
}

bool isReadableProtection(DWORD protect) {
    if ((protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) {
        return false;
    }
    switch (protect & 0xFFu) {
    case PAGE_READONLY:
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READ:
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
        return true;
    default:
        return false;
    }
}

struct MatchSet {
    bool complete = false;
    std::vector<std::uintptr_t> hits;
    std::string error;
};

MatchSet findPattern(std::uintptr_t base, std::uint64_t imageSize,
                     const std::vector<std::uint8_t>& pattern) {
    MatchSet result;
    if (base == 0 || imageSize == 0 || pattern.empty()) {
        result.error = "invalid scan range or empty pattern";
        return result;
    }

    const std::uint64_t end64 =
        static_cast<std::uint64_t>(base) + imageSize;
    if (end64 < static_cast<std::uint64_t>(base)) {
        result.error = "image range overflows the address space";
        return result;
    }
    const std::uintptr_t end = static_cast<std::uintptr_t>(end64);
    constexpr std::size_t kChunk = 256 * 1024;
    std::vector<std::uint8_t> buffer(kChunk + pattern.size() - 1);

    std::uintptr_t cursor = base;
    while (cursor < end) {
        MEMORY_BASIC_INFORMATION info{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cursor), &info,
                         sizeof(info)) != sizeof(info)) {
            result.error = "VirtualQuery failed at " + hexValue(cursor);
            return result;
        }

        const std::uintptr_t regionBase =
            reinterpret_cast<std::uintptr_t>(info.BaseAddress);
        const std::uint64_t regionEnd64 =
            static_cast<std::uint64_t>(regionBase) +
            static_cast<std::uint64_t>(info.RegionSize);
        if (regionEnd64 <= static_cast<std::uint64_t>(cursor)) {
            result.error = "VirtualQuery returned a non-advancing region";
            return result;
        }
        const std::uintptr_t regionEnd =
            static_cast<std::uintptr_t>(regionEnd64);

        const std::uintptr_t scanStart = std::max(cursor, base);
        const std::uintptr_t scanEnd = std::min(regionEnd, end);
        if (info.State == MEM_COMMIT && isReadableProtection(info.Protect) &&
            scanStart < scanEnd) {
            for (std::uintptr_t pos = scanStart; pos < scanEnd;) {
                const std::uint64_t remaining =
                    static_cast<std::uint64_t>(scanEnd - pos);
                const std::size_t span = static_cast<std::size_t>(
                    std::min<std::uint64_t>(kChunk, remaining));
                const std::size_t overlap = pattern.size() - 1;
                const std::size_t toRead = static_cast<std::size_t>(
                    std::min<std::uint64_t>(
                        static_cast<std::uint64_t>(span) + overlap,
                        remaining));

                if (!safeRead(buffer.data(),
                              reinterpret_cast<const void*>(pos), toRead)) {
                    result.error =
                        "cannot read committed image memory at " +
                        hexValue(pos);
                    return result;
                }

                // 'span' bytes are new candidate starts; the trailing overlap
                // only lets a pattern straddle the read chunk boundary.
                for (std::size_t i = 0;
                     i < span && i + pattern.size() <= toRead; ++i) {
                    if (std::memcmp(buffer.data() + i, pattern.data(),
                                    pattern.size()) == 0) {
                        result.hits.push_back(pos + i);
                    }
                }
                pos += span;
            }
        }

        cursor = regionEnd;
    }

    result.complete = true;
    return result;
}

struct PatchDefinition {
    const char* id;
    std::vector<std::uint8_t> before;
    std::vector<std::uint8_t> after;
    std::size_t delta;
    std::size_t length;
};

const std::vector<PatchDefinition>& definitions() {
    // Only the four primary data/control-flow sites are changed. The
    // signatures are exact byte strings; no RVAs are hard-coded here.
    static const std::vector<PatchDefinition> kDefinitions = {
        {"mods-file-checksum",
         {0x8B, 0xF0, 0x85, 0xC0, 0x41, 0x0F, 0x94, 0xC6},
         {0x8B, 0xF0, 0x31, 0xC0, 0x41, 0x0F, 0x94, 0xC6},
         2,
         2},
        {"console-save-flag",
         {0xC6, 0x80, 0xFC, 0x00, 0x00, 0x00, 0x01, 0xE8},
         {0xC6, 0x80, 0xFC, 0x00, 0x00, 0x00, 0x00, 0xE8},
         6,
         1},
        {"console-manager-flag",
         {0xC6, 0x80, 0x83, 0x00, 0x00, 0x00, 0x01},
         {0xC6, 0x80, 0x83, 0x00, 0x00, 0x00, 0x00},
         6,
         1},
        {"save-load-manager-flag",
         {0x0F, 0xB6, 0x8E, 0xFC, 0x00, 0x00, 0x00, 0x88,
          0x88, 0x83, 0x00, 0x00, 0x00},
         {0x0F, 0xB6, 0x8E, 0xFC, 0x00, 0x00, 0x00, 0xEB, 0x04},
         7,
         2},
    };
    return kDefinitions;
}

} // namespace

PeInfo inspectModule(HMODULE module) {
    PeInfo info;
    if (module == nullptr) {
        return info;
    }
    info.base = reinterpret_cast<std::uintptr_t>(module);

    IMAGE_DOS_HEADER dos{};
    if (!safeRead(&dos, reinterpret_cast<const void*>(info.base),
                  sizeof(dos))) {
        return info;
    }
    info.readable = true;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return info;
    }

    const LONG peOffset = dos.e_lfanew;
    if (peOffset < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER)) ||
        peOffset > 0x100000) {
        return info;
    }

    IMAGE_NT_HEADERS64 nt{};
    const std::uintptr_t ntAddress =
        info.base + static_cast<std::uintptr_t>(peOffset);
    if (!safeRead(&nt, reinterpret_cast<const void*>(ntAddress),
                  sizeof(nt))) {
        return info;
    }
    if (nt.Signature != IMAGE_NT_SIGNATURE) {
        return info;
    }

    info.isPe = true;
    info.machine = nt.FileHeader.Machine;
    info.timestamp = nt.FileHeader.TimeDateStamp;
    info.magic = nt.OptionalHeader.Magic;
    info.isX64 = info.machine == IMAGE_FILE_MACHINE_AMD64;
    info.isPe32Plus = info.magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    info.imageSize = nt.OptionalHeader.SizeOfImage;
    return info;
}

const char* patchStateName(PatchState state) {
    switch (state) {
    case PatchState::NeedsPatch:
        return "needs-patch";
    case PatchState::AlreadyPatched:
        return "already-patched";
    case PatchState::NotFound:
        return "not-found";
    case PatchState::Ambiguous:
        return "ambiguous";
    case PatchState::Inconsistent:
        return "inconsistent";
    case PatchState::Unsupported:
        return "unsupported";
    }
    return "unknown";
}

bool ScanReport::allUsable() const {
    if (patches.empty()) {
        return false;
    }
    for (const PlannedPatch& patch : patches) {
        if (patch.state != PatchState::NeedsPatch &&
            patch.state != PatchState::AlreadyPatched) {
            return false;
        }
    }
    return true;
}

std::size_t ScanReport::needsPatchCount() const {
    std::size_t count = 0;
    for (const PlannedPatch& patch : patches) {
        if (patch.state == PatchState::NeedsPatch) {
            ++count;
        }
    }
    return count;
}

std::size_t ScanReport::alreadyPatchedCount() const {
    std::size_t count = 0;
    for (const PlannedPatch& patch : patches) {
        if (patch.state == PatchState::AlreadyPatched) {
            ++count;
        }
    }
    return count;
}

ScanReport planPatches(std::uintptr_t imageBase, std::uint64_t imageSize) {
    ScanReport report;

    for (const PatchDefinition& definition : definitions()) {
        PlannedPatch patch;
        patch.id = definition.id;
        patch.length = definition.length;

        if (definition.before.empty() ||
            definition.delta + definition.length >
                definition.before.size() ||
            definition.delta + definition.length > definition.after.size()) {
            patch.state = PatchState::Unsupported;
            patch.detail = "invalid internal patch definition";
            report.patches.push_back(std::move(patch));
            continue;
        }

        const MatchSet before =
            findPattern(imageBase, imageSize, definition.before);
        if (!before.complete) {
            patch.state = PatchState::Unsupported;
            patch.detail = "before-signature scan incomplete: " + before.error;
            report.patches.push_back(std::move(patch));
            continue;
        }
        if (before.hits.size() > 1) {
            patch.state = PatchState::Ambiguous;
            patch.detail = "before signature matched " +
                           std::to_string(before.hits.size()) + " times";
            report.patches.push_back(std::move(patch));
            continue;
        }

        if (before.hits.size() == 1) {
            patch.state = PatchState::NeedsPatch;
            patch.match = before.hits.front();
            patch.target = patch.match + definition.delta;

            // A short patch is published as one aligned 64-bit CAS. If the
            // changed bytes would straddle an 8-byte block, refuse rather
            // than split them into two visible writes.
            const std::uintptr_t block =
                patch.target & ~static_cast<std::uintptr_t>(7);
            if (patch.target + definition.length > block + 8) {
                patch.state = PatchState::Unsupported;
                patch.detail =
                    "patch bytes cross an 8-byte atomic publication block";
                report.patches.push_back(std::move(patch));
                continue;
            }
            if (block < imageBase ||
                static_cast<std::uint64_t>(block - imageBase) + 8 >
                    imageSize) {
                patch.state = PatchState::Unsupported;
                patch.detail = "atomic publication block is outside the image";
                report.patches.push_back(std::move(patch));
                continue;
            }

            MEMORY_BASIC_INFORMATION info{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(block), &info,
                             sizeof(info)) != sizeof(info) ||
                info.State != MEM_COMMIT || info.Type != MEM_IMAGE ||
                reinterpret_cast<std::uintptr_t>(info.AllocationBase) !=
                    imageBase ||
                !isReadableProtection(info.Protect) ||
                reinterpret_cast<std::uintptr_t>(info.BaseAddress) +
                        info.RegionSize <
                    block + 8) {
                patch.state = PatchState::Unsupported;
                patch.detail =
                    "target block is not readable committed main-image memory";
                report.patches.push_back(std::move(patch));
                continue;
            }

            std::uint64_t oldBlock = 0;
            if (!safeRead(&oldBlock, reinterpret_cast<const void*>(block),
                          sizeof(oldBlock))) {
                patch.state = PatchState::Unsupported;
                patch.detail = "cannot read the target atomic block";
                report.patches.push_back(std::move(patch));
                continue;
            }

            unsigned char bytes[8];
            std::memcpy(bytes, &oldBlock, sizeof(bytes));
            const std::size_t offset =
                static_cast<std::size_t>(patch.target - block);
            bool matches = true;
            for (std::size_t i = 0; i < definition.length; ++i) {
                if (bytes[offset + i] !=
                    definition.before[definition.delta + i]) {
                    matches = false;
                    break;
                }
            }
            if (!matches) {
                patch.state = PatchState::Inconsistent;
                patch.detail =
                    "target bytes do not match the before signature";
                report.patches.push_back(std::move(patch));
                continue;
            }

            for (std::size_t i = 0; i < definition.length; ++i) {
                bytes[offset + i] =
                    definition.after[definition.delta + i];
            }
            std::uint64_t newBlock = 0;
            std::memcpy(&newBlock, bytes, sizeof(bytes));

            patch.block = block;
            patch.oldBlock = oldBlock;
            patch.newBlock = newBlock;
            patch.detail = "unique before signature; atomic block prepared";
            report.patches.push_back(std::move(patch));
            continue;
        }

        // The before signature is absent. It may be a build where all four
        // sites are already patched by another copy of this plugin or by a
        // compatible tool. Accept only a unique after signature.
        const MatchSet after =
            findPattern(imageBase, imageSize, definition.after);
        if (!after.complete) {
            patch.state = PatchState::Unsupported;
            patch.detail = "after-signature scan incomplete: " + after.error;
        } else if (after.hits.size() == 1) {
            patch.state = PatchState::AlreadyPatched;
            patch.match = after.hits.front();
            patch.target = patch.match + definition.delta;
            patch.detail = "unique after signature; already patched";
        } else if (after.hits.empty()) {
            patch.state = PatchState::NotFound;
            patch.detail = "neither before nor after signature was found";
        } else {
            patch.state = PatchState::Ambiguous;
            patch.detail = "after signature matched " +
                           std::to_string(after.hits.size()) + " times";
        }
        report.patches.push_back(std::move(patch));
    }

    return report;
}

namespace {

WriteOutcome writeBlock(std::uintptr_t block, std::uint64_t expected,
                        std::uint64_t desired, bool restoreProtection,
                        DWORD protectionToRestore) {
    WriteOutcome outcome;

    DWORD oldProtect = 0;
    if (!VirtualProtect(reinterpret_cast<LPVOID>(block),
                        sizeof(std::uint64_t), PAGE_EXECUTE_READWRITE,
                        &oldProtect)) {
        outcome.protectError = GetLastError();
        return outcome;
    }
    outcome.originalProtect = oldProtect;

    std::uint64_t observed = 0;
    DWORD exceptionCode = 0;
    const bool casRan = atomicCas64(reinterpret_cast<void*>(block), expected,
                                    desired, &observed, &exceptionCode);
    outcome.observed = observed;
    outcome.casAttempted = casRan;

    if (!casRan) {
        outcome.casError =
            exceptionCode != 0 ? exceptionCode : GetLastError();
    } else if (observed == expected) {
        outcome.applied = true;
        if (!FlushInstructionCache(GetCurrentProcess(),
                                   reinterpret_cast<LPCVOID>(block),
                                   sizeof(std::uint64_t))) {
            outcome.flushed = false;
            outcome.flushError = GetLastError();
        }
    }

    DWORD restoreTemp = 0;
    const DWORD finalProtect =
        restoreProtection ? protectionToRestore : oldProtect;
    if (!VirtualProtect(reinterpret_cast<LPVOID>(block),
                        sizeof(std::uint64_t), finalProtect, &restoreTemp)) {
        outcome.protectionRestored = false;
        outcome.restoreError = GetLastError();
    }
    return outcome;
}

} // namespace

WriteOutcome publishBlock(std::uintptr_t block, std::uint64_t expected,
                          std::uint64_t desired) {
    return writeBlock(block, expected, desired, false, 0);
}

WriteOutcome rollbackBlock(std::uintptr_t block, std::uint64_t expected,
                           std::uint64_t desired,
                           DWORD originalProtection) {
    return writeBlock(block, expected, desired, true, originalProtection);
}

} // namespace au
