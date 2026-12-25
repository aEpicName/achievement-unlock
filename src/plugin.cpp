#include "plugin.hpp"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "config.hpp"
#include "log.hpp"
#include "patch.hpp"

namespace au {
namespace {

constexpr wchar_t kVersion[] = L"0.1.0";

static_assert(sizeof(void*) == 8,
              "achievement-unlock must be built for 64-bit Windows");

std::wstring moduleFileName(HMODULE module) {
    std::wstring buffer(1024, L'\0');
    for (;;) {
        const DWORD copied = GetModuleFileNameW(
            module, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (copied == 0) {
            return {};
        }
        if (static_cast<std::size_t>(copied) < buffer.size()) {
            buffer.resize(static_cast<std::size_t>(copied));
            return buffer;
        }
        if (buffer.size() >= 32768) {
            return {};
        }
        buffer.resize(buffer.size() * 2);
    }
}

std::wstring parentDirectory(const std::wstring& path) {
    const std::size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return {};
    }
    if (slash == 0) {
        return path.substr(0, 1);
    }
    if (slash == 2 && path.size() > 2 && path[1] == L':') {
        return path.substr(0, 3);
    }
    return path.substr(0, slash);
}

std::wstring joinPath(const std::wstring& directory,
                      const std::wstring& component) {
    if (directory.empty()) {
        return component;
    }
    if (directory.back() == L'\\' || directory.back() == L'/') {
        return directory + component;
    }
    return directory + L"\\" + component;
}

std::string hex32(std::uint32_t value) {
    char buffer[16];
    std::snprintf(buffer, sizeof(buffer), "0x%08X",
                  static_cast<unsigned>(value));
    return buffer;
}

std::string hex16(std::uint16_t value) {
    char buffer[16];
    std::snprintf(buffer, sizeof(buffer), "0x%04X",
                  static_cast<unsigned>(value));
    return buffer;
}

std::string hex64(std::uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%016llX",
                  static_cast<unsigned long long>(value));
    return buffer;
}

const char* boolText(bool value) {
    return value ? "true" : "false";
}

std::string describeWriteFailure(const WriteOutcome& outcome,
                                 std::uint64_t expected) {
    std::ostringstream text;
    if (outcome.protectError != 0) {
        text << "VirtualProtect(RWX) failed: "
             << win32ErrorText(outcome.protectError);
    } else if (!outcome.casAttempted) {
        text << "atomic compare-exchange faulted";
        if (outcome.casError != 0) {
            text << ": " << win32ErrorText(outcome.casError);
        }
    } else if (outcome.observed != expected) {
        text << "atomic block changed concurrently (expected "
             << hex64(expected) << ", observed "
             << hex64(outcome.observed) << ")";
    } else {
        text << "unknown write failure";
    }
    if (!outcome.protectionRestored) {
        text << "; restoring page protection also failed: "
             << win32ErrorText(outcome.restoreError);
    }
    return text.str();
}

struct AppliedPatch {
    const PlannedPatch* patch;
    DWORD originalProtect;
};

} // namespace

int runPlugin() {
    // Locate this DLL by an address inside it, never by the working directory.
    HMODULE self = nullptr;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&runPlugin), &self) ||
        self == nullptr) {
        return 1;
    }

    const std::wstring selfPath = moduleFileName(self);
    if (selfPath.empty()) {
        return 1;
    }
    const std::wstring pluginDirectory = parentDirectory(selfPath);
    if (pluginDirectory.empty()) {
        return 1;
    }

    const std::wstring logsDirectory = joinPath(pluginDirectory, L"logs");
    const std::wstring logPath =
        joinPath(logsDirectory, L"achievement_unlock.log");
    const std::wstring configPath =
        joinPath(joinPath(pluginDirectory, L"config"),
                 L"achievement_unlock.ini");

    // Only the logs directory is created. config\ is owned by the launcher;
    // a missing config file simply means built-in defaults.
    CreateDirectoryW(logsDirectory.c_str(), nullptr);

    const HMODULE mainModule = GetModuleHandleW(nullptr);
    const std::wstring gamePath = moduleFileName(nullptr);
    const PeInfo game = inspectModule(mainModule);

    Log log;
    if (!log.open(logPath)) {
        // Fail closed: without a log there is no audit trail for memory
        // writes, so leave the game untouched.
        return 1;
    }

    {
        std::ostringstream header;
        header << "achievement-unlock " << wideToUtf8(kVersion)
               << " | plugin_dir=" << wideToUtf8(pluginDirectory)
               << " | config=" << wideToUtf8(configPath)
               << " | game=" << wideToUtf8(gamePath) << " | build=";
        if (game.isPe) {
            header << "timestamp=" << hex32(game.timestamp)
                   << " machine=" << hex16(game.machine)
                   << " expected=" << hex32(kTargetTimestamp) << " ("
                   << wideToUtf8(kTargetBuildLabel) << ")";
        } else {
            header << "unreadable";
        }
        log.info(header.str());
    }

    log.info("module: dll=" + wideToUtf8(selfPath) +
             " | log=" + wideToUtf8(logPath) +
             " | main_base=" + hex64(game.base) +
             " | image_size=" + hex64(game.imageSize));

    if (!game.readable || !game.isPe) {
        log.error("unsupported game module: PE headers are unreadable or not "
                  "a PE image; safe stop: no memory writes");
        return 1;
    }
    if (!game.isX64 || !game.isPe32Plus) {
        log.error("unsupported game module: not an x64 PE32+ image (machine=" +
                  hex16(game.machine) + ", magic=" + hex16(game.magic) +
                  "); safe stop: no memory writes");
        return 1;
    }
    if (game.timestamp != kTargetTimestamp) {
        log.error("unsupported game build: timestamp=" +
                  hex32(game.timestamp) + ", expected=" +
                  hex32(kTargetTimestamp) + " (" +
                  wideToUtf8(kTargetBuildLabel) +
                  "); safe stop: no memory writes");
        return 1;
    }
    constexpr std::uint64_t kMaxImageSize = 512ull * 1024ull * 1024ull;
    if (game.imageSize == 0 || game.imageSize > kMaxImageSize ||
        static_cast<std::uint64_t>(game.base) + game.imageSize <
            static_cast<std::uint64_t>(game.base)) {
        log.error("unsupported game image: SizeOfImage is zero, over 512 MiB, "
                  "or overflows; safe stop: no memory writes");
        return 1;
    }
    log.info("compatibility: x64 PE32+ confirmed; PE timestamp " +
             hex32(game.timestamp) + " matches the target build " +
             wideToUtf8(kTargetBuildLabel));

    const ConfigResult config = loadSettings(configPath);
    for (const std::string& warning : config.warnings) {
        log.warn("config: " + warning);
    }

    Settings settings;
    switch (config.status) {
    case ConfigStatus::Missing:
        log.info("config: file not found; using built-in defaults "
                 "(enabled=true, probe_only=false)");
        break;
    case ConfigStatus::Loaded:
        settings = config.settings;
        log.info(std::string("config: loaded; enabled=") +
                 boolText(settings.enabled) + ", probe_only=" +
                 boolText(settings.probe_only));
        break;
    case ConfigStatus::Error:
        log.error("config error: " + config.error +
                  "; safe stop: no signature scan and no memory writes");
        return 1;
    }

    if (!settings.enabled) {
        log.info("disabled by configuration (enabled=false); no signature "
                 "scan and no memory writes");
        return 0;
    }
    log.info(std::string("mode: ") +
             (settings.probe_only
                  ? "probe_only=true (locate and report only; no writes)"
                  : "active (runtime memory patches enabled)"));

    log.info("scan: checking the four primary patch sites in the main module "
             "image...");
    const ScanReport report = planPatches(game.base, game.imageSize);
    for (const PlannedPatch& patch : report.patches) {
        std::ostringstream line;
        line << "patch " << patch.id << ": state="
             << patchStateName(patch.state);
        if (patch.target != 0 && patch.target >= game.base) {
            line << " target=" << hex64(patch.target)
                 << " rva=" << hex64(patch.target - game.base);
        }
        if (patch.state == PatchState::NeedsPatch) {
            line << " block=" << hex64(patch.block)
                 << " old=" << hex64(patch.oldBlock)
                 << " new=" << hex64(patch.newBlock);
        }
        if (!patch.detail.empty()) {
            line << " | " << patch.detail;
        }
        if (patch.state == PatchState::NeedsPatch ||
            patch.state == PatchState::AlreadyPatched) {
            log.info(line.str());
        } else {
            log.error(line.str());
        }
    }

    if (!report.allUsable()) {
        log.error("safe stop: the patch plan is incomplete, ambiguous, or "
                  "inconsistent; no bytes were changed");
        return 1;
    }

    const std::size_t needsPatch = report.needsPatchCount();
    const std::size_t alreadyPatched = report.alreadyPatchedCount();
    log.info("scan: usable=" + std::to_string(report.patches.size()) +
             ", needs-patch=" + std::to_string(needsPatch) +
             ", already-patched=" + std::to_string(alreadyPatched));

    if (settings.probe_only) {
        log.info("probe complete: no memory writes were performed; set "
                 "probe_only=false and restart the game to apply");
        return 0;
    }
    if (needsPatch == 0) {
        log.info("result: all primary patches were already active; nothing to "
                 "write");
        return 0;
    }

    std::vector<AppliedPatch> applied;
    bool hadWarnings = false;

    for (const PlannedPatch& patch : report.patches) {
        if (patch.state != PatchState::NeedsPatch) {
            continue;
        }

        const WriteOutcome outcome =
            publishBlock(patch.block, patch.oldBlock, patch.newBlock);
        if (!outcome.applied) {
            log.error("write failed: patch=" + patch.id +
                      " block=" + hex64(patch.block) +
                      " expected=" + hex64(patch.oldBlock) + " | " +
                      describeWriteFailure(outcome, patch.oldBlock));

            // A failed forward write can still leave its own page RWX when
            // the final protection restore fails. That is not a clean stop,
            // even if every earlier patch rolls back successfully.
            bool rollbackOk = outcome.protectionRestored;
            for (auto it = applied.rbegin(); it != applied.rend(); ++it) {
                const PlannedPatch& previous = *it->patch;
                // Restore the protection recorded before this run's first
                // write, not the possibly still-RWX state left by it.
                const WriteOutcome rollback = rollbackBlock(
                    previous.block, previous.newBlock, previous.oldBlock,
                    it->originalProtect);
                if (rollback.applied && rollback.flushed &&
                    rollback.protectionRestored) {
                    log.info("rollback ok: patch=" + previous.id +
                             " block=" + hex64(previous.block) +
                             " restored=" + hex64(previous.oldBlock) +
                             " original_protect=" +
                             hex64(it->originalProtect) +
                             " | page protection restored");
                } else {
                    rollbackOk = false;
                    std::ostringstream detail;
                    if (!rollback.applied) {
                        detail << describeWriteFailure(
                            rollback, previous.newBlock);
                    } else {
                        detail << "bytes restored by compare-exchange, but ";
                        if (!rollback.flushed) {
                            detail << "FlushInstructionCache failed: "
                                   << win32ErrorText(rollback.flushError)
                                   << "; ";
                        }
                        if (!rollback.protectionRestored) {
                            detail << "restoring original page protection "
                                      "failed: "
                                   << win32ErrorText(rollback.restoreError);
                        }
                    }
                    if (!rollback.protectionRestored) {
                        detail << "; original_protect="
                               << hex64(it->originalProtect)
                               << "; the page may still be RWX";
                    }
                    log.error("rollback FAILED: patch=" + previous.id +
                              " block=" + hex64(previous.block) + " | " +
                              detail.str());
                }
            }
            if (rollbackOk) {
                log.error("safe stop: every patch applied in this run was "
                          "rolled back; restart the game before retrying");
            } else {
                log.error("CRITICAL: rollback or page-protection cleanup is "
                          "incomplete; restart the game before continuing; "
                          "some in-memory patches may remain active or a page "
                          "may remain RWX");
            }
            return 1;
        }

        if (!outcome.flushed) {
            hadWarnings = true;
            log.warn("patch " + patch.id +
                     ": FlushInstructionCache failed: " +
                     win32ErrorText(outcome.flushError));
        }
        if (!outcome.protectionRestored) {
            hadWarnings = true;
            log.warn("patch " + patch.id +
                     ": restoring original page protection " +
                     hex64(outcome.originalProtect) + " failed: " +
                     win32ErrorText(outcome.restoreError) +
                     "; the page may remain RWX");
        }
        log.info("applied: patch=" + patch.id +
                 " block=" + hex64(patch.block) +
                 " old=" + hex64(patch.oldBlock) +
                 " new=" + hex64(patch.newBlock));
        applied.push_back({&patch, outcome.originalProtect});
    }

    if (hadWarnings) {
        log.error("result: completed with warnings; applied=" +
                  std::to_string(applied.size()) + ", already-patched=" +
                  std::to_string(alreadyPatched) +
                  "; primary patches were written, but instruction-cache "
                  "flush or page-protection restoration was incomplete; "
                  "restart the game and keep this log");
    } else {
        log.info("result: success; applied=" +
                 std::to_string(applied.size()) + ", already-patched=" +
                 std::to_string(alreadyPatched) +
                 "; all primary patches are active in this process");
    }
    log.info("boundary: the game and Steam still decide whether to unlock; "
             "this plugin creates no achievements, and all changes are lost "
             "when the game exits");
    // There is no safe automatic undo after all patches were published.
    // Report an unclean completion and recommend a restart, not success.
    return hadWarnings ? 1 : 0;
}

} // namespace au
