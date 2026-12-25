#include <windows.h>

#include "plugin.hpp"

namespace {

DWORD WINAPI workerThread(LPVOID) {
    // Preserve the worker's status as the thread exit code. The launcher is
    // not known to consume it; the log remains the primary audit trail.
    return static_cast<DWORD>(au::runPlugin());
}

} // namespace

extern "C" BOOL WINAPI DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        const HANDLE thread =
            CreateThread(nullptr, 0, workerThread, nullptr, 0, nullptr);
        if (thread != nullptr) {
            CloseHandle(thread);
        }
    }
    return TRUE;
}
