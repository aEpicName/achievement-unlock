#pragma once

namespace au {

// Runs on the worker thread created by DllMain. Returns 0 on a clean stop
// (including disabled/probe/already-patched). Returns non-zero on a refusal
// or if writes succeeded but cache flush/page-protection restoration did not.
int runPlugin();

} // namespace au
