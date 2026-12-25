#pragma once

#include <string>
#include <vector>

namespace au {

struct Settings {
    bool enabled = true;
    bool probe_only = false;
};

enum class ConfigStatus {
    Missing, // no config file: use built-in defaults
    Loaded,  // parsed, including an empty file
    Error,   // file exists but could not be used: stop without writing
};

struct ConfigResult {
    ConfigStatus status = ConfigStatus::Loaded;
    Settings settings;
    std::string error;
    std::vector<std::string> warnings;
};

ConfigResult loadSettings(const std::wstring& path);

} // namespace au
