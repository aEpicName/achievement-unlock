#include "config.hpp"

#include <windows.h>

#include <cstddef>
#include <string>
#include <utility>

#include "log.hpp"

namespace au {
namespace {

constexpr std::size_t kMaxConfigBytes = 64 * 1024;

bool isAsciiSpace(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
           c == '\v' || c == '\f';
}

std::string trim(const std::string& text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && isAsciiSpace(text[begin])) {
        ++begin;
    }
    while (end > begin && isAsciiSpace(text[end - 1])) {
        --end;
    }
    return text.substr(begin, end - begin);
}

std::string asciiLower(std::string text) {
    for (char& c : text) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return text;
}

bool parseBool(const std::string& text, bool& value) {
    if (text == "1" || text == "true" || text == "yes" || text == "on") {
        value = true;
        return true;
    }
    if (text == "0" || text == "false" || text == "no" || text == "off") {
        value = false;
        return true;
    }
    return false;
}

ConfigResult failResult(ConfigResult result, std::string message) {
    result.status = ConfigStatus::Error;
    result.error = std::move(message);
    return result;
}

} // namespace

ConfigResult loadSettings(const std::wstring& path) {
    ConfigResult result;

    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            result.status = ConfigStatus::Missing;
            return result;
        }
        return failResult(std::move(result),
                          "cannot open config file: " + win32ErrorText(error));
    }

    std::string bytes;
    char buffer[4096];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(file, buffer, static_cast<DWORD>(sizeof(buffer)), &got,
                      nullptr)) {
            const DWORD error = GetLastError();
            CloseHandle(file);
            return failResult(std::move(result),
                              "cannot read config file: " +
                                  win32ErrorText(error));
        }
        if (got == 0) {
            break;
        }
        if (bytes.size() + static_cast<std::size_t>(got) > kMaxConfigBytes) {
            CloseHandle(file);
            return failResult(std::move(result),
                              "config file is larger than 65536 bytes");
        }
        bytes.append(buffer, static_cast<std::size_t>(got));
    }
    CloseHandle(file);

    // Tolerate a UTF-8 BOM. Keys and values are ASCII; comments may be UTF-8.
    if (bytes.size() >= 3 &&
        static_cast<unsigned char>(bytes[0]) == 0xEF &&
        static_cast<unsigned char>(bytes[1]) == 0xBB &&
        static_cast<unsigned char>(bytes[2]) == 0xBF) {
        bytes.erase(0, 3);
    }
    if (bytes.find('\0') != std::string::npos) {
        return failResult(std::move(result),
                          "config file contains a NUL byte");
    }

    Settings settings;
    bool inGeneral = true; // keys before any section are accepted as [general]
    std::size_t position = 0;
    while (position <= bytes.size()) {
        const std::size_t newline = bytes.find('\n', position);
        const std::size_t end =
            newline == std::string::npos ? bytes.size() : newline;
        const std::string line = trim(bytes.substr(position, end - position));
        position = end == bytes.size() ? bytes.size() + 1 : newline + 1;

        if (line.empty() || line.front() == ';' || line.front() == '#') {
            continue;
        }

        if (line.front() == '[') {
            if (line.back() != ']') {
                result.warnings.push_back(
                    "malformed section header ignored: " + line);
                continue;
            }
            const std::string section =
                asciiLower(trim(line.substr(1, line.size() - 2)));
            inGeneral = section == "general";
            if (!inGeneral) {
                result.warnings.push_back("unknown section [" + section +
                                          "] ignored");
            }
            continue;
        }

        const std::size_t equals = line.find('=');
        if (equals == std::string::npos) {
            result.warnings.push_back("malformed line ignored: " + line);
            continue;
        }

        const std::string key = asciiLower(trim(line.substr(0, equals)));
        const std::string value =
            asciiLower(trim(line.substr(equals + 1)));
        if (!inGeneral) {
            continue;
        }
        if (key.empty()) {
            result.warnings.push_back("line with an empty key ignored");
            continue;
        }

        if (key == "enabled" || key == "probe_only") {
            bool parsed = false;
            if (!parseBool(value, parsed)) {
                return failResult(
                    std::move(result),
                    "invalid value for '" + key + "': '" + value +
                        "' (expected 0/1, true/false, yes/no, or on/off)");
            }
            if (key == "enabled") {
                settings.enabled = parsed;
            } else {
                settings.probe_only = parsed;
            }
        } else {
            result.warnings.push_back("unknown key '" + key + "' ignored");
        }
    }

    result.status = ConfigStatus::Loaded;
    result.settings = settings;
    return result;
}

} // namespace au
