#pragma once

#include <cstdio>
#include <string>

namespace au {

// Convert a wide Windows path or message to UTF-8 for the log file.
std::string wideToUtf8(const std::wstring& text);

// Human-readable Win32 error text, including the numeric code.
std::string win32ErrorText(unsigned long code);

// One log file, overwritten when opened. Other processes may read it while
// this process writes (_SH_DENYWR).
class Log final {
public:
    Log() = default;
    ~Log();

    Log(const Log&) = delete;
    Log& operator=(const Log&) = delete;

    bool open(const std::wstring& path);
    void close();
    bool isOpen() const noexcept { return file_ != nullptr; }

    void info(const std::string& message) { writeLine("INFO", message); }
    void warn(const std::string& message) { writeLine("WARN", message); }
    void error(const std::string& message) { writeLine("ERROR", message); }

private:
    void writeLine(const char* level, const std::string& message);

    std::FILE* file_ = nullptr;
};

} // namespace au
