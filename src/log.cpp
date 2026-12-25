#include "log.hpp"

#include <windows.h>

#include <cstdio>
#include <share.h>
#include <string>

namespace au {

std::string wideToUtf8(const std::wstring& text) {
    if (text.empty()) {
        return {};
    }
    const int length = static_cast<int>(text.size());
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, text.data(), length, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string result(static_cast<std::size_t>(needed), '\0');
    const int written = WideCharToMultiByte(
        CP_UTF8, 0, text.data(), length, result.data(), needed, nullptr, nullptr);
    if (written <= 0) {
        return {};
    }
    result.resize(static_cast<std::size_t>(written));
    return result;
}

std::string win32ErrorText(unsigned long code) {
    wchar_t* buffer = nullptr;
    const DWORD length = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
            FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, static_cast<DWORD>(code), 0,
        reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);

    std::wstring message;
    if (length != 0 && buffer != nullptr) {
        message.assign(buffer, length);
        while (!message.empty() &&
               (message.back() == L'\r' || message.back() == L'\n' ||
                message.back() == L' ')) {
            message.pop_back();
        }
    }
    if (buffer != nullptr) {
        LocalFree(buffer);
    }

    std::string result = "Win32 error " + std::to_string(code);
    if (!message.empty()) {
        result += ": ";
        result += wideToUtf8(message);
    }
    return result;
}

Log::~Log() {
    close();
}

bool Log::open(const std::wstring& path) {
    close();
    file_ = _wfsopen(path.c_str(), L"wb", _SH_DENYWR);
    if (file_ == nullptr) {
        return false;
    }
    static const unsigned char kBom[3] = {0xEF, 0xBB, 0xBF};
    if (std::fwrite(kBom, 1, sizeof(kBom), file_) != sizeof(kBom)) {
        close();
        return false;
    }
    std::fflush(file_);
    return true;
}

void Log::close() {
    if (file_ != nullptr) {
        std::fclose(file_);
        file_ = nullptr;
    }
}

void Log::writeLine(const char* level, const std::string& message) {
    if (file_ == nullptr) {
        return;
    }

    SYSTEMTIME now{};
    GetSystemTime(&now);
    char timestamp[40];
    std::snprintf(timestamp, sizeof(timestamp),
                  "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                  static_cast<unsigned>(now.wYear),
                  static_cast<unsigned>(now.wMonth),
                  static_cast<unsigned>(now.wDay),
                  static_cast<unsigned>(now.wHour),
                  static_cast<unsigned>(now.wMinute),
                  static_cast<unsigned>(now.wSecond),
                  static_cast<unsigned>(now.wMilliseconds));

    std::fwrite(timestamp, 1, std::char_traits<char>::length(timestamp), file_);
    std::fputc(' ', file_);
    std::fputs(level, file_);
    std::fputc(' ', file_);
    std::fwrite(message.data(), 1, message.size(), file_);
    std::fputc('\n', file_);
    std::fflush(file_);
}

} // namespace au
