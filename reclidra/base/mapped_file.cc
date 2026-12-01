#include "reclidra/base/mapped_file.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include <filesystem>
#include <string>
#include <system_error>

namespace reclidra::base {
namespace {

#ifdef _WIN32
[[nodiscard]] std::wstring Utf8ToWide(std::string_view utf8) {
  if (utf8.empty()) {
    return {};
  }
  const int needed = MultiByteToWideChar(
      CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
  if (needed <= 0) {
    return {};
  }
  std::wstring wide(static_cast<size_t>(needed), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()),
                      wide.data(), needed);
  return wide;
}

[[nodiscard]] std::string WideToUtf8(std::wstring_view wide) {
  if (wide.empty()) {
    return {};
  }
  const int needed =
      WideCharToMultiByte(CP_UTF8, 0, wide.data(),
                          static_cast<int>(wide.size()), nullptr, 0, nullptr,
                          nullptr);
  if (needed <= 0) {
    return {};
  }
  std::string utf8(static_cast<size_t>(needed), '\0');
  WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
                      utf8.data(), needed, nullptr, nullptr);
  return utf8;
}

[[nodiscard]] std::string FormatWin32Error(DWORD code) {
  LPWSTR buf = nullptr;
  const DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER |
                      FORMAT_MESSAGE_FROM_SYSTEM |
                      FORMAT_MESSAGE_IGNORE_INSERTS;
  const DWORD len = FormatMessageW(flags, nullptr, code, 0,
                                   reinterpret_cast<LPWSTR>(&buf), 0, nullptr);
  std::string msg;
  if (len > 0 && buf != nullptr) {
    msg = WideToUtf8(std::wstring_view(buf, len));
    while (!msg.empty() && (msg.back() == '\r' || msg.back() == '\n')) {
      msg.pop_back();
    }
    LocalFree(buf);
  } else {
    msg = "Win32 error " + std::to_string(code);
  }
  return msg;
}
#endif

}  // namespace

MappedFile::~MappedFile() { Close(); }

MappedFile::MappedFile(MappedFile&& other) noexcept
    : file_handle_(other.file_handle_),
      mapping_handle_(other.mapping_handle_),
      view_(other.view_),
      size_(other.size_) {
  other.file_handle_ = nullptr;
  other.mapping_handle_ = nullptr;
  other.view_ = nullptr;
  other.size_ = 0;
}

MappedFile& MappedFile::operator=(MappedFile&& other) noexcept {
  if (this != &other) {
    Close();
    file_handle_ = other.file_handle_;
    mapping_handle_ = other.mapping_handle_;
    view_ = other.view_;
    size_ = other.size_;
    other.file_handle_ = nullptr;
    other.mapping_handle_ = nullptr;
    other.view_ = nullptr;
    other.size_ = 0;
  }
  return *this;
}

std::optional<MappedFile> MappedFile::Open(std::string_view utf8_path,
                                           std::string* error_out) {
#ifdef _WIN32
  const std::wstring wide_path = Utf8ToWide(utf8_path);
  if (wide_path.empty()) {
    if (error_out != nullptr) {
      *error_out = "Empty or invalid UTF-8 file path.";
    }
    return std::nullopt;
  }

  HANDLE file =
      CreateFileW(wide_path.c_str(), GENERIC_READ,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    if (error_out != nullptr) {
      *error_out =
          "Failed to open file: " + FormatWin32Error(GetLastError());
    }
    return std::nullopt;
  }

  LARGE_INTEGER file_size{};
  if (!GetFileSizeEx(file, &file_size) || file_size.QuadPart <= 0) {
    const DWORD err = GetLastError();
    CloseHandle(file);
    if (error_out != nullptr) {
      *error_out = file_size.QuadPart == 0
                       ? "File is empty."
                       : ("Failed to query file size: " +
                          FormatWin32Error(err));
    }
    return std::nullopt;
  }

  HANDLE mapping =
      CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
  if (mapping == nullptr) {
    const DWORD err = GetLastError();
    CloseHandle(file);
    if (error_out != nullptr) {
      *error_out = "CreateFileMappingW failed: " + FormatWin32Error(err);
    }
    return std::nullopt;
  }

  const void* view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
  if (view == nullptr) {
    const DWORD err = GetLastError();
    CloseHandle(mapping);
    CloseHandle(file);
    if (error_out != nullptr) {
      *error_out = "MapViewOfFile failed: " + FormatWin32Error(err);
    }
    return std::nullopt;
  }

  MappedFile result;
  result.file_handle_ = file;
  result.mapping_handle_ = mapping;
  result.view_ = view;
  result.size_ = static_cast<size_t>(file_size.QuadPart);
  return result;
#else
  (void)utf8_path;
  if (error_out != nullptr) {
    *error_out = "MappedFile is only implemented on Windows.";
  }
  return std::nullopt;
#endif
}

void MappedFile::Close() noexcept {
#ifdef _WIN32
  if (view_ != nullptr) {
    UnmapViewOfFile(view_);
    view_ = nullptr;
  }
  if (mapping_handle_ != nullptr) {
    CloseHandle(static_cast<HANDLE>(mapping_handle_));
    mapping_handle_ = nullptr;
  }
  if (file_handle_ != nullptr) {
    CloseHandle(static_cast<HANDLE>(file_handle_));
    file_handle_ = nullptr;
  }
#endif
  size_ = 0;
}

std::string GetExecutableDirectory() {
#ifdef _WIN32
  std::wstring buf(MAX_PATH, L'\0');
  for (;;) {
    const DWORD len = GetModuleFileNameW(nullptr, buf.data(),
                                         static_cast<DWORD>(buf.size()));
    if (len == 0) {
      return ".";
    }
    if (len < buf.size() - 1) {
      buf.resize(len);
      break;
    }
    buf.resize(buf.size() * 2);
  }
  std::filesystem::path exe_path(buf);
  return WideToUtf8(exe_path.parent_path().wstring());
#else
  return ".";
#endif
}

std::string GetSanitizedFileStem(std::string_view path) {
#ifdef _WIN32
  std::filesystem::path p(Utf8ToWide(path));
  std::string stem = WideToUtf8(p.stem().wstring());
#else
  std::filesystem::path p(path);
  std::string stem = p.stem().string();
#endif
  if (stem.empty()) {
    stem = "unknown";
  }
  for (char& ch : stem) {
    const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                    (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
                    ch == '.';
    if (!ok) {
      ch = '_';
    }
  }
  return stem;
}

std::optional<std::string> GetEnvVar(std::string_view name) {
#ifdef _WIN32
  const std::wstring wname = Utf8ToWide(name);
  if (wname.empty()) {
    return std::nullopt;
  }
  const DWORD needed = GetEnvironmentVariableW(wname.c_str(), nullptr, 0);
  if (needed == 0) {
    return std::nullopt;
  }
  std::wstring val(needed, L'\0');
  const DWORD written = GetEnvironmentVariableW(wname.c_str(), val.data(),
                                                needed);
  if (written == 0) {
    return std::nullopt;
  }
  val.resize(written);
  std::string utf8 = WideToUtf8(val);
  if (utf8.empty()) {
    return std::nullopt;
  }
  return utf8;
#else
  (void)name;
  return std::nullopt;
#endif
}

}  // namespace reclidra::base
