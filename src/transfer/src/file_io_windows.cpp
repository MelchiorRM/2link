// Windows implementation of IncomingFile and SourceFile.
//
// The download directory (by default under the user's profile) is accessible
// only to the user, and new files inherit its ACL.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <string>
#include <system_error>
#include <utility>

#include "twolink/transfer/file_io.hpp"
#include "twolink/transfer/names.hpp"

namespace twolink::transfer {

namespace {

constexpr unsigned kMaxNumberedName = 9999;
constexpr DWORD kMaxIo = 1u << 20;

OVERLAPPED at(std::uint64_t offset) {
  OVERLAPPED ov{};
  ov.Offset = static_cast<DWORD>(offset & 0xFFFFFFFFu);
  ov.OffsetHigh = static_cast<DWORD>(offset >> 32);
  return ov;
}

// "Downloaded from another computer" (Mark of the Web, spec §3.3.6). Fails
// quietly on file systems without alternate data streams (FAT).
void mark_as_downloaded(const std::filesystem::path& file) {
  const std::wstring stream = file.wstring() + L":Zone.Identifier";
  HANDLE h = CreateFileW(stream.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) return;
  static constexpr char kZone[] = "[ZoneTransfer]\r\nZoneId=3\r\n";
  DWORD written = 0;
  WriteFile(h, kZone, static_cast<DWORD>(sizeof kZone - 1), &written, nullptr);
  CloseHandle(h);
}

}  // namespace

struct IncomingFile::Impl {
  HANDLE handle = INVALID_HANDLE_VALUE;
  std::filesystem::path dir;
  std::filesystem::path temp;
  bool owned = true;
};

IncomingFile::IncomingFile(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
IncomingFile::IncomingFile(IncomingFile&&) noexcept = default;
IncomingFile& IncomingFile::operator=(IncomingFile&& other) noexcept {
  if (this != &other) {
    discard();
    impl_ = std::move(other.impl_);
  }
  return *this;
}
IncomingFile::~IncomingFile() { discard(); }

std::optional<IncomingFile> IncomingFile::create(const std::filesystem::path& dir,
                                                 const TransferId& id, FileError& error) {
  auto impl = std::make_unique<Impl>();
  impl->dir = dir;
  impl->temp = dir / temp_file_name(id);
  impl->handle = CreateFileW(impl->temp.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                             CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (impl->handle == INVALID_HANDLE_VALUE) {
    error = FileError::kIoError;
    return std::nullopt;
  }
  error = FileError::kOk;
  return IncomingFile(std::move(impl));
}

std::optional<IncomingFile> IncomingFile::reopen(const std::filesystem::path& dir,
                                                 const TransferId& id, std::uint64_t size,
                                                 FileError& error) {
  auto impl = std::make_unique<Impl>();
  impl->dir = dir;
  impl->temp = dir / temp_file_name(id);
  // FILE_FLAG_OPEN_REPARSE_POINT opens a symbolic link or junction itself, so
  // the check below sees it instead of following it.
  impl->handle = CreateFileW(impl->temp.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                             OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (impl->handle == INVALID_HANDLE_VALUE) {
    const DWORD err = GetLastError();
    error = (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) ? FileError::kNotFound
                                                                          : FileError::kIoError;
    impl->owned = false;
    return std::nullopt;
  }
  BY_HANDLE_FILE_INFORMATION info{};
  if (GetFileType(impl->handle) != FILE_TYPE_DISK ||
      !GetFileInformationByHandle(impl->handle, &info) ||
      (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 ||
      info.nNumberOfLinks != 1) {
    CloseHandle(std::exchange(impl->handle, INVALID_HANDLE_VALUE));
    impl->owned = false;  // not ours: never delete it through this object
    error = FileError::kNotRegular;
    return std::nullopt;
  }
  const std::uint64_t current =
      (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
  if (current > size) {
    FILE_END_OF_FILE_INFO eof{};
    eof.EndOfFile.QuadPart = static_cast<LONGLONG>(size);
    if (!SetFileInformationByHandle(impl->handle, FileEndOfFileInfo, &eof, sizeof eof)) {
      CloseHandle(std::exchange(impl->handle, INVALID_HANDLE_VALUE));
      impl->owned = false;
      error = FileError::kIoError;
      return std::nullopt;
    }
  }
  error = FileError::kOk;
  return IncomingFile(std::move(impl));
}

const std::filesystem::path& IncomingFile::temp_path() const noexcept { return impl_->temp; }

void IncomingFile::release() noexcept {
  if (!impl_) return;
  if (impl_->handle != INVALID_HANDLE_VALUE) {
    CloseHandle(std::exchange(impl_->handle, INVALID_HANDLE_VALUE));
  }
  impl_->owned = false;
}

FileError IncomingFile::read_at(std::uint64_t offset, std::span<std::uint8_t> out,
                                std::size_t& got) {
  got = 0;
  if (!impl_ || impl_->handle == INVALID_HANDLE_VALUE) return FileError::kIoError;
  while (got < out.size()) {
    OVERLAPPED ov = at(offset + got);
    const DWORD want = static_cast<DWORD>(std::min<std::size_t>(out.size() - got, kMaxIo));
    DWORD n = 0;
    if (!ReadFile(impl_->handle, out.data() + got, want, &n, &ov)) {
      if (GetLastError() == ERROR_HANDLE_EOF) break;
      return FileError::kIoError;
    }
    if (n == 0) break;  // end of file
    got += n;
  }
  return FileError::kOk;
}

bool remove_partial(const std::filesystem::path& dir, const TransferId& id) noexcept {
  const auto path = dir / temp_file_name(id);
  // DeleteFileW removes a symbolic link itself, never its target.
  return DeleteFileW(path.c_str()) != 0 || GetLastError() == ERROR_FILE_NOT_FOUND;
}

FileError IncomingFile::write_at(std::uint64_t offset, std::span<const std::uint8_t> data) {
  if (!impl_ || impl_->handle == INVALID_HANDLE_VALUE) return FileError::kIoError;
  while (!data.empty()) {
    OVERLAPPED ov = at(offset);
    const DWORD want = static_cast<DWORD>(std::min<std::size_t>(data.size(), kMaxIo));
    DWORD written = 0;
    if (!WriteFile(impl_->handle, data.data(), want, &written, &ov) || written == 0) {
      return FileError::kIoError;
    }
    data = data.subspan(written);
    offset += written;
  }
  return FileError::kOk;
}

FileError IncomingFile::finish(std::string_view local_name, std::filesystem::path& final_path) {
  if (!impl_ || impl_->handle == INVALID_HANDLE_VALUE) return FileError::kIoError;
  HANDLE h = std::exchange(impl_->handle, INVALID_HANDLE_VALUE);
  const bool flushed = FlushFileBuffers(h) != 0;
  const bool closed = CloseHandle(h) != 0;
  if (!flushed || !closed) return FileError::kIoError;
  mark_as_downloaded(impl_->temp);  // the stream moves with the file

  for (unsigned n = 0; n <= kMaxNumberedName; ++n) {
    const auto target = impl_->dir / path_from_utf8(numbered_name(local_name, n));
    // No MOVEFILE_REPLACE_EXISTING: fails if the target exists.
    if (MoveFileExW(impl_->temp.c_str(), target.c_str(), MOVEFILE_WRITE_THROUGH)) {
      impl_->owned = false;
      final_path = target;
      return FileError::kOk;
    }
    const DWORD err = GetLastError();
    if (err != ERROR_ALREADY_EXISTS && err != ERROR_FILE_EXISTS) return FileError::kIoError;
  }
  return FileError::kTooManyNames;
}

void IncomingFile::discard() noexcept {
  if (!impl_) return;
  if (impl_->handle != INVALID_HANDLE_VALUE) {
    CloseHandle(std::exchange(impl_->handle, INVALID_HANDLE_VALUE));
  }
  if (impl_->owned) {
    DeleteFileW(impl_->temp.c_str());
    impl_->owned = false;
  }
}

struct SourceFile::Impl {
  HANDLE handle = INVALID_HANDLE_VALUE;
  std::uint64_t size = 0;
};

SourceFile::SourceFile(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
SourceFile::SourceFile(SourceFile&&) noexcept = default;
SourceFile& SourceFile::operator=(SourceFile&& other) noexcept {
  if (this != &other) {
    if (impl_ && impl_->handle != INVALID_HANDLE_VALUE) CloseHandle(impl_->handle);
    impl_ = std::move(other.impl_);
  }
  return *this;
}
SourceFile::~SourceFile() {
  if (impl_ && impl_->handle != INVALID_HANDLE_VALUE) CloseHandle(impl_->handle);
}

std::optional<SourceFile> SourceFile::open(const std::filesystem::path& path, FileError& error) {
  std::error_code ec;
  const auto status = std::filesystem::status(path, ec);
  if (status.type() == std::filesystem::file_type::not_found) {
    error = FileError::kNotFound;
    return std::nullopt;
  }
  if (!ec && status.type() != std::filesystem::file_type::regular) {
    error = FileError::kNotRegular;
    return std::nullopt;
  }
  HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                         OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    const DWORD err = GetLastError();
    error = (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) ? FileError::kNotFound
                                                                          : FileError::kIoError;
    return std::nullopt;
  }
  LARGE_INTEGER size{};
  if (GetFileType(h) != FILE_TYPE_DISK || !GetFileSizeEx(h, &size)) {
    CloseHandle(h);
    error = FileError::kNotRegular;
    return std::nullopt;
  }
  auto impl = std::make_unique<Impl>();
  impl->handle = h;
  impl->size = static_cast<std::uint64_t>(size.QuadPart);
  error = FileError::kOk;
  return SourceFile(std::move(impl));
}

std::uint64_t SourceFile::size() const noexcept { return impl_ ? impl_->size : 0; }

FileError SourceFile::read_at(std::uint64_t offset, std::span<std::uint8_t> out) {
  if (!impl_ || impl_->handle == INVALID_HANDLE_VALUE) return FileError::kIoError;
  while (!out.empty()) {
    OVERLAPPED ov = at(offset);
    const DWORD want = static_cast<DWORD>(std::min<std::size_t>(out.size(), kMaxIo));
    DWORD got = 0;
    if (!ReadFile(impl_->handle, out.data(), want, &got, &ov) || got == 0) {
      return FileError::kIoError;  // error, or the file shrank (ERROR_HANDLE_EOF)
    }
    out = out.subspan(got);
    offset += got;
  }
  return FileError::kOk;
}

}  // namespace twolink::transfer
