// POSIX implementation of IncomingFile and SourceFile.

#include <fcntl.h>
#include <stdio.h>  // renameat2
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <utility>

#include "twolink/transfer/file_io.hpp"
#include "twolink/transfer/names.hpp"

namespace twolink::transfer {

namespace {

constexpr unsigned kMaxNumberedName = 9999;

mode_t process_umask() {
  static const mode_t mask = [] {
    const mode_t m = ::umask(0077);
    ::umask(m);
    return m;
  }();
  return mask;
}

enum class RenameResult : std::uint8_t { kOk, kExists, kError };

// Renames from -> to unless `to` exists. Some file systems lack
// RENAME_NOREPLACE or hard links; the last fallback checks, then renames.
RenameResult rename_no_replace(const std::filesystem::path& from, const std::filesystem::path& to) {
#ifdef RENAME_NOREPLACE
  if (::renameat2(AT_FDCWD, from.c_str(), AT_FDCWD, to.c_str(), RENAME_NOREPLACE) == 0) {
    return RenameResult::kOk;
  }
  if (errno == EEXIST) return RenameResult::kExists;
  if (errno != EINVAL && errno != ENOSYS && errno != ENOTSUP && errno != EOPNOTSUPP) {
    return RenameResult::kError;
  }
#endif
  if (::link(from.c_str(), to.c_str()) == 0) {
    ::unlink(from.c_str());
    return RenameResult::kOk;
  }
  if (errno == EEXIST) return RenameResult::kExists;
  if (errno != EPERM && errno != ENOTSUP && errno != EOPNOTSUPP && errno != ENOSYS) {
    return RenameResult::kError;
  }
  struct stat st {};
  if (::lstat(to.c_str(), &st) == 0) return RenameResult::kExists;
  if (errno != ENOENT) return RenameResult::kError;
  return ::rename(from.c_str(), to.c_str()) == 0 ? RenameResult::kOk : RenameResult::kError;
}

}  // namespace

struct IncomingFile::Impl {
  int fd = -1;
  std::filesystem::path dir;
  std::filesystem::path temp;
  bool owned = true;  // temp file still ours to delete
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
  impl->fd = ::open(impl->temp.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (impl->fd < 0) {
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
  // O_NOFOLLOW: a symbolic link fails with ELOOP. O_NONBLOCK: a FIFO does not hang.
  impl->fd = ::open(impl->temp.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY);
  if (impl->fd < 0) {
    error = errno == ENOENT ? FileError::kNotFound
            : errno == ELOOP ? FileError::kNotRegular
                             : FileError::kIoError;
    return std::nullopt;
  }
  struct stat st {};
  if (::fstat(impl->fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
      st.st_uid != ::geteuid()) {
    ::close(std::exchange(impl->fd, -1));
    impl->owned = false;  // not ours: never delete it through this object
    error = FileError::kNotRegular;
    return std::nullopt;
  }
  if (static_cast<std::uint64_t>(st.st_size) > size &&
      ::ftruncate(impl->fd, static_cast<off_t>(size)) != 0) {
    ::close(std::exchange(impl->fd, -1));
    impl->owned = false;
    error = FileError::kIoError;
    return std::nullopt;
  }
  error = FileError::kOk;
  return IncomingFile(std::move(impl));
}

const std::filesystem::path& IncomingFile::temp_path() const noexcept { return impl_->temp; }

void IncomingFile::release() noexcept {
  if (!impl_) return;
  if (impl_->fd >= 0) ::close(std::exchange(impl_->fd, -1));
  impl_->owned = false;
}

FileError IncomingFile::read_at(std::uint64_t offset, std::span<std::uint8_t> out,
                                std::size_t& got) {
  got = 0;
  if (!impl_ || impl_->fd < 0) return FileError::kIoError;
  while (got < out.size()) {
    const ssize_t n = ::pread(impl_->fd, out.data() + got, out.size() - got,
                              static_cast<off_t>(offset + got));
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) return FileError::kIoError;
    if (n == 0) break;  // end of file
    got += static_cast<std::size_t>(n);
  }
  return FileError::kOk;
}

bool remove_partial(const std::filesystem::path& dir, const TransferId& id) noexcept {
  const auto path = dir / temp_file_name(id);
  return ::unlink(path.c_str()) == 0 || errno == ENOENT;  // unlink never follows a link
}

FileError IncomingFile::write_at(std::uint64_t offset, std::span<const std::uint8_t> data) {
  if (!impl_ || impl_->fd < 0) return FileError::kIoError;
  while (!data.empty()) {
    const ssize_t n = ::pwrite(impl_->fd, data.data(), data.size(), static_cast<off_t>(offset));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return FileError::kIoError;
    data = data.subspan(static_cast<std::size_t>(n));
    offset += static_cast<std::uint64_t>(n);
  }
  return FileError::kOk;
}

FileError IncomingFile::finish(std::string_view local_name, std::filesystem::path& final_path) {
  if (!impl_ || impl_->fd < 0) return FileError::kIoError;
  const int fd = std::exchange(impl_->fd, -1);
  const bool flushed = ::fsync(fd) == 0;
  const bool moded = ::fchmod(fd, 0666 & ~process_umask()) == 0;
  const bool closed = ::close(fd) == 0;
  if (!flushed || !moded || !closed) return FileError::kIoError;  // destructor deletes it

  for (unsigned n = 0; n <= kMaxNumberedName; ++n) {
    const auto target = impl_->dir / path_from_utf8(numbered_name(local_name, n));
    switch (rename_no_replace(impl_->temp, target)) {
      case RenameResult::kOk:
        impl_->owned = false;
        final_path = target;
        return FileError::kOk;
      case RenameResult::kExists: continue;
      case RenameResult::kError: return FileError::kIoError;
    }
  }
  return FileError::kTooManyNames;
}

void IncomingFile::discard() noexcept {
  if (!impl_) return;
  if (impl_->fd >= 0) ::close(std::exchange(impl_->fd, -1));
  if (impl_->owned) {
    ::unlink(impl_->temp.c_str());
    impl_->owned = false;
  }
}

struct SourceFile::Impl {
  int fd = -1;
  std::uint64_t size = 0;
};

SourceFile::SourceFile(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
SourceFile::SourceFile(SourceFile&&) noexcept = default;
SourceFile& SourceFile::operator=(SourceFile&& other) noexcept {
  if (this != &other) {
    if (impl_ && impl_->fd >= 0) ::close(impl_->fd);
    impl_ = std::move(other.impl_);
  }
  return *this;
}
SourceFile::~SourceFile() {
  if (impl_ && impl_->fd >= 0) ::close(impl_->fd);
}

std::optional<SourceFile> SourceFile::open(const std::filesystem::path& path, FileError& error) {
  // O_NONBLOCK so that opening a FIFO does not hang; fstat rejects it below.
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
  if (fd < 0) {
    error = errno == ENOENT ? FileError::kNotFound : FileError::kIoError;
    return std::nullopt;
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    error = FileError::kNotRegular;
    return std::nullopt;
  }
  auto impl = std::make_unique<Impl>();
  impl->fd = fd;
  impl->size = static_cast<std::uint64_t>(st.st_size);
  error = FileError::kOk;
  return SourceFile(std::move(impl));
}

std::uint64_t SourceFile::size() const noexcept { return impl_ ? impl_->size : 0; }

FileError SourceFile::read_at(std::uint64_t offset, std::span<std::uint8_t> out) {
  if (!impl_ || impl_->fd < 0) return FileError::kIoError;
  while (!out.empty()) {
    const ssize_t n = ::pread(impl_->fd, out.data(), out.size(), static_cast<off_t>(offset));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return FileError::kIoError;  // error, or the file shrank
    out = out.subspan(static_cast<std::size_t>(n));
    offset += static_cast<std::uint64_t>(n);
  }
  return FileError::kOk;
}

}  // namespace twolink::transfer
