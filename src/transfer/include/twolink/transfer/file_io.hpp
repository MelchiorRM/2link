#pragma once

// Disk side of a transfer (spec v0.2 §3.3.6; threat model F1, F2, F4, F8).
//
// Receiver: IncomingFile writes chunks into an exclusively created, owner-only
// temporary file in the download directory, then finish() gives it its final
// name without ever replacing an existing file. The temporary file is deleted
// if the transfer does not finish.
//
// Sender: SourceFile reads chunks of the offered file; hash_file() computes
// the leaf hashes and root for the offer.

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "twolink/transfer/hash.hpp"
#include "twolink/transfer/payloads.hpp"

namespace twolink::transfer {

enum class FileError : std::uint8_t {
  kOk,
  kNotFound,       // source missing
  kNotRegular,     // source is a directory, device, ...
  kTooManyNames,   // every "name (n)" up to 9999 exists
  kIoError,
};

[[nodiscard]] std::string_view to_string(FileError error) noexcept;

// Free space kept in reserve when deciding whether an offer fits (§3.3.2 step 4).
inline constexpr std::uint64_t kSpaceMargin = 64ull << 20;

// Creates the download directory if needed.
[[nodiscard]] FileError ensure_download_dir(const std::filesystem::path& dir);

// True if `size` plus kSpaceMargin fits in the free space of dir. False if the
// free space cannot be read.
[[nodiscard]] bool fits_free_space(const std::filesystem::path& dir, std::uint64_t size);

// ".2link-<transfer id hex>.part"
[[nodiscard]] std::string temp_file_name(const TransferId& id);

class IncomingFile {
 public:
  // Creates dir/temp_file_name(id) exclusively, readable only by the user.
  [[nodiscard]] static std::optional<IncomingFile> create(const std::filesystem::path& dir,
                                                          const TransferId& id,
                                                          FileError& error);

  // Reopens the temporary file of an interrupted transfer (spec v0.3 §3.3.7,
  // threat model F6). Refuses (kNotRegular) a symbolic link or other reparse
  // point, anything but a regular file, a file with more than one hard link
  // (writing would change the other name too), and on POSIX a file owned by
  // someone else. Cuts the file to `size` if it is longer, so bytes appended
  // to it cannot end up in the final file. kNotFound if there is none.
  [[nodiscard]] static std::optional<IncomingFile> reopen(const std::filesystem::path& dir,
                                                          const TransferId& id, std::uint64_t size,
                                                          FileError& error);

  IncomingFile(IncomingFile&&) noexcept;
  IncomingFile& operator=(IncomingFile&&) noexcept;
  IncomingFile(const IncomingFile&) = delete;
  IncomingFile& operator=(const IncomingFile&) = delete;
  ~IncomingFile();  // discard() unless finished

  [[nodiscard]] FileError write_at(std::uint64_t offset, std::span<const std::uint8_t> data);
  // Reads up to out.size() bytes at offset; `got` is less at the end of the file.
  [[nodiscard]] FileError read_at(std::uint64_t offset, std::span<std::uint8_t> out,
                                  std::size_t& got);

  // Flushes to disk, drops the owner-only mode for 0666 masked by the umask
  // (never executable), marks the file as downloaded on Windows, and renames it
  // to dir/local_name, or "local_name (n)" if that exists. local_name must come
  // from local_file_name(). On success final_path is set and the file is no
  // longer owned by this object.
  [[nodiscard]] FileError finish(std::string_view local_name, std::filesystem::path& final_path);

  // Closes and deletes the temporary file. Idempotent.
  void discard() noexcept;
  // Closes the temporary file and keeps it, for an interrupted transfer that
  // can be resumed (spec v0.3 §3.3.7). Idempotent.
  void release() noexcept;

  [[nodiscard]] const std::filesystem::path& temp_path() const noexcept;

 private:
  struct Impl;
  explicit IncomingFile(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

class SourceFile {
 public:
  [[nodiscard]] static std::optional<SourceFile> open(const std::filesystem::path& path,
                                                      FileError& error);

  SourceFile(SourceFile&&) noexcept;
  SourceFile& operator=(SourceFile&&) noexcept;
  SourceFile(const SourceFile&) = delete;
  SourceFile& operator=(const SourceFile&) = delete;
  ~SourceFile();

  // Size when opened.
  [[nodiscard]] std::uint64_t size() const noexcept;
  // Reads exactly out.size() bytes at offset; kIoError on a short read (the
  // file shrank) or a read error.
  [[nodiscard]] FileError read_at(std::uint64_t offset, std::span<std::uint8_t> out);

 private:
  struct Impl;
  explicit SourceFile(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

// Deletes dir/temp_file_name(id) of an expired or unusable transfer, without
// following a link. True if it is gone (also when there was none).
bool remove_partial(const std::filesystem::path& dir, const TransferId& id) noexcept;

// Resume check (§3.3.7): for chunks [first, first + count), whether the partial
// file holds the whole chunk and it matches its leaf hash. Chunks past the end
// of the file are missing. Precondition: leaves.size() == chunk_count(size)
// and first + count <= leaves.size().
[[nodiscard]] std::vector<bool> present_chunks(IncomingFile& file, std::span<const Hash> leaves,
                                               std::uint64_t size, std::uint32_t first,
                                               std::uint32_t count, FileError& error);

struct FileHashes {
  std::vector<Hash> leaves;
  Hash root{};
};

// Reads the whole file chunk by chunk and hashes it (§3.3.3).
[[nodiscard]] std::optional<FileHashes> hash_file(SourceFile& file, FileError& error);

}  // namespace twolink::transfer
