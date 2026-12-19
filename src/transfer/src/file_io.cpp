// Platform-independent parts of file_io.hpp.

#include "twolink/transfer/file_io.hpp"

#include <system_error>

namespace twolink::transfer {

std::string_view to_string(FileError error) noexcept {
  switch (error) {
    case FileError::kOk: return "ok";
    case FileError::kNotFound: return "file not found";
    case FileError::kNotRegular: return "not a regular file";
    case FileError::kTooManyNames: return "no free file name";
    case FileError::kIoError: return "file read or write failed";
  }
  return "unknown";
}

FileError ensure_download_dir(const std::filesystem::path& dir) {
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  if (ec || !std::filesystem::is_directory(dir, ec)) return FileError::kIoError;
  return FileError::kOk;
}

bool fits_free_space(const std::filesystem::path& dir, std::uint64_t size) {
  std::error_code ec;
  const auto info = std::filesystem::space(dir, ec);
  if (ec || info.available == static_cast<std::uintmax_t>(-1)) return false;
  return size <= info.available && info.available - size >= kSpaceMargin;
}

std::string temp_file_name(const TransferId& id) {
  constexpr char kDigits[] = "0123456789abcdef";
  std::string s = ".2link-";
  for (const auto b : id) {
    s += kDigits[b >> 4];
    s += kDigits[b & 0x0F];
  }
  return s + ".part";
}

std::vector<bool> present_chunks(IncomingFile& file, std::span<const Hash> leaves,
                                 std::uint64_t size, std::uint32_t first, std::uint32_t count,
                                 FileError& error) {
  std::vector<bool> present(count, false);
  std::vector<std::uint8_t> buf(kChunkSize);
  for (std::uint32_t k = 0; k < count; ++k) {
    const std::uint64_t i = std::uint64_t{first} + k;
    const auto len = chunk_length(size, i);
    std::size_t got = 0;
    error = file.read_at(i * kChunkSize, {buf.data(), len}, got);
    if (error != FileError::kOk) return {};
    present[k] = got == len && leaf_hash({buf.data(), len}) == leaves[static_cast<std::size_t>(i)];
  }
  error = FileError::kOk;
  return present;
}

std::optional<FileHashes> hash_file(SourceFile& file, FileError& error) {
  FileHashes out;
  const std::uint64_t size = file.size();
  const std::uint64_t count = chunk_count(size);
  out.leaves.reserve(static_cast<std::size_t>(count));
  std::vector<std::uint8_t> buf(kChunkSize);
  for (std::uint64_t i = 0; i < count; ++i) {
    const auto len = chunk_length(size, i);
    error = file.read_at(i * kChunkSize, {buf.data(), len});
    if (error != FileError::kOk) return std::nullopt;
    out.leaves.push_back(leaf_hash({buf.data(), len}));
  }
  out.root = merkle_root(out.leaves);
  error = FileError::kOk;
  return out;
}

}  // namespace twolink::transfer
