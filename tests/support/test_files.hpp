#pragma once

// Test helpers for file transfer: files with known content, reading them back,
// and looking up transfer events a TestNode recorded.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <vector>

#include "test_node.hpp"

namespace twolink::test {

using twolink::transfer::TransferEvent;

// Deterministic pseudo-random bytes: the same (size, seed) gives the same data.
inline std::vector<char> pattern(std::size_t size, std::uint64_t seed = 1) {
  std::vector<char> data(size);
  std::mt19937_64 rng(seed);
  for (std::size_t i = 0; i < size; i += 8) {
    const std::uint64_t r = rng();
    for (std::size_t k = 0; k < 8 && i + k < size; ++k) data[i + k] = static_cast<char>(r >> (8 * k));
  }
  return data;
}

inline fs::path write_file(const fs::path& path, std::size_t size, std::uint64_t seed = 1) {
  fs::create_directories(path.parent_path());
  const auto data = pattern(size, seed);
  std::ofstream(path, std::ios::binary).write(data.data(), static_cast<std::streamsize>(data.size()));
  return path;
}

// In one read: byte by byte takes seconds per MiB under ASan.
inline std::vector<char> read_file(const fs::path& path) {
  std::error_code ec;
  const auto size = fs::file_size(path, ec);
  if (ec) return {};
  std::vector<char> data(static_cast<std::size_t>(size));
  std::ifstream(path, std::ios::binary).read(data.data(), static_cast<std::streamsize>(data.size()));
  return data;
}

// The first recorded event of this kind, or nullptr.
inline const TransferEvent* find_event(const TestNode& n, TransferEvent::Kind kind) {
  for (const auto& e : n.transfers) {
    if (e.kind == kind) return &e;
  }
  return nullptr;
}

inline std::size_t count_events(const TestNode& n, TransferEvent::Kind kind) {
  std::size_t c = 0;
  for (const auto& e : n.transfers) c += e.kind == kind ? 1 : 0;
  return c;
}

// Number of directory entries (files, including temporary ones).
inline std::size_t entries(const fs::path& dir) {
  if (!fs::exists(dir)) return 0;
  return static_cast<std::size_t>(std::distance(fs::directory_iterator(dir), fs::directory_iterator()));
}

}  // namespace twolink::test
