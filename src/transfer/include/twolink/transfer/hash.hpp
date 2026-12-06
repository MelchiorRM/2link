#pragma once

// Chunk and file hashing for transfers (spec §3.3.3): BLAKE3 leaf hashes of
// 256 KiB chunks, combined into a Merkle tree with the RFC 6962 shape and
// prefixes.
//
//   leaf(i)       = BLAKE3(0x00 || chunk i)
//   MTH([])       = BLAKE3("")
//   MTH([l])      = l
//   MTH(L[0..n))  = BLAKE3(0x01 || MTH(L[0..k)) || MTH(L[k..n))),
//                   k = largest power of two smaller than n

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace twolink::transfer {

inline constexpr std::size_t kHashSize = 32;
inline constexpr std::uint32_t kChunkSize = 262'144;  // CHUNK_SIZE, 256 KiB

using Hash = std::array<std::uint8_t, kHashSize>;

// ceil(file_size / kChunkSize).
[[nodiscard]] constexpr std::uint64_t chunk_count(std::uint64_t file_size) noexcept {
  return file_size / kChunkSize + (file_size % kChunkSize != 0 ? 1 : 0);
}

// Length of chunk `index`; 0 if the index is past the end.
[[nodiscard]] constexpr std::uint32_t chunk_length(std::uint64_t file_size,
                                                   std::uint64_t index) noexcept {
  if (index >= chunk_count(file_size)) return 0;
  const std::uint64_t start = index * kChunkSize;
  const std::uint64_t left = file_size - start;
  return left < kChunkSize ? static_cast<std::uint32_t>(left) : kChunkSize;
}

// Leaf hash of a chunk that arrives in pieces (CHUNK_DATA frames).
class LeafHasher {
 public:
  LeafHasher();
  ~LeafHasher();
  LeafHasher(LeafHasher&&) noexcept;
  LeafHasher& operator=(LeafHasher&&) noexcept;
  LeafHasher(const LeafHasher&) = delete;
  LeafHasher& operator=(const LeafHasher&) = delete;

  void update(std::span<const std::uint8_t> data) noexcept;
  // Returns the leaf hash and starts over for the next chunk.
  [[nodiscard]] Hash finish() noexcept;

 private:
  struct State;
  std::unique_ptr<State> state_;
};

// leaf(chunk) in one call.
[[nodiscard]] Hash leaf_hash(std::span<const std::uint8_t> chunk) noexcept;

// BLAKE3(0x01 || left || right).
[[nodiscard]] Hash node_hash(const Hash& left, const Hash& right) noexcept;

// MTH(leaves); BLAKE3("") for no leaves.
[[nodiscard]] Hash merkle_root(std::span<const Hash> leaves) noexcept;

}  // namespace twolink::transfer
