// Spec v0.2 §3.3.3: chunk geometry, leaf hashes and the Merkle root (F3).

#include "twolink/transfer/hash.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "merkle_vectors.hpp"

namespace twolink::transfer {
namespace {

std::string hex(const Hash& h) {
  constexpr char kDigits[] = "0123456789abcdef";
  std::string s;
  for (const auto b : h) {
    s += kDigits[b >> 4];
    s += kDigits[b & 0x0F];
  }
  return s;
}

// Byte k of a test file is k % 251 (same as gen_merkle_vectors.py).
std::vector<std::uint8_t> content(std::uint64_t n) {
  std::vector<std::uint8_t> v(n);
  for (std::uint64_t k = 0; k < n; ++k) v[k] = static_cast<std::uint8_t>(k % 251);
  return v;
}

std::vector<Hash> leaves_of(const std::vector<std::uint8_t>& file) {
  std::vector<Hash> leaves;
  for (std::uint64_t i = 0; i < chunk_count(file.size()); ++i) {
    const auto len = chunk_length(file.size(), i);
    leaves.push_back(leaf_hash({file.data() + i * kChunkSize, len}));
  }
  return leaves;
}

TEST(TransferHash, ChunkGeometry) {
  EXPECT_EQ(chunk_count(0), 0u);
  EXPECT_EQ(chunk_count(1), 1u);
  EXPECT_EQ(chunk_count(kChunkSize), 1u);
  EXPECT_EQ(chunk_count(kChunkSize + 1), 2u);
  EXPECT_EQ(chunk_count(64ull << 30), 262'144u);  // MAX_FILE_SIZE

  EXPECT_EQ(chunk_length(0, 0), 0u);
  EXPECT_EQ(chunk_length(1, 0), 1u);
  EXPECT_EQ(chunk_length(kChunkSize + 1, 0), kChunkSize);
  EXPECT_EQ(chunk_length(kChunkSize + 1, 1), 1u);
  EXPECT_EQ(chunk_length(kChunkSize + 1, 2), 0u);
  EXPECT_EQ(chunk_length(2 * kChunkSize, 1), kChunkSize);
  // No overflow at the top of the u64 range.
  EXPECT_EQ(chunk_count(UINT64_MAX), UINT64_MAX / kChunkSize + 1);
  EXPECT_EQ(chunk_length(UINT64_MAX, UINT64_MAX / kChunkSize), UINT64_MAX % kChunkSize);
}

TEST(TransferHash, F3_MatchesIndependentVectors) {
  for (const auto& v : vectors::kMerkleVectors) {
    SCOPED_TRACE(v.file_size);
    const auto file = content(v.file_size);
    const auto leaves = leaves_of(file);
    if (!leaves.empty()) {
      EXPECT_EQ(hex(leaves.front()), v.first_leaf);
    }
    EXPECT_EQ(hex(merkle_root(leaves)), v.root);
  }
}

TEST(TransferHash, EmptyRootIsBlake3OfNothing) {
  EXPECT_EQ(hex(merkle_root({})),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
}

TEST(TransferHash, TreeShapeFollowsRfc6962) {
  std::vector<Hash> l(5);
  for (std::size_t i = 0; i < l.size(); ++i) l[i].fill(static_cast<std::uint8_t>(i + 1));
  EXPECT_EQ(merkle_root({l.data(), 1}), l[0]);
  EXPECT_EQ(merkle_root({l.data(), 2}), node_hash(l[0], l[1]));
  EXPECT_EQ(merkle_root({l.data(), 3}), node_hash(node_hash(l[0], l[1]), l[2]));
  const Hash four = node_hash(node_hash(l[0], l[1]), node_hash(l[2], l[3]));
  EXPECT_EQ(merkle_root({l.data(), 4}), four);
  EXPECT_EQ(merkle_root(l), node_hash(four, l[4]));
}

TEST(TransferHash, LeafAndNodeAreDomainSeparated) {
  // A 64-byte chunk equal to two concatenated hashes must not hash like a node.
  Hash a{};
  Hash b{};
  a.fill(0xAA);
  b.fill(0xBB);
  std::vector<std::uint8_t> chunk(a.begin(), a.end());
  chunk.insert(chunk.end(), b.begin(), b.end());
  EXPECT_NE(leaf_hash(chunk), node_hash(a, b));
}

TEST(TransferHash, IncrementalLeafEqualsOneShot) {
  const auto file = content(kChunkSize);
  LeafHasher h;
  for (std::size_t off = 0; off < file.size(); off += 65'511) {
    const std::size_t n = std::min<std::size_t>(65'511, file.size() - off);
    h.update({file.data() + off, n});
  }
  EXPECT_EQ(h.finish(), leaf_hash(file));
  // finish() starts over.
  h.update({file.data(), 10});
  EXPECT_EQ(h.finish(), leaf_hash({file.data(), 10}));
  EXPECT_EQ(h.finish(), leaf_hash({}));
}

TEST(TransferHash, F3_AnyChangeChangesTheRoot) {
  auto file = content(3 * kChunkSize + 7);
  const Hash root = merkle_root(leaves_of(file));
  file[2 * kChunkSize + 3] ^= 1;
  EXPECT_NE(merkle_root(leaves_of(file)), root);
  // Swapping two chunks also changes it.
  auto swapped = content(2 * kChunkSize);
  const Hash before = merkle_root(leaves_of(swapped));
  std::swap_ranges(swapped.begin(), swapped.begin() + kChunkSize, swapped.begin() + kChunkSize);
  EXPECT_NE(merkle_root(leaves_of(swapped)), before);
}

}  // namespace
}  // namespace twolink::transfer
