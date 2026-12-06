#include "twolink/transfer/hash.hpp"

#include <blake3.h>

namespace twolink::transfer {

namespace {

constexpr std::uint8_t kLeafPrefix = 0x00;
constexpr std::uint8_t kNodePrefix = 0x01;

Hash finalize(blake3_hasher& h) noexcept {
  Hash out{};
  blake3_hasher_finalize(&h, out.data(), out.size());
  return out;
}

// MTH over a non-empty range.
Hash subtree(std::span<const Hash> leaves) noexcept {
  if (leaves.size() == 1) return leaves.front();
  std::size_t k = 1;
  while (k * 2 < leaves.size()) k *= 2;
  return node_hash(subtree(leaves.first(k)), subtree(leaves.subspan(k)));
}

}  // namespace

struct LeafHasher::State {
  blake3_hasher hasher;
};

LeafHasher::LeafHasher() : state_(std::make_unique<State>()) {
  blake3_hasher_init(&state_->hasher);
  blake3_hasher_update(&state_->hasher, &kLeafPrefix, 1);
}

LeafHasher::~LeafHasher() = default;
LeafHasher::LeafHasher(LeafHasher&&) noexcept = default;
LeafHasher& LeafHasher::operator=(LeafHasher&&) noexcept = default;

void LeafHasher::update(std::span<const std::uint8_t> data) noexcept {
  blake3_hasher_update(&state_->hasher, data.data(), data.size());
}

Hash LeafHasher::finish() noexcept {
  const Hash out = finalize(state_->hasher);
  blake3_hasher_reset(&state_->hasher);
  blake3_hasher_update(&state_->hasher, &kLeafPrefix, 1);
  return out;
}

Hash leaf_hash(std::span<const std::uint8_t> chunk) noexcept {
  blake3_hasher h;
  blake3_hasher_init(&h);
  blake3_hasher_update(&h, &kLeafPrefix, 1);
  blake3_hasher_update(&h, chunk.data(), chunk.size());
  return finalize(h);
}

Hash node_hash(const Hash& left, const Hash& right) noexcept {
  blake3_hasher h;
  blake3_hasher_init(&h);
  blake3_hasher_update(&h, &kNodePrefix, 1);
  blake3_hasher_update(&h, left.data(), left.size());
  blake3_hasher_update(&h, right.data(), right.size());
  return finalize(h);
}

Hash merkle_root(std::span<const Hash> leaves) noexcept {
  if (leaves.empty()) {
    blake3_hasher h;
    blake3_hasher_init(&h);
    return finalize(h);
  }
  return subtree(leaves);
}

}  // namespace twolink::transfer
