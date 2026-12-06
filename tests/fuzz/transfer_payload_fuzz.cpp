// Fuzz target for the transfer payload decoders (spec v0.2 §3.3, test F11).
// The first byte picks the frame type (low nibble: 0x20 + n), the rest is the
// payload.
//
// Invariants checked:
//  1. No crash, leak or UB (run under ASan/UBSan).
//  2. An accepted offer has a valid FILE_NAME and re-encodes to an offer that
//     decodes to the same value.
//  3. Fixed-layout payloads (reason, chunk index, CHUNK_DATA, HASH_LIST)
//     re-encode to exactly the input bytes, or for a reason to its canonical
//     value.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <vector>

#include "twolink/transfer/payloads.hpp"

namespace {

void check(bool condition) {
  if (!condition) std::abort();
}

bool same(const std::vector<std::uint8_t>& a, std::span<const std::uint8_t> b) {
  return std::equal(a.begin(), a.end(), b.begin(), b.end());
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace twolink::transfer;
  if (size == 0) return 0;
  const std::span<const std::uint8_t> p(data + 1, size - 1);
  switch (data[0] & 0x0F) {
    case 0x0: {  // TRANSFER_OFFER
      const auto o = decode_offer(p);
      if (!o) return 0;
      check(is_valid_file_name(o->name));
      check(decode_offer(encode_offer(*o)) == o);
      break;
    }
    case 0x1:
    case 0x7: check(decode_empty(p) == p.empty()); break;
    case 0x2:
    case 0x6: {  // TRANSFER_REJECT, TRANSFER_CANCEL
      const auto r = decode_reason(p);
      if (r) check(decode_reason(encode_reason(*r)) == r);
      break;
    }
    case 0x3:
    case 0x5: {  // CHUNK_REQUEST, CHUNK_ACK
      const auto i = decode_chunk_index(p);
      if (i) check(same(encode_chunk_index(*i), p));
      break;
    }
    case 0x4: {  // CHUNK_DATA
      const auto c = decode_chunk_data(p);
      if (!c) return 0;
      check(!c->data.empty() && c->data.size() <= kMaxChunkData);
      check(same(encode_chunk_data(c->index, c->offset, c->data), p));
      break;
    }
    case 0x9: {  // HASH_LIST
      const auto l = decode_hash_list(p);
      if (!l) return 0;
      check(l->count() >= 1 && l->count() <= kMaxHashesPerFrame);
      std::vector<Hash> hashes;
      for (std::size_t i = 0; i < l->count(); ++i) hashes.push_back(l->at(i));
      check(same(encode_hash_list(l->first_index, hashes), p));
      break;
    }
    default: break;
  }
  return 0;
}
