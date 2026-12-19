// Fuzz target for the transfer payload decoders (spec v0.3 §3.3, tests F11, F15).
// The first byte picks the frame type (low nibble: 0x20 + n), the rest is the
// payload.
//
// Invariants checked:
//  1. No crash, leak or UB (run under ASan/UBSan).
//  2. An accepted offer has a valid FILE_NAME and re-encodes to an offer that
//     decodes to the same value.
//  3. Fixed-layout payloads (reason, chunk index, CHUNK_DATA, HASH_LIST,
//     TRANSFER_RESUME) re-encode to exactly the input bytes, or for a reason
//     to its canonical value.
//  4. A TRANSFER_RESUME that fits a chunk count covers exactly resume_span()
//     chunks.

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
    case 0x8: {  // TRANSFER_RESUME
      const auto r = decode_resume(p);
      if (!r) return 0;
      check(!r->bitmap.empty() && r->bitmap.size() <= kResumeSpan / 8);
      // The chunk count a transfer could have: derived from the input.
      const std::uint64_t count = std::uint64_t{r->first_index} + r->bitmap.size() * 8 - (data[0] >> 5);
      if (resume_bitmap_fits(*r, count)) {
        const std::uint32_t n = resume_span(count, r->first_index);
        check(n >= 1 && n <= kResumeSpan && r->bitmap.size() == (n + 7) / 8);
        std::vector<bool> bits(n);
        for (std::uint32_t i = 0; i < n; ++i) bits[i] = r->present(i);
        check(same(encode_resume(r->first_index, bits), p));
      }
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
