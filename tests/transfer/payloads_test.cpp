// Spec v0.2 §3.3 transfer payload codecs (F1 wire rules, F11).

#include "twolink/transfer/payloads.hpp"

#include <cstdint>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "twolink/core/tlv.hpp"

namespace twolink::transfer {
namespace {

Offer sample_offer() {
  Offer o;
  for (std::size_t i = 0; i < o.id.size(); ++i) o.id[i] = static_cast<std::uint8_t>(i + 1);
  o.name = "report.pdf";
  o.size = 5 * static_cast<std::uint64_t>(kChunkSize) - 100;
  o.root.fill(0xAB);
  return o;
}

std::span<const std::uint8_t> bytes_of(std::string_view s) {
  return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

// An offer TLV list built field by field, so tests can drop, repeat or alter one.
struct OfferBuilder {
  Bytes out;
  OfferBuilder& add(std::uint8_t tag, std::span<const std::uint8_t> v) {
    append_tlv(out, tag, v);
    return *this;
  }
  OfferBuilder& id() { return add(0x01, Bytes(16, 7)); }
  OfferBuilder& name(std::string_view n = "a.txt") { return add(0x02, bytes_of(n)); }
  OfferBuilder& size() { return add(0x03, Bytes{0, 0, 0, 0, 0, 0, 0, 9}); }
  OfferBuilder& chunk(std::uint32_t c = kChunkSize) {
    return add(0x04, Bytes{static_cast<std::uint8_t>(c >> 24), static_cast<std::uint8_t>(c >> 16),
                           static_cast<std::uint8_t>(c >> 8), static_cast<std::uint8_t>(c)});
  }
  OfferBuilder& root() { return add(0x05, Bytes(32, 1)); }
};

OfferError offer_error(const Bytes& b) {
  OfferError e = OfferError::kOk;
  EXPECT_FALSE(decode_offer(b, &e));
  return e;
}

TEST(TransferPayloads, OfferRoundTrip) {
  const Offer o = sample_offer();
  OfferError e = OfferError::kMalformedList;
  const auto back = decode_offer(encode_offer(o), &e);
  ASSERT_TRUE(back);
  EXPECT_EQ(e, OfferError::kOk);
  EXPECT_EQ(*back, o);
}

TEST(TransferPayloads, OfferEmptyFileAndMaxName) {
  Offer o = sample_offer();
  o.size = 0;
  o.name = std::string(kMaxFileName, 'x');
  EXPECT_EQ(decode_offer(encode_offer(o)), o);
  o.name = "\xC3\xA9t\xC3\xA9 \xF0\x9F\x93\x84.txt";  // "été 📄.txt"
  EXPECT_EQ(decode_offer(encode_offer(o)), o);
}

TEST(TransferPayloads, F1_FileNameWireRules) {
  for (const char* ok : {"a", "a.txt", "..a", "a..", "...", "CON", "a:b", "x y", "-rf", "~"}) {
    EXPECT_TRUE(is_valid_file_name(ok)) << ok;
  }
  const std::string nul("a\0b", 3);
  for (const std::string& bad :
       {std::string(), std::string("."), std::string(".."), std::string("../x"),
        std::string("/etc/passwd"), std::string("C:\\x"), std::string("\\\\host\\share"),
        std::string("a/b"), nul, std::string("a\nb"), std::string("a\tb"), std::string("a\x7F"),
        std::string("\x1B[31m"), std::string(kMaxFileName + 1, 'x'), std::string("\xC0\xAF"),
        std::string("\xFF"), std::string("a\xE2\x82")}) {
    EXPECT_FALSE(is_valid_file_name(bad)) << bad;
  }
}

TEST(TransferPayloads, F11_OfferRejectsBadNames) {
  EXPECT_EQ(offer_error(OfferBuilder{}.id().name("../etc").size().chunk().root().out),
            OfferError::kBadName);
  EXPECT_EQ(offer_error(OfferBuilder{}.id().name("").size().chunk().root().out),
            OfferError::kBadName);
  EXPECT_EQ(offer_error(OfferBuilder{}.id().name("..").size().chunk().root().out),
            OfferError::kBadName);
}

TEST(TransferPayloads, F11_OfferRequiresEveryField) {
  EXPECT_TRUE(decode_offer(OfferBuilder{}.id().name().size().chunk().root().out));
  EXPECT_EQ(offer_error(OfferBuilder{}.name().size().chunk().root().out), OfferError::kMissingField);
  EXPECT_EQ(offer_error(OfferBuilder{}.id().size().chunk().root().out), OfferError::kMissingField);
  EXPECT_EQ(offer_error(OfferBuilder{}.id().name().chunk().root().out), OfferError::kMissingField);
  EXPECT_EQ(offer_error(OfferBuilder{}.id().name().size().root().out), OfferError::kMissingField);
  EXPECT_EQ(offer_error(OfferBuilder{}.id().name().size().chunk().out), OfferError::kMissingField);
  EXPECT_EQ(offer_error(Bytes{}), OfferError::kMissingField);
}

TEST(TransferPayloads, F11_OfferFieldOrderDoesNotMatter) {
  EXPECT_TRUE(decode_offer(OfferBuilder{}.root().chunk().size().name().id().out));
}

TEST(TransferPayloads, F11_OfferRejectsWrongLengthsAndChunkSize) {
  EXPECT_EQ(offer_error(OfferBuilder{}.add(0x01, Bytes(15, 0)).name().size().chunk().root().out),
            OfferError::kBadValue);
  EXPECT_EQ(offer_error(OfferBuilder{}.id().name().add(0x03, Bytes(4, 0)).chunk().root().out),
            OfferError::kBadValue);
  EXPECT_EQ(offer_error(OfferBuilder{}.id().name().size().add(0x04, Bytes(8, 0)).root().out),
            OfferError::kBadValue);
  EXPECT_EQ(offer_error(OfferBuilder{}.id().name().size().chunk().add(0x05, Bytes(33, 0)).out),
            OfferError::kBadValue);
  EXPECT_EQ(offer_error(OfferBuilder{}.id().name().size().chunk(65536).root().out),
            OfferError::kBadChunkSize);
  EXPECT_EQ(offer_error(OfferBuilder{}.id().name().size().chunk(0).root().out),
            OfferError::kBadChunkSize);
}

TEST(TransferPayloads, F11_OfferTlvRules) {
  // Unknown optional tag: ignored. Unknown critical tag: rejected.
  EXPECT_TRUE(decode_offer(OfferBuilder{}.id().name().size().chunk().root().add(0x40, Bytes{1}).out));
  EXPECT_EQ(offer_error(OfferBuilder{}.id().name().size().chunk().root().add(0x80, Bytes{}).out),
            OfferError::kMalformedList);
  // Duplicate tag.
  EXPECT_EQ(offer_error(OfferBuilder{}.id().name().name("b").size().chunk().root().out),
            OfferError::kMalformedList);
  // Truncated list.
  Bytes full = OfferBuilder{}.id().name().size().chunk().root().out;
  for (std::size_t n = 1; n < full.size(); ++n) {
    EXPECT_FALSE(decode_offer(std::span(full).first(n))) << n;
  }
}

TEST(TransferPayloads, Reasons) {
  for (unsigned raw = 0x0100; raw <= 0x0108; ++raw) {
    const auto r = static_cast<TransferReason>(raw);
    EXPECT_EQ(decode_reason(encode_reason(r)), r);
    EXPECT_FALSE(to_string(r).empty());
  }
  // §3.3.5: unknown reasons, including connection error codes, read as CANCELLED.
  for (unsigned raw : {0x0000u, 0x0001u, 0x000Fu, 0x00FFu, 0x0109u, 0xFFFFu}) {
    EXPECT_EQ(decode_reason(Bytes{static_cast<std::uint8_t>(raw >> 8),
                                  static_cast<std::uint8_t>(raw)}),
              TransferReason::kCancelled);
  }
  EXPECT_FALSE(decode_reason(Bytes{}));
  EXPECT_FALSE(decode_reason(Bytes{1}));
  EXPECT_FALSE(decode_reason(Bytes{1, 0, 0}));
  EXPECT_TRUE(is_reject_reason(TransferReason::kDeclined));
  EXPECT_TRUE(is_reject_reason(TransferReason::kInsufficientSpace));
  EXPECT_FALSE(is_reject_reason(TransferReason::kCancelled));
  EXPECT_FALSE(is_reject_reason(TransferReason::kHashMismatch));
  EXPECT_FALSE(is_reject_reason(TransferReason::kSourceChanged));
}

TEST(TransferPayloads, EmptyPayloads) {
  EXPECT_TRUE(decode_empty({}));
  EXPECT_FALSE(decode_empty(Bytes{0}));
}

TEST(TransferPayloads, ChunkIndex) {
  EXPECT_EQ(encode_chunk_index(0x01020304), (Bytes{1, 2, 3, 4}));
  EXPECT_EQ(decode_chunk_index(encode_chunk_index(0xFFFFFFFF)), 0xFFFFFFFFu);
  EXPECT_FALSE(decode_chunk_index(Bytes{1, 2, 3}));
  EXPECT_FALSE(decode_chunk_index(Bytes{1, 2, 3, 4, 5}));
}

TEST(TransferPayloads, ChunkData) {
  const Bytes data(kMaxChunkData, 0x5A);
  const Bytes enc = encode_chunk_data(7, 65'511, data);
  EXPECT_EQ(enc.size(), 8 + kMaxChunkData);
  EXPECT_LE(enc.size() + 16, 65'535u);  // fits one encrypted frame
  const auto c = decode_chunk_data(enc);
  ASSERT_TRUE(c);
  EXPECT_EQ(c->index, 7u);
  EXPECT_EQ(c->offset, 65'511u);
  EXPECT_TRUE(std::equal(c->data.begin(), c->data.end(), data.begin(), data.end()));

  EXPECT_TRUE(decode_chunk_data(Bytes{0, 0, 0, 1, 0, 0, 0, 0, 9}));
  EXPECT_FALSE(decode_chunk_data(Bytes{0, 0, 0, 1, 0, 0, 0, 0}));  // no data
  EXPECT_FALSE(decode_chunk_data(Bytes{0, 0, 0, 1, 0, 0, 0}));
  Bytes over(8 + kMaxChunkData + 1, 0);
  EXPECT_FALSE(decode_chunk_data(over));
}

TEST(TransferPayloads, HashList) {
  std::vector<Hash> hashes(kMaxHashesPerFrame);
  for (std::size_t i = 0; i < hashes.size(); ++i) hashes[i].fill(static_cast<std::uint8_t>(i));
  const Bytes enc = encode_hash_list(4094, hashes);
  EXPECT_EQ(enc.size(), 65'508u);
  EXPECT_LE(enc.size() + 16, 65'535u);
  const auto l = decode_hash_list(enc);
  ASSERT_TRUE(l);
  EXPECT_EQ(l->first_index, 4094u);
  ASSERT_EQ(l->count(), kMaxHashesPerFrame);
  EXPECT_EQ(l->at(0), hashes[0]);
  EXPECT_EQ(l->at(2046), hashes[2046]);

  const auto one = decode_hash_list(encode_hash_list(0, {hashes.data(), 1}));
  ASSERT_TRUE(one);
  EXPECT_EQ(one->count(), 1u);

  EXPECT_FALSE(decode_hash_list(Bytes{0, 0, 0, 0}));        // n = 0
  EXPECT_FALSE(decode_hash_list(Bytes(4 + 31, 0)));         // not a multiple of 32
  EXPECT_FALSE(decode_hash_list(Bytes(4 + 33, 0)));
  EXPECT_FALSE(decode_hash_list(Bytes(4 + 32 * 2048, 0)));  // n = 2048
  EXPECT_FALSE(decode_hash_list(Bytes{0, 0, 0}));
}

TEST(TransferPayloads, F15_ResumeRoundTrip) {
  const std::vector<bool> bits{true, false, true, true, false, false, false, false, true};
  const Bytes p = encode_resume(4096, bits);
  ASSERT_EQ(p, (Bytes{0x00, 0x00, 0x10, 0x00, 0x0D, 0x01}));
  const auto r = decode_resume(p);
  ASSERT_TRUE(r);
  EXPECT_EQ(r->first_index, 4096u);
  for (std::size_t i = 0; i < bits.size(); ++i) EXPECT_EQ(r->present(i), bits[i]) << i;
  EXPECT_TRUE(resume_bitmap_fits(*r, 4096 + 9));
}

TEST(TransferPayloads, F15_ResumeLayout) {
  EXPECT_FALSE(decode_resume(Bytes{}));
  EXPECT_FALSE(decode_resume(Bytes{0, 0, 0}));
  EXPECT_FALSE(decode_resume(Bytes{0, 0, 0, 0}));  // empty bitmap
  Bytes full(4 + kResumeSpan / 8, 0xFF);
  EXPECT_TRUE(decode_resume(full));
  full.push_back(0);
  EXPECT_FALSE(decode_resume(full));  // more than RESUME_SPAN chunks
}

TEST(TransferPayloads, F15_ResumeSpanAndFit) {
  EXPECT_EQ(resume_span(10, 0), 10u);
  EXPECT_EQ(resume_span(10'000, 0), kResumeSpan);
  EXPECT_EQ(resume_span(10'000, 8192), 10'000u - 8192u);
  EXPECT_EQ(resume_span(10, 10), 0u);
  const auto fits = [](Bytes p, std::uint64_t count) {
    const auto r = decode_resume(p);
    return r && resume_bitmap_fits(*r, count);
  };
  EXPECT_TRUE(fits({0, 0, 0, 0, 0x07}, 3));
  EXPECT_FALSE(fits({0, 0, 0, 0, 0x0F}, 3));        // unused bit set
  EXPECT_FALSE(fits({0, 0, 0, 0, 0x01, 0x00}, 3));  // one byte too many
  EXPECT_TRUE(fits({0, 0, 0, 0, 0xFF}, 8));
  EXPECT_FALSE(fits({0, 0, 0, 3, 0x01}, 3));        // first_index past the end
  Bytes span(4 + kResumeSpan / 8, 0);
  EXPECT_TRUE(fits(span, kResumeSpan + 1));         // first of two frames
  EXPECT_TRUE(fits(span, kResumeSpan - 1));         // 4095 chunks also need 512 bytes
  EXPECT_FALSE(fits(span, kResumeSpan - 8));        // 4088 chunks need 511
}

}  // namespace
}  // namespace twolink::transfer
