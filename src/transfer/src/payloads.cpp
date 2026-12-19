#include "twolink/transfer/payloads.hpp"

#include <algorithm>
#include <cassert>

#include "twolink/core/byte_io.hpp"
#include "twolink/core/tlv.hpp"
#include "twolink/core/utf8.hpp"

namespace twolink::transfer {

namespace {

template <std::unsigned_integral T>
Bytes encode_int(T value) {
  Bytes out(sizeof(T));
  store_be<T>(std::span<std::uint8_t, sizeof(T)>(out.data(), sizeof(T)), value);
  return out;
}

template <std::unsigned_integral T>
std::optional<T> decode_int(std::span<const std::uint8_t> payload) noexcept {
  if (payload.size() != sizeof(T)) return std::nullopt;
  return load_be<T>(payload.first<sizeof(T)>());
}

}  // namespace

std::string_view to_string(TransferReason reason) noexcept {
  switch (reason) {
    case TransferReason::kCancelled: return "cancelled";
    case TransferReason::kDeclined: return "declined";
    case TransferReason::kLimit: return "too many transfers";
    case TransferReason::kFileTooLarge: return "file too large";
    case TransferReason::kInsufficientSpace: return "not enough disk space";
    case TransferReason::kTimeout: return "timed out";
    case TransferReason::kHashMismatch: return "data did not match its hash";
    case TransferReason::kSourceChanged: return "file changed while sending";
    case TransferReason::kIoError: return "file read or write failed";
  }
  return "cancelled";
}

bool is_reject_reason(TransferReason reason) noexcept {
  switch (reason) {
    case TransferReason::kDeclined:
    case TransferReason::kLimit:
    case TransferReason::kFileTooLarge:
    case TransferReason::kInsufficientSpace:
    case TransferReason::kTimeout:
    case TransferReason::kIoError: return true;
    default: return false;
  }
}

bool is_valid_file_name(std::string_view name) noexcept {
  if (name.empty() || name.size() > kMaxFileName || name == "." || name == "..") return false;
  for (const char ch : name) {
    const auto c = static_cast<unsigned char>(ch);
    if (c < 0x20 || c == 0x7F || c == '/' || c == '\\') return false;
  }
  return is_valid_utf8(name);
}

std::string_view to_string(OfferError error) noexcept {
  switch (error) {
    case OfferError::kOk: return "ok";
    case OfferError::kMalformedList: return "malformed TLV list";
    case OfferError::kMissingField: return "missing field";
    case OfferError::kBadValue: return "invalid field length";
    case OfferError::kBadName: return "invalid FILE_NAME";
    case OfferError::kBadChunkSize: return "unsupported CHUNK_SIZE";
  }
  return "unknown";
}

Bytes encode_offer(const Offer& offer) {
  assert(is_valid_file_name(offer.name));
  Bytes out;
  out.reserve(5 * 3 + 16 + offer.name.size() + 8 + 4 + kHashSize);
  append_tlv(out, static_cast<std::uint8_t>(OfferTag::kTransferId), offer.id);
  append_tlv(out, static_cast<std::uint8_t>(OfferTag::kFileName),
             {reinterpret_cast<const std::uint8_t*>(offer.name.data()), offer.name.size()});
  append_tlv(out, static_cast<std::uint8_t>(OfferTag::kFileSize), encode_int(offer.size));
  append_tlv(out, static_cast<std::uint8_t>(OfferTag::kChunkSizeField), encode_int(kChunkSize));
  append_tlv(out, static_cast<std::uint8_t>(OfferTag::kRootHash), offer.root);
  return out;
}

std::optional<Offer> decode_offer(std::span<const std::uint8_t> payload, OfferError* error) {
  Offer offer;
  OfferError bad = OfferError::kOk;
  unsigned seen = 0;
  const TlvError tlv = parse_tlv(payload, [&](std::uint8_t tag, std::span<const std::uint8_t> v) {
    switch (static_cast<OfferTag>(tag)) {
      case OfferTag::kTransferId:
        if (v.size() != offer.id.size()) break;
        std::copy(v.begin(), v.end(), offer.id.begin());
        seen |= 1u << 0;
        return TlvVisit::kAccepted;
      case OfferTag::kFileName: {
        const std::string_view name(reinterpret_cast<const char*>(v.data()), v.size());
        if (!is_valid_file_name(name)) {
          bad = OfferError::kBadName;
          return TlvVisit::kBadValue;
        }
        offer.name = std::string(name);
        seen |= 1u << 1;
        return TlvVisit::kAccepted;
      }
      case OfferTag::kFileSize:
        if (v.size() != 8) break;
        offer.size = load_be<std::uint64_t>(v.first<8>());
        seen |= 1u << 2;
        return TlvVisit::kAccepted;
      case OfferTag::kChunkSizeField:
        if (v.size() != 4) break;
        if (load_be<std::uint32_t>(v.first<4>()) != kChunkSize) {
          bad = OfferError::kBadChunkSize;
          return TlvVisit::kBadValue;
        }
        seen |= 1u << 3;
        return TlvVisit::kAccepted;
      case OfferTag::kRootHash:
        if (v.size() != offer.root.size()) break;
        std::copy(v.begin(), v.end(), offer.root.begin());
        seen |= 1u << 4;
        return TlvVisit::kAccepted;
      default: return TlvVisit::kUnknown;
    }
    bad = OfferError::kBadValue;  // known tag, wrong length
    return TlvVisit::kBadValue;
  });
  if (tlv != TlvError::kOk && tlv != TlvError::kBadValue) bad = OfferError::kMalformedList;
  if (bad == OfferError::kOk && seen != 0x1F) bad = OfferError::kMissingField;
  if (error != nullptr) *error = bad;
  if (bad != OfferError::kOk) return std::nullopt;
  return offer;
}

Bytes encode_reason(TransferReason reason) {
  return encode_int(static_cast<std::uint16_t>(reason));
}

std::optional<TransferReason> decode_reason(std::span<const std::uint8_t> payload) noexcept {
  const auto raw = decode_int<std::uint16_t>(payload);
  if (!raw) return std::nullopt;
  if (*raw < 0x0100 || *raw > 0x0108) return TransferReason::kCancelled;  // §3.3.5
  return static_cast<TransferReason>(*raw);
}

Bytes encode_chunk_index(std::uint32_t index) { return encode_int(index); }

std::optional<std::uint32_t> decode_chunk_index(std::span<const std::uint8_t> payload) noexcept {
  return decode_int<std::uint32_t>(payload);
}

Bytes encode_chunk_data(std::uint32_t index, std::uint32_t offset,
                        std::span<const std::uint8_t> data) {
  assert(!data.empty() && data.size() <= kMaxChunkData);
  Bytes out(8 + data.size());
  ByteWriter w(out);
  const bool ok = w.write(index) && w.write(offset) && w.write_bytes(data);
  assert(ok);
  (void)ok;
  return out;
}

std::optional<ChunkData> decode_chunk_data(std::span<const std::uint8_t> payload) noexcept {
  ChunkData c;
  ByteReader r(payload);
  if (!r.read(c.index) || !r.read(c.offset)) return std::nullopt;
  if (r.remaining() == 0 || r.remaining() > kMaxChunkData) return std::nullopt;
  c.data = payload.subspan(r.position());
  return c;
}

Hash HashList::at(std::size_t i) const noexcept {
  Hash h{};
  std::copy_n(hashes.data() + i * kHashSize, kHashSize, h.begin());
  return h;
}

Bytes encode_hash_list(std::uint32_t first_index, std::span<const Hash> hashes) {
  assert(!hashes.empty() && hashes.size() <= kMaxHashesPerFrame);
  Bytes out;
  out.reserve(4 + hashes.size() * kHashSize);
  out.resize(4);
  store_be<std::uint32_t>(std::span<std::uint8_t, 4>(out.data(), 4), first_index);
  for (const auto& h : hashes) out.insert(out.end(), h.begin(), h.end());
  return out;
}

std::optional<HashList> decode_hash_list(std::span<const std::uint8_t> payload) noexcept {
  HashList l;
  ByteReader r(payload);
  if (!r.read(l.first_index)) return std::nullopt;
  const std::size_t n = r.remaining();
  if (n == 0 || n % kHashSize != 0 || n / kHashSize > kMaxHashesPerFrame) return std::nullopt;
  l.hashes = payload.subspan(r.position());
  return l;
}

Bytes encode_resume(std::uint32_t first_index, const std::vector<bool>& present) {
  assert(!present.empty() && present.size() <= kResumeSpan);
  Bytes out(4 + (present.size() + 7) / 8, 0);
  store_be<std::uint32_t>(std::span<std::uint8_t, 4>(out.data(), 4), first_index);
  for (std::size_t i = 0; i < present.size(); ++i) {
    if (present[i]) out[4 + i / 8] = static_cast<std::uint8_t>(out[4 + i / 8] | (1u << (i % 8u)));
  }
  return out;
}

std::optional<ResumeBitmap> decode_resume(std::span<const std::uint8_t> payload) noexcept {
  ResumeBitmap r;
  ByteReader reader(payload);
  if (!reader.read(r.first_index)) return std::nullopt;
  const std::size_t n = reader.remaining();
  if (n == 0 || n > kResumeSpan / 8) return std::nullopt;
  r.bitmap = payload.subspan(reader.position());
  return r;
}

std::uint32_t resume_span(std::uint64_t chunk_count, std::uint32_t first_index) noexcept {
  if (first_index >= chunk_count) return 0;
  return static_cast<std::uint32_t>(std::min<std::uint64_t>(kResumeSpan, chunk_count - first_index));
}

bool resume_bitmap_fits(const ResumeBitmap& r, std::uint64_t chunk_count) noexcept {
  const std::uint32_t n = resume_span(chunk_count, r.first_index);
  if (n == 0 || r.bitmap.size() != (n + 7) / 8) return false;
  const unsigned used = n % 8;  // bits used in the last byte, 0 = all
  return used == 0 || (static_cast<unsigned>(r.bitmap.back()) >> used) == 0;
}

}  // namespace twolink::transfer
