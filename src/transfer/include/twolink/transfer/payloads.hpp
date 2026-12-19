#pragma once

// Payloads of the transfer frames, spec v0.2 §3.3. Decoders take untrusted
// input and require the exact length: trailing bytes are malformed. Encoders
// have preconditions instead of error results; violating one is a bug.

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "twolink/transfer/hash.hpp"

namespace twolink::transfer {

using Bytes = std::vector<std::uint8_t>;
using TransferId = std::array<std::uint8_t, 16>;

// Which side of a transfer this device is: the sender made the offer (§3.3).
enum class Direction : std::uint8_t { kSend, kReceive };

inline constexpr std::size_t kMaxFileName = 255;           // bytes of UTF-8
inline constexpr std::size_t kMaxChunkData = 65'511;       // MAX_CHUNK_DATA
inline constexpr std::size_t kMaxHashesPerFrame = 2'047;   // HASH_LIST
inline constexpr std::uint32_t kMaxInflightChunks = 8;     // MAX_INFLIGHT_CHUNKS
inline constexpr std::uint32_t kChunkRetryLimit = 2;       // CHUNK_RETRY_LIMIT
inline constexpr std::uint32_t kResumeSpan = 4'096;         // RESUME_SPAN, chunks per TRANSFER_RESUME
inline constexpr std::uint64_t kMaxFileSize = 64ull << 30; // MAX_FILE_SIZE default

// TRANSFER_OFFER TLV tags (§3.3.2).
enum class OfferTag : std::uint8_t {
  kTransferId = 0x01,
  kFileName = 0x02,
  kFileSize = 0x03,
  kChunkSizeField = 0x04,  // CHUNK_SIZE
  kRootHash = 0x05,
};

// §7.3. Values outside this list decode as kCancelled.
enum class TransferReason : std::uint16_t {
  kCancelled = 0x0100,
  kDeclined = 0x0101,
  kLimit = 0x0102,
  kFileTooLarge = 0x0103,
  kInsufficientSpace = 0x0104,
  kTimeout = 0x0105,
  kHashMismatch = 0x0106,
  kSourceChanged = 0x0107,
  kIoError = 0x0108,
};

[[nodiscard]] std::string_view to_string(TransferReason reason) noexcept;

// The reasons TRANSFER_REJECT may carry (§7.3).
[[nodiscard]] bool is_reject_reason(TransferReason reason) noexcept;

// FILE_NAME wire rules (§3.3.2): UTF-8, 1..255 bytes, not "." or "..", no '/',
// '\\' or control character (U+0000-U+001F, U+007F).
[[nodiscard]] bool is_valid_file_name(std::string_view name) noexcept;

struct Offer {
  TransferId id{};
  std::string name;
  std::uint64_t size = 0;
  Hash root{};

  friend bool operator==(const Offer&, const Offer&) = default;
};

enum class OfferError : std::uint8_t {
  kOk,
  kMalformedList,  // truncated, duplicate tag, unknown critical tag
  kMissingField,
  kBadValue,       // wrong value length
  kBadName,
  kBadChunkSize,   // CHUNK_SIZE other than 262 144
};

[[nodiscard]] std::string_view to_string(OfferError error) noexcept;

// Precondition: is_valid_file_name(offer.name). CHUNK_SIZE is always kChunkSize.
[[nodiscard]] Bytes encode_offer(const Offer& offer);
// Every error is fatal for the connection (PROTOCOL_ERROR).
[[nodiscard]] std::optional<Offer> decode_offer(std::span<const std::uint8_t> payload,
                                                OfferError* error = nullptr);

// TRANSFER_ACCEPT, TRANSFER_COMPLETE: empty.
[[nodiscard]] inline bool decode_empty(std::span<const std::uint8_t> payload) noexcept {
  return payload.empty();
}

// TRANSFER_REJECT, TRANSFER_CANCEL: reason: u16.
[[nodiscard]] Bytes encode_reason(TransferReason reason);
[[nodiscard]] std::optional<TransferReason> decode_reason(
    std::span<const std::uint8_t> payload) noexcept;

// CHUNK_REQUEST, CHUNK_ACK: index: u32.
[[nodiscard]] Bytes encode_chunk_index(std::uint32_t index);
[[nodiscard]] std::optional<std::uint32_t> decode_chunk_index(
    std::span<const std::uint8_t> payload) noexcept;

// CHUNK_DATA: index: u32, offset: u32, data. The view points into the payload.
struct ChunkData {
  std::uint32_t index = 0;
  std::uint32_t offset = 0;
  std::span<const std::uint8_t> data;
};

// Precondition: 1 <= data.size() <= kMaxChunkData.
[[nodiscard]] Bytes encode_chunk_data(std::uint32_t index, std::uint32_t offset,
                                      std::span<const std::uint8_t> data);
// Rejects empty data and more than kMaxChunkData bytes.
[[nodiscard]] std::optional<ChunkData> decode_chunk_data(
    std::span<const std::uint8_t> payload) noexcept;

// HASH_LIST: first_index: u32, hashes: [32 * n], 1 <= n <= 2047.
struct HashList {
  std::uint32_t first_index = 0;
  std::span<const std::uint8_t> hashes;  // n * 32 bytes, into the payload

  [[nodiscard]] std::size_t count() const noexcept { return hashes.size() / kHashSize; }
  [[nodiscard]] Hash at(std::size_t i) const noexcept;
};

// Precondition: 1 <= hashes.size() <= kMaxHashesPerFrame.
[[nodiscard]] Bytes encode_hash_list(std::uint32_t first_index, std::span<const Hash> hashes);
[[nodiscard]] std::optional<HashList> decode_hash_list(
    std::span<const std::uint8_t> payload) noexcept;

// TRANSFER_RESUME (v0.3 §3.3.7): first_index: u32, bitmap: [ceil(n / 8)],
// n = min(kResumeSpan, chunk_count - first_index). Bit i % 8 (least significant
// first) of byte i / 8 is set if chunk first_index + i is present.
struct ResumeBitmap {
  std::uint32_t first_index = 0;
  std::span<const std::uint8_t> bitmap;  // into the payload

  [[nodiscard]] bool present(std::size_t i) const noexcept {
    return ((static_cast<unsigned>(bitmap[i / 8]) >> (i % 8)) & 1u) != 0;
  }
};

// Precondition: 1 <= present.size() <= kResumeSpan.
[[nodiscard]] Bytes encode_resume(std::uint32_t first_index, const std::vector<bool>& present);
// Checks the layout that does not depend on the transfer: a bitmap of 1 to
// kResumeSpan / 8 bytes. resume_span() and resume_bitmap_fits() check the rest.
[[nodiscard]] std::optional<ResumeBitmap> decode_resume(
    std::span<const std::uint8_t> payload) noexcept;
// Chunks a TRANSFER_RESUME starting at first_index covers (0 if first_index is
// not below chunk_count).
[[nodiscard]] std::uint32_t resume_span(std::uint64_t chunk_count, std::uint32_t first_index) noexcept;
// first_index is below chunk_count, the bitmap has exactly ceil(n / 8) bytes
// and its unused bits are 0.
[[nodiscard]] bool resume_bitmap_fits(const ResumeBitmap& r, std::uint64_t chunk_count) noexcept;

}  // namespace twolink::transfer
