#pragma once

// Records of resumable transfers, spec v0.3 §3.3.7 (threat model F6, F13, F14).
//
// One record per transfer that can be resumed: on the receiver from the user's
// acceptance, on the sender from TRANSFER_ACCEPT. The receiver also keeps the
// record of a completed transfer, so a repeated offer is answered with
// TRANSFER_COMPLETE instead of asking the user again. Which chunks are present
// is deliberately not stored: the partial file is hashed again on resume.
//
// Like the trust store, the file is owner-only and authenticated with a MAC
// whose key is the keystore secret "transfer-state". An edited record could
// otherwise make the sender send another local file, or the receiver skip the
// user for a file they never accepted.
//
// File format (big-endian):
//   magic "2LNKXFR1" (8) | count: u32
//   count x { peer (32) | direction: u8 | state: u8 | transfer_id (16) |
//             root (32) | size: u64 | last_activity: u64 (Unix seconds, UTC,
//             two's complement) | name_len: u8 | name | path_len: u16 | path }
//   mac: BLAKE2b-256 keyed with the transfer-state secret, over everything before it
//
// Every change is written to disk before it takes effect in memory.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "twolink/identity/device_id.hpp"
#include "twolink/identity/keystore.hpp"
#include "twolink/transfer/hash.hpp"
#include "twolink/transfer/payloads.hpp"

namespace twolink::transfer {

inline constexpr std::string_view kTransferStateSecretName = "transfer-state";
inline constexpr std::chrono::seconds kPartialLifetime{24 * 60 * 60};  // PARTIAL_LIFETIME
inline constexpr std::size_t kMaxResumable = 16;                       // MAX_RESUMABLE, per peer
inline constexpr std::size_t kMaxRecordPath = 4096;                    // bytes of UTF-8
inline constexpr std::size_t kMaxTransferRecords = 4096;               // whole file

enum class RecordState : std::uint8_t {
  kAccepted = 1,   // interrupted or running; resumable
  kCompleted = 2,  // receiver only: the file was finished and renamed
};

struct TransferRecord {
  identity::DeviceId peer{};
  Direction direction = Direction::kReceive;
  RecordState state = RecordState::kAccepted;
  TransferId id{};
  std::string name;  // FILE_NAME as offered
  std::uint64_t size = 0;
  Hash root{};
  // Receiver: the download directory. Sender: the source file. UTF-8.
  std::string path;
  std::int64_t last_activity = 0;  // Unix seconds, UTC

  friend bool operator==(const TransferRecord&, const TransferRecord&) = default;
};

enum class StoreStatus : std::uint8_t {
  kOk,
  kCorrupt,              // MAC mismatch, bad format, or invalid record
  kInsecurePermissions,  // file or directory accessible to others (POSIX)
  kKeyUnavailable,       // the transfer-state secret is missing or unreadable
  kInvalidRecord,        // put(): a field breaks the rules above
  kFull,                 // put(): kMaxResumable for this peer, or kMaxTransferRecords
  kIoError,
};

[[nodiscard]] std::string_view to_string(StoreStatus status) noexcept;

[[nodiscard]] std::int64_t unix_seconds(std::chrono::system_clock::time_point t) noexcept;

namespace detail {
// Exposed for tests: the file encoding and its strict decoder.
[[nodiscard]] std::vector<std::uint8_t> encode_store_file(std::span<const TransferRecord> records,
                                                          const identity::SecretKey& mac_key);
[[nodiscard]] StoreStatus decode_store_file(std::span<const std::uint8_t> file,
                                            const identity::SecretKey& mac_key,
                                            std::vector<TransferRecord>& out);
}  // namespace detail

class TransferStore {
 public:
  // Opens (or starts) the store at `file`, with its MAC key from the keystore,
  // by the same rules as identity::TrustStore::open().
  [[nodiscard]] static StoreStatus open(identity::Keystore& keystore, std::filesystem::path file,
                                        std::optional<TransferStore>& out);

  TransferStore(TransferStore&&) noexcept = default;
  TransferStore& operator=(TransferStore&&) noexcept = default;
  ~TransferStore() = default;

  [[nodiscard]] const std::vector<TransferRecord>& records() const noexcept { return records_; }
  [[nodiscard]] const TransferRecord* find(const identity::DeviceId& peer, Direction direction,
                                           const TransferId& id) const noexcept;

  // Adds a record, or replaces the one with the same peer, direction and ID.
  // At most kMaxResumable accepted records per peer and direction (kFull); a
  // completed record over that limit replaces the oldest completed one.
  [[nodiscard]] StoreStatus put(TransferRecord record);
  // kOk also when there is no such record.
  [[nodiscard]] StoreStatus remove(const identity::DeviceId& peer, Direction direction,
                                   const TransferId& id);
  // Every record of a peer (the user removed it).
  [[nodiscard]] StoreStatus remove_peer(const identity::DeviceId& peer,
                                        std::vector<TransferRecord>* removed = nullptr);
  // Records whose last activity is kPartialLifetime or more before `now`. The
  // caller deletes the partial files of the receiver records in `removed`.
  [[nodiscard]] StoreStatus expire(std::chrono::system_clock::time_point now,
                                   std::vector<TransferRecord>* removed = nullptr);

  [[nodiscard]] const std::filesystem::path& file() const noexcept { return file_; }

 private:
  TransferStore(std::filesystem::path file, identity::SecretKey mac_key,
                std::vector<TransferRecord> records) noexcept
      : file_(std::move(file)), mac_key_(std::move(mac_key)), records_(std::move(records)) {}

  // Saves `next`, then takes it over.
  [[nodiscard]] StoreStatus commit(std::vector<TransferRecord> next);

  std::filesystem::path file_;
  identity::SecretKey mac_key_;
  std::vector<TransferRecord> records_;
};

}  // namespace twolink::transfer
