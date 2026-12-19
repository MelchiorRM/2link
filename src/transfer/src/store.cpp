#include "twolink/transfer/store.hpp"

#include <algorithm>
#include <array>
#include <set>
#include <tuple>

#include <sodium.h>

#include "twolink/core/byte_io.hpp"
#include "twolink/core/utf8.hpp"
#include "twolink/identity/private_file.hpp"

namespace twolink::transfer {

namespace {

using identity::DeviceId;
using identity::KeystoreStatus;
using identity::SecretKey;
namespace pf = identity::detail;

constexpr std::array<std::uint8_t, 8> kMagic{'2', 'L', 'N', 'K', 'X', 'F', 'R', '1'};
constexpr std::size_t kMacSize = 32;
constexpr std::size_t kMaxRecordSize = 32 + 1 + 1 + 16 + 32 + 8 + 8 + 1 + kMaxFileName + 2 +
                                       kMaxRecordPath;
constexpr std::size_t kMaxStoreFileSize =
    kMagic.size() + 4 + kMaxTransferRecords * kMaxRecordSize + kMacSize;
constexpr std::uint64_t kMaxChunks = std::uint64_t{1} << 32;  // chunk index is a u32

bool valid_record(const TransferRecord& r) noexcept {
  const bool direction_ok = r.direction == Direction::kSend || r.direction == Direction::kReceive;
  const bool state_ok = r.state == RecordState::kAccepted ||
                        (r.state == RecordState::kCompleted && r.direction == Direction::kReceive);
  return direction_ok && state_ok && is_valid_file_name(r.name) &&
         chunk_count(r.size) <= kMaxChunks && !r.path.empty() && r.path.size() <= kMaxRecordPath &&
         is_valid_utf8(r.path);
}

auto key_of(const TransferRecord& r) { return std::tie(r.peer, r.direction, r.id); }

bool same_slot(const TransferRecord& a, const DeviceId& peer, Direction d, RecordState s) {
  return a.peer == peer && a.direction == d && a.state == s;
}

std::array<std::uint8_t, kMacSize> mac(std::span<const std::uint8_t> data, const SecretKey& key) {
  std::array<std::uint8_t, kMacSize> out{};
  crypto_generichash(out.data(), out.size(), data.data(), data.size(), key.bytes().data(),
                     key.bytes().size());
  return out;
}

template <typename T>
void put_int(std::vector<std::uint8_t>& out, T value) {
  std::array<std::uint8_t, sizeof(T)> b{};
  store_be<T>(b, value);
  out.insert(out.end(), b.begin(), b.end());
}

void put_bytes(std::vector<std::uint8_t>& out, std::span<const std::uint8_t> b) {
  out.insert(out.end(), b.begin(), b.end());
}

void put_text(std::vector<std::uint8_t>& out, std::string_view s) {
  out.insert(out.end(), s.begin(), s.end());
}

}  // namespace

std::string_view to_string(StoreStatus status) noexcept {
  switch (status) {
    case StoreStatus::kOk: return "ok";
    case StoreStatus::kCorrupt: return "transfer state file is damaged or was modified";
    case StoreStatus::kInsecurePermissions: return "transfer state file is accessible to others";
    case StoreStatus::kKeyUnavailable: return "transfer state key is missing";
    case StoreStatus::kInvalidRecord: return "invalid transfer record";
    case StoreStatus::kFull: return "too many resumable transfers";
    case StoreStatus::kIoError: return "transfer state file could not be read or written";
  }
  return "unknown";
}

std::int64_t unix_seconds(std::chrono::system_clock::time_point t) noexcept {
  return std::chrono::duration_cast<std::chrono::seconds>(t.time_since_epoch()).count();
}

// --- file format ------------------------------------------------------------------

std::vector<std::uint8_t> detail::encode_store_file(std::span<const TransferRecord> records,
                                                    const SecretKey& mac_key) {
  std::vector<std::uint8_t> out(kMagic.begin(), kMagic.end());
  put_int(out, static_cast<std::uint32_t>(records.size()));
  for (const TransferRecord& r : records) {
    put_bytes(out, r.peer);
    put_int(out, static_cast<std::uint8_t>(r.direction == Direction::kSend ? 0 : 1));
    put_int(out, static_cast<std::uint8_t>(r.state));
    put_bytes(out, r.id);
    put_bytes(out, r.root);
    put_int(out, r.size);
    put_int(out, static_cast<std::uint64_t>(r.last_activity));
    put_int(out, static_cast<std::uint8_t>(r.name.size()));
    put_text(out, r.name);
    put_int(out, static_cast<std::uint16_t>(r.path.size()));
    put_text(out, r.path);
  }
  const auto tag = mac(out, mac_key);
  out.insert(out.end(), tag.begin(), tag.end());
  return out;
}

StoreStatus detail::decode_store_file(std::span<const std::uint8_t> file, const SecretKey& mac_key,
                                      std::vector<TransferRecord>& out) {
  if (file.size() < kMagic.size() + 4 + kMacSize || file.size() > kMaxStoreFileSize) {
    return StoreStatus::kCorrupt;
  }
  // Authenticate before parsing anything.
  const auto body = file.first(file.size() - kMacSize);
  const auto expected = mac(body, mac_key);
  if (sodium_memcmp(expected.data(), file.data() + body.size(), kMacSize) != 0) {
    return StoreStatus::kCorrupt;
  }

  ByteReader r{body};
  std::array<std::uint8_t, 8> magic{};
  std::uint32_t count = 0;
  if (!r.read_bytes(magic) || magic != kMagic || !r.read(count) || count > kMaxTransferRecords) {
    return StoreStatus::kCorrupt;
  }
  std::vector<TransferRecord> records;
  records.reserve(count);
  std::set<std::tuple<DeviceId, Direction, TransferId>> keys;
  for (std::uint32_t i = 0; i < count; ++i) {
    TransferRecord rec;
    std::uint8_t direction = 0;
    std::uint8_t state = 0;
    std::uint64_t last_activity = 0;
    std::uint8_t name_len = 0;
    std::uint16_t path_len = 0;
    std::span<const std::uint8_t> name;
    std::span<const std::uint8_t> path;
    if (!r.read_bytes(rec.peer) || !r.read(direction) || !r.read(state) || !r.read_bytes(rec.id) ||
        !r.read_bytes(rec.root) || !r.read(rec.size) || !r.read(last_activity) ||
        !r.read(name_len) || !r.view_bytes(name_len, name) || !r.read(path_len) ||
        !r.view_bytes(path_len, path)) {
      return StoreStatus::kCorrupt;
    }
    if (direction > 1 || (state != 1 && state != 2)) return StoreStatus::kCorrupt;
    rec.direction = direction == 0 ? Direction::kSend : Direction::kReceive;
    rec.state = static_cast<RecordState>(state);
    rec.last_activity = static_cast<std::int64_t>(last_activity);
    rec.name.assign(reinterpret_cast<const char*>(name.data()), name.size());
    rec.path.assign(reinterpret_cast<const char*>(path.data()), path.size());
    if (!valid_record(rec) || !keys.emplace(rec.peer, rec.direction, rec.id).second) {
      return StoreStatus::kCorrupt;
    }
    records.push_back(std::move(rec));
  }
  if (r.remaining() != 0) return StoreStatus::kCorrupt;
  out = std::move(records);
  return StoreStatus::kOk;
}

// --- TransferStore ------------------------------------------------------------------

StoreStatus TransferStore::open(identity::Keystore& keystore, std::filesystem::path file,
                                std::optional<TransferStore>& out) {
  std::vector<std::uint8_t> bytes;
  const pf::FileStatus fs = pf::read_private_file(file, kMaxStoreFileSize, bytes);
  switch (fs) {
    case pf::FileStatus::kOk:
    case pf::FileStatus::kNotFound: break;
    case pf::FileStatus::kInsecure: return StoreStatus::kInsecurePermissions;
    case pf::FileStatus::kTooLarge: return StoreStatus::kCorrupt;
    case pf::FileStatus::kIoError: return StoreStatus::kIoError;
  }
  const bool have_file = fs == pf::FileStatus::kOk;

  std::optional<SecretKey> key;
  switch (keystore.load(kTransferStateSecretName, key)) {
    case KeystoreStatus::kOk: break;
    case KeystoreStatus::kNotFound: {
      if (have_file) return StoreStatus::kKeyUnavailable;  // cannot verify it
      SecretKey fresh = SecretKey::random();
      const KeystoreStatus s = keystore.store(kTransferStateSecretName, fresh);
      if (s == KeystoreStatus::kAlreadyExists) {  // another process won the race
        if (keystore.load(kTransferStateSecretName, key) != KeystoreStatus::kOk) {
          return StoreStatus::kKeyUnavailable;
        }
      } else if (s != KeystoreStatus::kOk) {
        return StoreStatus::kKeyUnavailable;
      } else {
        key = std::move(fresh);
      }
      break;
    }
    default: return StoreStatus::kKeyUnavailable;
  }

  std::vector<TransferRecord> records;
  if (have_file) {
    if (const StoreStatus s = detail::decode_store_file(bytes, *key, records);
        s != StoreStatus::kOk) {
      return s;
    }
  }
  out.emplace(TransferStore(std::move(file), std::move(*key), std::move(records)));
  return StoreStatus::kOk;
}

const TransferRecord* TransferStore::find(const DeviceId& peer, Direction direction,
                                          const TransferId& id) const noexcept {
  const auto it = std::find_if(records_.begin(), records_.end(), [&](const TransferRecord& r) {
    return key_of(r) == std::tie(peer, direction, id);
  });
  return it == records_.end() ? nullptr : &*it;
}

StoreStatus TransferStore::commit(std::vector<TransferRecord> next) {
  const std::vector<std::uint8_t> bytes = detail::encode_store_file(next, mac_key_);
  switch (pf::replace_private_file(file_, bytes)) {
    case pf::FileStatus::kOk: break;
    case pf::FileStatus::kInsecure: return StoreStatus::kInsecurePermissions;
    default: return StoreStatus::kIoError;
  }
  records_ = std::move(next);
  return StoreStatus::kOk;
}

StoreStatus TransferStore::put(TransferRecord record) {
  if (!valid_record(record)) return StoreStatus::kInvalidRecord;
  std::vector<TransferRecord> next = records_;
  std::erase_if(next, [&](const TransferRecord& r) { return key_of(r) == key_of(record); });

  const auto in_slot = [&](const TransferRecord& r) {
    return same_slot(r, record.peer, record.direction, record.state);
  };
  if (static_cast<std::size_t>(std::count_if(next.begin(), next.end(), in_slot)) >= kMaxResumable) {
    if (record.state == RecordState::kAccepted) return StoreStatus::kFull;
    // Completed records only save a question to the user: drop the oldest.
    const auto oldest = std::min_element(next.begin(), next.end(), [&](const auto& a, const auto& b) {
      if (in_slot(a) != in_slot(b)) return in_slot(a);
      return a.last_activity < b.last_activity;
    });
    next.erase(oldest);
  }
  if (next.size() >= kMaxTransferRecords) return StoreStatus::kFull;
  next.push_back(std::move(record));
  return commit(std::move(next));
}

StoreStatus TransferStore::remove(const DeviceId& peer, Direction direction, const TransferId& id) {
  if (find(peer, direction, id) == nullptr) return StoreStatus::kOk;
  std::vector<TransferRecord> next = records_;
  std::erase_if(next, [&](const TransferRecord& r) {
    return key_of(r) == std::tie(peer, direction, id);
  });
  return commit(std::move(next));
}

StoreStatus TransferStore::remove_peer(const DeviceId& peer, std::vector<TransferRecord>* removed) {
  std::vector<TransferRecord> next;
  std::vector<TransferRecord> gone;
  for (const TransferRecord& r : records_) (r.peer == peer ? gone : next).push_back(r);
  if (gone.empty()) return StoreStatus::kOk;
  const StoreStatus s = commit(std::move(next));
  if (s == StoreStatus::kOk && removed != nullptr) *removed = std::move(gone);
  return s;
}

StoreStatus TransferStore::expire(std::chrono::system_clock::time_point now,
                                  std::vector<TransferRecord>* removed) {
  const std::int64_t cutoff = unix_seconds(now) - kPartialLifetime.count();
  std::vector<TransferRecord> next;
  std::vector<TransferRecord> gone;
  for (const TransferRecord& r : records_) (r.last_activity <= cutoff ? gone : next).push_back(r);
  if (gone.empty()) return StoreStatus::kOk;
  const StoreStatus s = commit(std::move(next));
  if (s == StoreStatus::kOk && removed != nullptr) *removed = std::move(gone);
  return s;
}

}  // namespace twolink::transfer
