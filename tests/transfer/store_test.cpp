// Records of resumable transfers, spec v0.3 §3.3.7 (threat model F6, F13, F14).

#include "twolink/transfer/store.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace twolink::transfer {
namespace {

namespace fs = std::filesystem;
using identity::DeviceId;
using identity::KeystoreStatus;
using identity::MemoryKeystore;
using identity::SecretKey;
using Bytes = std::vector<std::uint8_t>;
using namespace std::chrono_literals;

const auto kNow = std::chrono::system_clock::time_point{} + std::chrono::seconds{1'790'000'000};

Bytes read_file(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  return Bytes(std::istreambuf_iterator<char>(in), {});
}

void write_file(const fs::path& p, const Bytes& data) {
  std::ofstream out(p, std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

SecretKey key_of(std::uint8_t v) {
  std::array<std::uint8_t, identity::kSecretSize> b{};
  b.fill(v);
  return SecretKey::from_bytes(b);
}

DeviceId peer_of(std::uint8_t v) {
  DeviceId d{};
  d.fill(v);
  return d;
}

TransferRecord record(std::uint8_t n, Direction dir = Direction::kReceive,
                      std::uint8_t peer = 0xA1) {
  TransferRecord r;
  r.peer = peer_of(peer);
  r.direction = dir;
  r.id.fill(n);
  r.name = "file " + std::to_string(n) + ".bin";
  r.size = 1'000'000ull * n;
  r.root.fill(static_cast<std::uint8_t>(n ^ 0x5A));
  r.path = dir == Direction::kReceive ? "/home/u/Downloads" : "/home/u/files/x.bin";
  r.last_activity = unix_seconds(kNow);
  return r;
}

// --- file format --------------------------------------------------------------

TEST(StoreFile, RoundTrip) {
  const SecretKey key = key_of(7);
  TransferRecord done = record(3);
  done.state = RecordState::kCompleted;
  done.name = std::string(kMaxFileName, 'n');
  done.path = std::string(kMaxRecordPath, 'p');
  const std::vector<TransferRecord> in{record(1), record(2, Direction::kSend), done};
  std::vector<TransferRecord> out;
  ASSERT_EQ(detail::decode_store_file(detail::encode_store_file(in, key), key, out),
            StoreStatus::kOk);
  EXPECT_EQ(out, in);
}

TEST(StoreFile, EveryBitFlipIsDetected) {  // F6, F13
  const SecretKey key = key_of(7);
  const Bytes file = detail::encode_store_file(std::vector{record(1)}, key);
  std::vector<TransferRecord> out;
  for (std::size_t i = 0; i < file.size(); ++i) {
    Bytes bad = file;
    bad[i] ^= 0x01;
    EXPECT_EQ(detail::decode_store_file(bad, key, out), StoreStatus::kCorrupt) << i;
  }
}

TEST(StoreFile, WrongKeyTruncationAndTrailingBytesAreDetected) {
  const SecretKey key = key_of(7);
  const Bytes file = detail::encode_store_file(std::vector{record(1)}, key);
  std::vector<TransferRecord> out;
  EXPECT_EQ(detail::decode_store_file(file, key_of(8), out), StoreStatus::kCorrupt);
  EXPECT_EQ(detail::decode_store_file(std::span(file).first(file.size() - 1), key, out),
            StoreStatus::kCorrupt);
  Bytes longer = file;
  longer.push_back(0);
  EXPECT_EQ(detail::decode_store_file(longer, key, out), StoreStatus::kCorrupt);
}

TEST(StoreFile, AuthenticButInvalidRecordsAreRejected) {
  const SecretKey key = key_of(7);
  std::vector<TransferRecord> out;
  const auto check = [&](const std::vector<TransferRecord>& records) {
    return detail::decode_store_file(detail::encode_store_file(records, key), key, out);
  };
  TransferRecord sent_done = record(1, Direction::kSend);
  sent_done.state = RecordState::kCompleted;  // only a receiver keeps completed records
  EXPECT_EQ(check({sent_done}), StoreStatus::kCorrupt);
  for (const std::string& name : {std::string(), std::string("a/b"), std::string("..")}) {
    TransferRecord bad = record(1);
    bad.name = name;
    EXPECT_EQ(check({bad}), StoreStatus::kCorrupt) << name;
  }
  TransferRecord no_path = record(1);
  no_path.path.clear();
  EXPECT_EQ(check({no_path}), StoreStatus::kCorrupt);
  TransferRecord bad_path = record(1);
  bad_path.path = "\xFF";
  EXPECT_EQ(check({bad_path}), StoreStatus::kCorrupt);
  EXPECT_EQ(check({record(1), record(1)}), StoreStatus::kCorrupt);  // duplicate
  // The same ID in both directions, or from two peers, is allowed.
  EXPECT_EQ(check({record(1), record(1, Direction::kSend), record(1, Direction::kReceive, 0xB2)}),
            StoreStatus::kOk);
}

// --- TransferStore on disk ------------------------------------------------------

class TransferStoreTest : public ::testing::Test {
 protected:
  void SetUp() override {
    const SecretKey r = SecretKey::random();
    std::string tag;
    for (std::size_t i = 0; i < 6; ++i) tag += static_cast<char>('a' + r.bytes()[i] % 26);
    root_ = fs::temp_directory_path() / ("2link-store-test-" + tag);
    fs::remove_all(root_);
    fs::create_directories(root_);
    file_ = root_ / "data" / "transfers.bin";
  }
  void TearDown() override {
    std::error_code ec;
    fs::remove_all(root_, ec);
  }

  std::optional<TransferStore> open() {
    std::optional<TransferStore> s;
    EXPECT_EQ(TransferStore::open(keystore_, file_, s), StoreStatus::kOk);
    return s;
  }

  fs::path root_;
  fs::path file_;
  MemoryKeystore keystore_;
};

TEST_F(TransferStoreTest, StartsEmptyAndCreatesItsKey) {
  auto s = open();
  ASSERT_TRUE(s);
  EXPECT_TRUE(s->records().empty());
  EXPECT_FALSE(fs::exists(file_));  // written on the first change
  std::optional<SecretKey> key;
  EXPECT_EQ(keystore_.load(kTransferStateSecretName, key), KeystoreStatus::kOk);
}

TEST_F(TransferStoreTest, PersistsAcrossOpens) {
  {
    auto s = open();
    ASSERT_EQ(s->put(record(1)), StoreStatus::kOk);
    ASSERT_EQ(s->put(record(2, Direction::kSend)), StoreStatus::kOk);
  }
  auto s = open();
  ASSERT_EQ(s->records().size(), 2u);
  const TransferRecord* r = s->find(peer_of(0xA1), Direction::kSend, record(2).id);
  ASSERT_NE(r, nullptr);
  EXPECT_EQ(*r, record(2, Direction::kSend));
  EXPECT_EQ(s->find(peer_of(0xA1), Direction::kReceive, record(2).id), nullptr);
  EXPECT_EQ(s->find(peer_of(0xB2), Direction::kReceive, record(1).id), nullptr);
}

TEST_F(TransferStoreTest, PutReplacesAndRemoveDeletes) {
  auto s = open();
  ASSERT_EQ(s->put(record(1)), StoreStatus::kOk);
  TransferRecord done = record(1);
  done.state = RecordState::kCompleted;
  done.last_activity += 60;
  ASSERT_EQ(s->put(done), StoreStatus::kOk);
  ASSERT_EQ(s->records().size(), 1u);
  EXPECT_EQ(s->records()[0], done);

  EXPECT_EQ(s->remove(peer_of(0xA1), Direction::kReceive, record(9).id), StoreStatus::kOk);
  EXPECT_EQ(s->remove(peer_of(0xA1), Direction::kReceive, record(1).id), StoreStatus::kOk);
  EXPECT_TRUE(s->records().empty());
  EXPECT_TRUE(open()->records().empty());
}

TEST_F(TransferStoreTest, InvalidRecordIsRefused) {
  auto s = open();
  TransferRecord bad = record(1);
  bad.name = "../x";
  EXPECT_EQ(s->put(bad), StoreStatus::kInvalidRecord);
  EXPECT_TRUE(s->records().empty());
}

TEST_F(TransferStoreTest, F14_AtMost16AcceptedPerPeerAndDirection) {
  auto s = open();
  for (std::uint8_t n = 1; n <= kMaxResumable; ++n) ASSERT_EQ(s->put(record(n)), StoreStatus::kOk);
  EXPECT_EQ(s->put(record(17)), StoreStatus::kFull);
  // Replacing one of the 16 still works; other peers and the other direction
  // have their own limit.
  EXPECT_EQ(s->put(record(5)), StoreStatus::kOk);
  EXPECT_EQ(s->put(record(17, Direction::kSend)), StoreStatus::kOk);
  EXPECT_EQ(s->put(record(17, Direction::kReceive, 0xB2)), StoreStatus::kOk);
  EXPECT_EQ(s->records().size(), kMaxResumable + 2);
}

TEST_F(TransferStoreTest, CompletedRecordsOverTheLimitReplaceTheOldest) {
  auto s = open();
  for (std::uint8_t n = 1; n <= kMaxResumable + 1; ++n) {
    TransferRecord done = record(n);
    done.state = RecordState::kCompleted;
    done.last_activity += n;  // record 1 is the oldest
    ASSERT_EQ(s->put(done), StoreStatus::kOk);
  }
  EXPECT_EQ(s->records().size(), kMaxResumable);
  EXPECT_EQ(s->find(peer_of(0xA1), Direction::kReceive, record(1).id), nullptr);
  EXPECT_NE(s->find(peer_of(0xA1), Direction::kReceive, record(17).id), nullptr);
  // Accepted records are not affected by completed ones.
  EXPECT_EQ(s->put(record(18)), StoreStatus::kOk);
}

TEST_F(TransferStoreTest, F14_ExpiresAfter24Hours) {
  auto s = open();
  TransferRecord old = record(1);
  old.last_activity = unix_seconds(kNow - kPartialLifetime);
  TransferRecord fresh = record(2);
  fresh.last_activity = unix_seconds(kNow - kPartialLifetime + 1s);
  ASSERT_EQ(s->put(old), StoreStatus::kOk);
  ASSERT_EQ(s->put(fresh), StoreStatus::kOk);

  std::vector<TransferRecord> removed;
  ASSERT_EQ(s->expire(kNow, &removed), StoreStatus::kOk);
  ASSERT_EQ(removed.size(), 1u);
  EXPECT_EQ(removed[0], old);
  ASSERT_EQ(s->records().size(), 1u);
  EXPECT_EQ(s->records()[0], fresh);
  EXPECT_EQ(open()->records().size(), 1u);  // saved
}

TEST_F(TransferStoreTest, RemovePeerDropsAllItsRecords) {
  auto s = open();
  ASSERT_EQ(s->put(record(1)), StoreStatus::kOk);
  ASSERT_EQ(s->put(record(2, Direction::kSend)), StoreStatus::kOk);
  ASSERT_EQ(s->put(record(3, Direction::kReceive, 0xB2)), StoreStatus::kOk);
  std::vector<TransferRecord> removed;
  ASSERT_EQ(s->remove_peer(peer_of(0xA1), &removed), StoreStatus::kOk);
  EXPECT_EQ(removed.size(), 2u);
  ASSERT_EQ(s->records().size(), 1u);
  EXPECT_EQ(s->records()[0].peer, peer_of(0xB2));
}

TEST_F(TransferStoreTest, F13_EditedFileIsRefused) {
  {
    auto s = open();
    ASSERT_EQ(s->put(record(1, Direction::kSend)), StoreStatus::kOk);
  }
  // Point the sender at another file: the MAC no longer matches.
  Bytes file = read_file(file_);
  const std::string from = "/home/u/files/x.bin";
  const auto at = std::search(file.begin(), file.end(), from.begin(), from.end());
  ASSERT_NE(at, file.end());
  *(at + 1) = 'e';  // "/eome/..."
  write_file(file_, file);
  std::optional<TransferStore> s;
  EXPECT_EQ(TransferStore::open(keystore_, file_, s), StoreStatus::kCorrupt);
}

TEST_F(TransferStoreTest, FileWithoutItsKeyIsRefused) {
  {
    auto s = open();
    ASSERT_EQ(s->put(record(1)), StoreStatus::kOk);
  }
  MemoryKeystore other;
  std::optional<TransferStore> s;
  EXPECT_EQ(TransferStore::open(other, file_, s), StoreStatus::kKeyUnavailable);
}

TEST_F(TransferStoreTest, LeavesNoTemporaryFiles) {
  auto s = open();
  for (std::uint8_t n = 1; n <= 3; ++n) ASSERT_EQ(s->put(record(n)), StoreStatus::kOk);
  std::size_t files = 0;
  for (const auto& e : fs::directory_iterator(file_.parent_path())) {
    ++files;
    EXPECT_EQ(e.path().filename(), "transfers.bin");
  }
  EXPECT_EQ(files, 1u);
}

}  // namespace
}  // namespace twolink::transfer
