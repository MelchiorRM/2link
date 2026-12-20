// Resuming transfers through Nodes over loopback TCP (spec v0.3 §3.3.7; tests
// R2, R3, F14, F16, F17): records, partial files kept on interruption, repeated
// offers after reconnecting or restarting, expiry.

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>

#include "test_files.hpp"
#include "test_node.hpp"
#include "twolink/transfer/file_io.hpp"
#include "twolink/transfer/names.hpp"

namespace {

using namespace twolink::test;
using twolink::framing::FrameType;
using twolink::transfer::Direction;
using twolink::transfer::OutFrame;
using twolink::transfer::RecordState;
using twolink::transfer::TransferEvent;
using twolink::transfer::TransferReason;
using twolink::transfer::TransferRecord;
using twolink::transport::SendResult;
using twolink::transport::TransferSettings;

using Kind = TransferEvent::Kind;

constexpr std::size_t kChunk = twolink::transfer::kChunkSize;

std::size_t count(const TestNode& n, Kind kind) {
  return static_cast<std::size_t>(std::count_if(n.transfers.begin(), n.transfers.end(),
                                                [&](const TransferEvent& e) { return e.kind == kind; }));
}

const TransferEvent* last(const TestNode& n, Kind kind) {
  for (auto it = n.transfers.rbegin(); it != n.transfers.rend(); ++it) {
    if (it->kind == kind) return &*it;
  }
  return nullptr;
}

std::size_t partial_files(const fs::path& dir) {
  if (!fs::exists(dir)) return 0;
  std::size_t n = 0;
  for (const auto& e : fs::directory_iterator(dir)) {
    if (e.path().extension() == ".part") ++n;
  }
  return n;
}

TransferRecord record_of(const TestNode& n, const DeviceId& peer, Direction d) {
  for (const TransferRecord& r : n.store->records()) {
    if (r.peer == peer && r.direction == d) return r;
  }
  ADD_FAILURE() << "no record";
  return {};
}

bool has_record(const TestNode& n, const DeviceId& peer, Direction d) {
  return std::any_of(n.store->records().begin(), n.store->records().end(),
                     [&](const TransferRecord& r) { return r.peer == peer && r.direction == d; });
}

class ResumeTest : public NodeTest {
 protected:
  // b sends `size` bytes to a; a accepts; the connection drops once a has
  // verified at least `before_drop` bytes. Both sides use records.
  void start_and_interrupt(TestNode& a, TestNode& b, std::size_t size, std::uint64_t before_drop) {
    a.enable_resume();  // before connecting: TRANSFER_RESUME is in the handshake
    b.enable_resume(counter());
    a.listen();
    pair(a, b);
    src_ = write_file(b.dir / "out" / "movie.bin", size);
    ASSERT_EQ(b.node->send_file(a.id(), src_), SendResult::kStarted);
    ASSERT_TRUE(run_until([&] { return find_event(a, Kind::kOffered) != nullptr; }));
    ASSERT_TRUE(a.node->accept_transfer(b.id(), find_event(a, Kind::kOffered)->stream_id));
    ASSERT_TRUE(run_until([&] {
      const auto t = a.node->transfers(b.id());
      return !t.empty() && t[0].bytes_done >= before_drop;
    }, 20s));
    b.node->disconnect(a.id());
    ASSERT_TRUE(run_until([&] { return find_event(a, Kind::kFailed) && find_event(b, Kind::kFailed); }));
  }

  std::function<void(OutFrame&)> counter() {
    return [this](OutFrame& f) {
      if (f.type == FrameType::kChunkData) ++data_frames_;
    };
  }

  fs::path src_;
  std::atomic<std::size_t> data_frames_{0};
};

TEST_F(ResumeTest, R2_ResumesAfterTheConnectionDrops) {
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  // Small enough that comparing the file under ASan stays quick.
  const std::size_t size = 20 * kChunk + 999;  // 21 chunks
  start_and_interrupt(a, b, size, 6 * kChunk);

  // Interrupted, not failed for good: records and the partial file are kept.
  EXPECT_TRUE(find_event(a, Kind::kFailed)->resumable);
  EXPECT_TRUE(find_event(b, Kind::kFailed)->resumable);
  EXPECT_EQ(partial_files(a.dir / "downloads"), 1u);
  EXPECT_EQ(record_of(a, b.id(), Direction::kReceive).state, RecordState::kAccepted);
  EXPECT_EQ(record_of(b, a.id(), Direction::kSend).name, "movie.bin");

  // Reconnect: b offers again by itself, a resumes without asking the user.
  const std::size_t sent_before = data_frames_;
  ASSERT_TRUE(b.node->reconnect(a.id(), a.endpoint()));
  ASSERT_TRUE(run_until([&] { return find_event(a, Kind::kCompleted) && find_event(b, Kind::kCompleted); },
                        20s));
  EXPECT_EQ(count(a, Kind::kOffered), 1u);  // asked once, the first time
  ASSERT_NE(find_event(a, Kind::kResumed), nullptr);
  const fs::path got = twolink::transfer::path_from_utf8(find_event(a, Kind::kCompleted)->final_path);
  EXPECT_EQ(read_file(got), pattern(size));
  EXPECT_EQ(partial_files(a.dir / "downloads"), 0u);
  // Verified chunks were not sent again: 21 chunks are 5 frames each, at
  // least 6 of them were verified before the drop.
  EXPECT_LT(data_frames_ - sent_before, 21u * 5u - 6u * 5u + 1u);

  // The sender forgets it; the receiver remembers it was completed (F16).
  EXPECT_FALSE(has_record(b, a.id(), Direction::kSend));
  EXPECT_EQ(record_of(a, b.id(), Direction::kReceive).state, RecordState::kCompleted);
}

TEST_F(ResumeTest, R3_SenderRestartsAndResumes) {
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  const std::size_t size = 16 * kChunk;
  start_and_interrupt(a, b, size, 4 * kChunk);

  b.restart(io_);  // the sender's program starts again: only its records survive
  b.enable_resume(counter());
  ASSERT_TRUE(b.node->reconnect(a.id(), a.endpoint()));
  ASSERT_TRUE(run_until([&] { return find_event(a, Kind::kCompleted) != nullptr; }, 20s));
  EXPECT_EQ(read_file(twolink::transfer::path_from_utf8(find_event(a, Kind::kCompleted)->final_path)),
            pattern(size));
  EXPECT_EQ(count(a, Kind::kOffered), 1u);
  ASSERT_TRUE(run_until([&] { return !has_record(b, a.id(), Direction::kSend); }));
}

TEST_F(ResumeTest, R3_ChangedSourceIsNotOfferedAgain) {
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  start_and_interrupt(a, b, 16 * kChunk, 2 * kChunk);

  write_file(src_, 16 * kChunk, /*seed=*/2);  // edited while interrupted
  const std::size_t failed_before = count(b, Kind::kFailed);
  ASSERT_TRUE(b.node->reconnect(a.id(), a.endpoint()));
  ASSERT_TRUE(run_until([&] { return count(b, Kind::kFailed) > failed_before; }));
  EXPECT_EQ(last(b, Kind::kFailed)->reason, TransferReason::kSourceChanged);
  EXPECT_FALSE(last(b, Kind::kFailed)->resumable);
  EXPECT_FALSE(has_record(b, a.id(), Direction::kSend));
  settle();
  EXPECT_EQ(find_event(a, Kind::kResumed), nullptr);  // nothing was offered
}

TEST_F(ResumeTest, F17_PeerWithoutResumeEndsTransfersAsBefore) {
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  a.listen();
  pair(a, b);
  a.enable_resume();  // a could resume, b cannot (no records): v0.2 behaviour
  b.node->set_transfer_settings(TransferSettings{true, b.dir / "downloads"});
  ASSERT_EQ(b.node->send_file(a.id(), write_file(b.dir / "out" / "x.bin", 16 * kChunk)),
            SendResult::kStarted);
  ASSERT_TRUE(run_until([&] { return find_event(a, Kind::kOffered) != nullptr; }));
  ASSERT_TRUE(a.node->accept_transfer(b.id(), find_event(a, Kind::kOffered)->stream_id));
  b.node->disconnect(a.id());
  ASSERT_TRUE(run_until([&] { return find_event(a, Kind::kFailed) && find_event(b, Kind::kFailed); }));
  EXPECT_FALSE(find_event(a, Kind::kFailed)->resumable);
  EXPECT_FALSE(find_event(b, Kind::kFailed)->resumable);
  settle();
  EXPECT_EQ(partial_files(a.dir / "downloads"), 0u);
  EXPECT_FALSE(has_record(a, b.id(), Direction::kReceive));  // no record: b cannot repeat
}

TEST_F(ResumeTest, InterruptedTransfersAreListedWhileOffline) {
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  EXPECT_TRUE(a.node->interrupted(b.id()).empty());
  start_and_interrupt(a, b, 12 * kChunk, 3 * kChunk);
  EXPECT_FALSE(a.node->supports_resume(b.id()));  // offline now
  ASSERT_TRUE(run_until([&] { return !b.node->interrupted(a.id()).empty(); }));

  const auto in = a.node->interrupted(b.id());
  ASSERT_EQ(in.size(), 1u);
  EXPECT_EQ(in[0].record.direction, Direction::kReceive);
  EXPECT_EQ(in[0].record.name, "movie.bin");
  EXPECT_GE(in[0].bytes_kept, 3 * kChunk);
  const auto out = b.node->interrupted(a.id());
  ASSERT_EQ(out.size(), 1u);
  EXPECT_EQ(out[0].record.direction, Direction::kSend);
  EXPECT_EQ(out[0].bytes_kept, 0u);

  // Connected again and resuming: not listed as interrupted any more.
  ASSERT_TRUE(b.node->reconnect(a.id(), a.endpoint()));
  ASSERT_TRUE(run_until([&] { return find_event(a, Kind::kCompleted) != nullptr; }, 20s));
  EXPECT_TRUE(a.node->supports_resume(b.id()));
  EXPECT_TRUE(a.node->interrupted(b.id()).empty());
  EXPECT_TRUE(b.node->interrupted(a.id()).empty());
}

TEST_F(ResumeTest, ForgettingOnTheReceiverMeansTheUserIsAskedAgain) {
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  start_and_interrupt(a, b, 12 * kChunk, 3 * kChunk);
  const auto in = a.node->interrupted(b.id());
  ASSERT_EQ(in.size(), 1u);
  ASSERT_TRUE(a.node->forget_interrupted(b.id(), Direction::kReceive, in[0].record.id));
  EXPECT_FALSE(a.node->forget_interrupted(b.id(), Direction::kReceive, in[0].record.id));  // gone
  EXPECT_EQ(partial_files(a.dir / "downloads"), 0u);
  EXPECT_TRUE(a.node->interrupted(b.id()).empty());

  ASSERT_TRUE(b.node->reconnect(a.id(), a.endpoint()));
  ASSERT_TRUE(run_until([&] { return count(a, Kind::kOffered) == 2; }));  // a new offer
  EXPECT_EQ(find_event(a, Kind::kResumed), nullptr);
}

TEST_F(ResumeTest, ForgettingOnTheSenderStopsTheRepeatedOffer) {
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  start_and_interrupt(a, b, 12 * kChunk, 3 * kChunk);
  ASSERT_TRUE(run_until([&] { return !b.node->interrupted(a.id()).empty(); }));
  const auto out = b.node->interrupted(a.id());
  ASSERT_TRUE(b.node->forget_interrupted(a.id(), Direction::kSend, out[0].record.id));
  EXPECT_FALSE(has_record(b, a.id(), Direction::kSend));

  ASSERT_TRUE(b.node->reconnect(a.id(), a.endpoint()));
  ASSERT_TRUE(run_until([&] { return a.node->connected(b.id()); }));
  settle();
  EXPECT_EQ(find_event(a, Kind::kResumed), nullptr);
  EXPECT_EQ(count(a, Kind::kOffered), 1u);
  // a still waits for it until the record expires (it cannot know).
  EXPECT_EQ(a.node->interrupted(b.id()).size(), 1u);
}

// Records written as if by an earlier run of the program.
class StoredRecords : public ResumeTest {
 protected:
  TransferRecord sent_record(TestNode& from, const TestNode& to, const fs::path& file) {
    twolink::transfer::FileError err{};
    auto f = twolink::transfer::SourceFile::open(file, err);
    EXPECT_TRUE(f);
    const auto h = twolink::transfer::hash_file(*f, err);
    EXPECT_TRUE(h);
    TransferRecord r;
    r.peer = to.id();
    r.direction = Direction::kSend;
    r.id.fill(0x42);
    r.name = file.filename().string();
    r.size = f->size();
    r.root = h->root;
    r.path = twolink::transfer::path_to_utf8(file);
    r.last_activity = twolink::transfer::unix_seconds(std::chrono::system_clock::now());
    EXPECT_EQ(from.store->put(r), twolink::transfer::StoreStatus::kOk);
    return r;
  }
};

TEST_F(StoredRecords, F16_FileTheReceiverAlreadyFinishedIsNotSentAgain) {
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  a.listen();
  pair(a, b);
  a.node->disconnect(b.id());
  ASSERT_TRUE(run_until([&] { return !a.node->connected(b.id()) && !b.node->connected(a.id()); }));
  a.enable_resume();
  b.enable_resume();

  // b thinks the transfer was interrupted; a had finished it and kept a record.
  TransferRecord r = sent_record(b, a, write_file(b.dir / "out" / "done.bin", 3 * kChunk));
  r.peer = b.id();
  r.direction = Direction::kReceive;
  r.state = RecordState::kCompleted;
  r.path = twolink::transfer::path_to_utf8(a.dir / "downloads");
  ASSERT_EQ(a.store->put(r), twolink::transfer::StoreStatus::kOk);

  ASSERT_TRUE(b.node->reconnect(a.id(), a.endpoint()));
  ASSERT_TRUE(run_until([&] { return find_event(b, Kind::kCompleted) && find_event(a, Kind::kCompleted); }));
  EXPECT_TRUE(find_event(b, Kind::kCompleted)->resumed);
  EXPECT_TRUE(find_event(a, Kind::kCompleted)->final_path.empty());  // no second file
  EXPECT_EQ(find_event(a, Kind::kOffered), nullptr);                  // user not asked
  EXPECT_FALSE(fs::exists(a.dir / "downloads") && !fs::is_empty(a.dir / "downloads"));
  ASSERT_TRUE(run_until([&] { return !has_record(b, a.id(), Direction::kSend); }));
}

TEST_F(StoredRecords, F14_ExpiredRecordAndItsPartialFileAreDeleted) {
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  a.listen();
  pair(a, b);
  a.node->disconnect(b.id());
  ASSERT_TRUE(run_until([&] { return !a.node->connected(b.id()) && !b.node->connected(a.id()); }));
  a.enable_resume();
  b.enable_resume();

  TransferRecord r;
  r.peer = b.id();
  r.direction = Direction::kReceive;
  r.id.fill(0x17);
  r.name = "old.bin";
  r.size = 10 * kChunk;
  r.path = twolink::transfer::path_to_utf8(a.dir / "downloads");
  r.last_activity = twolink::transfer::unix_seconds(std::chrono::system_clock::now() - 25h);
  ASSERT_EQ(a.store->put(r), twolink::transfer::StoreStatus::kOk);
  write_file(a.dir / "downloads" / twolink::transfer::temp_file_name(r.id), 2 * kChunk);
  ASSERT_EQ(partial_files(a.dir / "downloads"), 1u);

  ASSERT_TRUE(b.node->reconnect(a.id(), a.endpoint()));
  ASSERT_TRUE(run_until([&] { return a.node->connected(b.id()); }));
  EXPECT_EQ(partial_files(a.dir / "downloads"), 0u);
  EXPECT_FALSE(has_record(a, b.id(), Direction::kReceive));
}

TEST_F(StoredRecords, MissingSourceDropsTheRecord) {
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  a.listen();
  pair(a, b);
  a.node->disconnect(b.id());
  ASSERT_TRUE(run_until([&] { return !a.node->connected(b.id()) && !b.node->connected(a.id()); }));
  a.enable_resume();
  b.enable_resume();
  const fs::path file = write_file(b.dir / "out" / "gone.bin", kChunk);
  sent_record(b, a, file);
  fs::remove(file);

  ASSERT_TRUE(b.node->reconnect(a.id(), a.endpoint()));
  ASSERT_TRUE(run_until([&] { return find_event(b, Kind::kFailed) != nullptr; }));
  EXPECT_EQ(find_event(b, Kind::kFailed)->reason, TransferReason::kIoError);
  EXPECT_FALSE(has_record(b, a.id(), Direction::kSend));
}

}  // namespace
