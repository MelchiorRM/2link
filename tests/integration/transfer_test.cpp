// Phase 2 integration tests: file transfer between two Nodes over loopback TCP
// (testing strategy §4: F3, F12, Q1). A sender that corrupts data is played
// through TransferSettings::outgoing_frame_hook, which alters frames after the
// sender's own checks.

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "test_files.hpp"
#include "test_node.hpp"
#include "twolink/transfer/names.hpp"
#include "twolink/transfer/payloads.hpp"

namespace {

using namespace twolink::test;
using twolink::framing::FrameType;
using twolink::transfer::OutFrame;
using twolink::transfer::TransferReason;
using twolink::transfer::TransferState;
using twolink::transport::SendResult;
using twolink::transport::TransferSettings;
using Kind = TransferEvent::Kind;

constexpr std::size_t kChunk = 262'144;

class Transfer : public NodeTest {
 protected:
  // b dials a; both listen and can receive, like two `2link chat`s.
  void connect() {
    a.listen();
    b.listen();
    pair(a, b);
    receive(a);
    receive(b);
  }
  void receive(TestNode& n, std::function<void(OutFrame&)> hook = {}) {
    n.node->set_transfer_settings(TransferSettings{true, downloads(n), twolink::transfer::kMaxFileSize, std::move(hook)});
  }
  static fs::path downloads(const TestNode& n) { return n.dir / "downloads"; }

  // Accepts every offer `to` has received so far that it has not answered.
  void accept_all(TestNode& to, const TestNode& from) {
    // Collect first: accepting can add events to to.transfers (an empty file
    // completes inside accept_transfer), which would invalidate the loop.
    std::vector<std::uint32_t> offers;
    for (const auto& e : to.transfers) {
      if (e.kind == Kind::kOffered && answered_[&to].insert(e.stream_id).second) offers.push_back(e.stream_id);
    }
    for (const auto id : offers) ASSERT_TRUE(to.node->accept_transfer(from.id(), id));
  }
  // The received file `name`, by its completion event.
  static std::vector<char> received(const TestNode& n, const std::string& name) {
    for (const auto& e : n.transfers) {
      if (e.kind == Kind::kCompleted && e.direction == twolink::transfer::Direction::kReceive && e.name == name) {
        return read_file(twolink::transfer::path_from_utf8(e.final_path));
      }
    }
    ADD_FAILURE() << name << " was not received";
    return {};
  }

  static std::string dump(const TestNode& n) {
    std::string out = "\n" + n.name + ":";
    for (const auto& e : n.transfers) {
      out += " [" + std::to_string(static_cast<int>(e.kind)) + " #" + std::to_string(e.stream_id) + " " + e.name +
             (e.kind == Kind::kFailed ? " " + std::string(twolink::transfer::to_string(e.reason)) +
                                            (e.connection_lost ? " lost" : "") + (e.by_peer ? " peer" : "")
                                      : "") + "]";
    }
    for (const auto& c : n.closed) out += " closed(" + std::string(to_string(c.code)) + ")";
    out += " bulk-established=" + std::to_string(std::count_if(n.established.begin(), n.established.end(),
        [](const PeerInfo& p) { return p.role == ConnectionRole::kBulk; }));
    return out;
  }

  TestNode a{io_, "alpha"};
  TestNode b{io_, "beta"};
  std::map<const TestNode*, std::set<std::uint32_t>> answered_;
};

// --- F12: end to end -------------------------------------------------------------

TEST_F(Transfer, EdgeSizesArriveIntact) {  // F12; five offers also fill the 4 slots (§6.6)
  connect();
  const std::vector<std::size_t> sizes{0, 1, kChunk, kChunk + 1, 10 * 1024 * 1024};
  for (std::size_t i = 0; i < sizes.size(); ++i) {
    const auto path = write_file(b.dir / "out" / ("f" + std::to_string(sizes[i]) + ".bin"), sizes[i], i + 1);
    ASSERT_EQ(b.node->send_file(a.id(), path), SendResult::kStarted);
  }
  ASSERT_TRUE(run_until([&] {
    accept_all(a, b);
    return count_events(a, Kind::kCompleted) == sizes.size();
  }, 30s));
  for (std::size_t i = 0; i < sizes.size(); ++i) {
    EXPECT_EQ(received(a, "f" + std::to_string(sizes[i]) + ".bin"), pattern(sizes[i], i + 1)) << sizes[i];
  }
  ASSERT_TRUE(run_until([&] { return count_events(b, Kind::kCompleted) == sizes.size(); }));
  EXPECT_EQ(count_events(a, Kind::kFailed) + count_events(b, Kind::kFailed), 0u);
  EXPECT_EQ(entries(downloads(a)), sizes.size());  // no temporary files left
}

TEST_F(Transfer, BothDirectionsAtOnceWithChat) {  // F12
  connect();
  const std::size_t size = 6 * 1024 * 1024;
  ASSERT_EQ(b.node->send_file(a.id(), write_file(b.dir / "out" / "from-b.bin", size, 11)), SendResult::kStarted);
  ASSERT_EQ(a.node->send_file(b.id(), write_file(a.dir / "out" / "from-a.bin", size, 22)), SendResult::kStarted);
  ASSERT_TRUE(run_until([&] {
    accept_all(a, b);
    accept_all(b, a);
    return find_event(a, Kind::kAccepted) && find_event(b, Kind::kAccepted);
  }));
  for (int i = 0; i < 20; ++i) {
    ASSERT_EQ(a.node->send_message(b.id(), "a" + std::to_string(i)), ErrorCode::kNoError);
    ASSERT_EQ(b.node->send_message(a.id(), "b" + std::to_string(i)), ErrorCode::kNoError);
  }
  ASSERT_TRUE(run_until([&] {
    return count_events(a, Kind::kCompleted) == 2 && count_events(b, Kind::kCompleted) == 2 &&
           a.messages.size() == 20 && b.messages.size() == 20;
  }, 30s)) << dump(a) << dump(b);
  EXPECT_EQ(received(a, "from-b.bin"), pattern(size, 11));
  EXPECT_EQ(received(b, "from-a.bin"), pattern(size, 22));
  for (int i = 0; i < 20; ++i) {
    EXPECT_EQ(a.messages[static_cast<std::size_t>(i)].second, "b" + std::to_string(i));
    EXPECT_EQ(b.messages[static_cast<std::size_t>(i)].second, "a" + std::to_string(i));
  }
  EXPECT_EQ(entries(downloads(a)), 1u);
  EXPECT_EQ(entries(downloads(b)), 1u);
}

// --- F3: integrity -----------------------------------------------------------------

// Flips the last byte of CHUNK_DATA for chunk `index` while `times` > 0.
std::function<void(OutFrame&)> corrupt_chunk(std::uint32_t index, int* times, int* seen) {
  return [=](OutFrame& f) {
    if (f.type != FrameType::kChunkData) return;
    const auto d = twolink::transfer::decode_chunk_data(f.payload);
    if (!d || d->index != index || d->offset != 0) return;
    ++*seen;
    if (*times > 0) {
      --*times;
      f.payload.back() ^= 0x01;
    }
  };
}

TEST_F(Transfer, CorruptedChunkIsRequestedAgain) {  // F3
  a.listen();
  pair(a, b);
  receive(a);
  int times = 1;
  int seen = 0;
  receive(b, corrupt_chunk(1, &times, &seen));
  const std::size_t size = 3 * kChunk;
  ASSERT_EQ(b.node->send_file(a.id(), write_file(b.dir / "out" / "x.bin", size)), SendResult::kStarted);
  ASSERT_TRUE(run_until([&] {
    accept_all(a, b);
    return find_event(a, Kind::kCompleted) != nullptr || find_event(a, Kind::kFailed) != nullptr;
  }, 20s));
  EXPECT_EQ(received(a, "x.bin"), pattern(size));
  EXPECT_EQ(seen, 2);  // sent, rejected by the receiver, sent again
}

TEST_F(Transfer, ChunkCorruptedEveryTimeFailsWithHashMismatch) {  // F3
  a.listen();
  pair(a, b);
  receive(a);
  int times = 1000;
  int seen = 0;
  receive(b, corrupt_chunk(0, &times, &seen));
  ASSERT_EQ(b.node->send_file(a.id(), write_file(b.dir / "out" / "x.bin", 2 * kChunk)), SendResult::kStarted);
  ASSERT_TRUE(run_until([&] {
    accept_all(a, b);
    return find_event(a, Kind::kFailed) && find_event(b, Kind::kFailed);
  }, 20s));
  EXPECT_EQ(find_event(a, Kind::kFailed)->reason, TransferReason::kHashMismatch);
  EXPECT_EQ(find_event(b, Kind::kFailed)->reason, TransferReason::kHashMismatch);
  EXPECT_TRUE(find_event(b, Kind::kFailed)->by_peer);
  EXPECT_EQ(seen, 3);  // the first try and 2 retries
  settle();
  EXPECT_EQ(entries(downloads(a)), 0u);  // the partial file is deleted
}

TEST_F(Transfer, HashListNotMatchingTheRootIsCancelledBeforeAnyChunk) {  // F3
  a.listen();
  pair(a, b);
  receive(a);
  int chunks = 0;
  receive(b, [&](OutFrame& f) {
    if (f.type == FrameType::kHashList) f.payload.back() ^= 0x01;
    if (f.type == FrameType::kChunkData) ++chunks;
  });
  ASSERT_EQ(b.node->send_file(a.id(), write_file(b.dir / "out" / "x.bin", 3 * kChunk)), SendResult::kStarted);
  ASSERT_TRUE(run_until([&] {
    accept_all(a, b);
    return find_event(a, Kind::kFailed) && find_event(b, Kind::kFailed);
  }));
  EXPECT_EQ(find_event(a, Kind::kFailed)->reason, TransferReason::kHashMismatch);
  EXPECT_EQ(chunks, 0);
  settle();
  EXPECT_EQ(entries(downloads(a)), 0u);
}

TEST_F(Transfer, SourceChangedAfterTheOfferIsCancelled) {  // F3
  connect();
  const fs::path src = write_file(b.dir / "out" / "x.bin", 2 * kChunk, 1);
  ASSERT_EQ(b.node->send_file(a.id(), src), SendResult::kStarted);
  ASSERT_TRUE(run_until([&] { return find_event(a, Kind::kOffered) != nullptr; }));
  write_file(src, 2 * kChunk, 2);  // same size, different content
  accept_all(a, b);
  ASSERT_TRUE(run_until([&] { return find_event(a, Kind::kFailed) && find_event(b, Kind::kFailed); }));
  EXPECT_EQ(find_event(b, Kind::kFailed)->reason, TransferReason::kSourceChanged);
  EXPECT_EQ(find_event(a, Kind::kFailed)->reason, TransferReason::kSourceChanged);
  EXPECT_TRUE(find_event(a, Kind::kFailed)->by_peer);
  settle();
  EXPECT_EQ(entries(downloads(a)), 0u);
}

// --- Q1: per-peer limits (§6.6) ------------------------------------------------------

TEST_F(Transfer, NinthPendingOfferIsRejected) {  // Q1
  connect();
  for (int i = 0; i < 9; ++i) {
    const auto path = write_file(b.dir / "out" / ("f" + std::to_string(i)), 10);
    ASSERT_EQ(b.node->send_file(a.id(), path), SendResult::kStarted);
  }
  ASSERT_TRUE(run_until([&] { return find_event(b, Kind::kFailed) != nullptr; }));
  settle();
  EXPECT_EQ(count_events(a, Kind::kOffered), 8u);  // the user is asked about 8
  EXPECT_EQ(count_events(b, Kind::kFailed), 1u);
  EXPECT_EQ(find_event(b, Kind::kFailed)->reason, TransferReason::kLimit);
  EXPECT_TRUE(find_event(b, Kind::kFailed)->by_peer);
}

TEST_F(Transfer, FifthAcceptedTransferWaitsForASlot) {  // Q1
  connect();
  for (int i = 0; i < 5; ++i) {
    const auto path = write_file(b.dir / "out" / ("f" + std::to_string(i)), 4 * 1024 * 1024, static_cast<std::uint64_t>(i));
    ASSERT_EQ(b.node->send_file(a.id(), path), SendResult::kStarted);
  }
  ASSERT_TRUE(run_until([&] { return count_events(a, Kind::kOffered) == 5; }));
  accept_all(a, b);
  std::size_t queued = 0;
  for (const auto& t : a.node->transfers(b.id())) queued += t.state == TransferState::kQueued ? 1 : 0;
  EXPECT_EQ(queued, 1u);
  ASSERT_TRUE(run_until([&] { return count_events(a, Kind::kCompleted) == 5; }, 30s));
  for (int i = 0; i < 5; ++i) {
    EXPECT_EQ(received(a, "f" + std::to_string(i)), pattern(4 * 1024 * 1024, static_cast<std::uint64_t>(i)));
  }
}

TEST_F(Transfer, ChatStaysFastDuringABigTransfer) {  // Q1: the bulk connection keeps chat free
  connect();
  const std::size_t size = 256 * 1024 * 1024;
  ASSERT_EQ(b.node->send_file(a.id(), write_file(b.dir / "out" / "big.bin", size)), SendResult::kStarted);
  ASSERT_TRUE(run_until([&] {
    accept_all(a, b);
    for (const auto& t : a.node->transfers(b.id())) {
      if (t.state == TransferState::kChunks && t.bytes_done > 0) return true;
    }
    return false;
  }, 60s));

  // Round trips while chunks are moving.
  std::chrono::steady_clock::duration worst{};
  int during = 0;
  for (int i = 0; i < 20 && !find_event(a, Kind::kCompleted); ++i) {
    const auto start = std::chrono::steady_clock::now();
    const std::size_t a_had = a.messages.size();
    const std::size_t b_had = b.messages.size();
    ASSERT_EQ(b.node->send_message(a.id(), "ping"), ErrorCode::kNoError);
    ASSERT_TRUE(run_until([&] { return a.messages.size() > a_had; }));
    ASSERT_EQ(a.node->send_message(b.id(), "pong"), ErrorCode::kNoError);
    ASSERT_TRUE(run_until([&] { return b.messages.size() > b_had; }));
    if (!find_event(a, Kind::kCompleted)) {
      ++during;
      worst = std::max(worst, std::chrono::steady_clock::now() - start);
    }
  }
  ASSERT_GE(during, 3) << "the transfer finished too soon to measure";
  EXPECT_LT(worst, 500ms) << std::chrono::duration_cast<std::chrono::milliseconds>(worst).count() << " ms";
  ASSERT_TRUE(run_until([&] { return find_event(a, Kind::kCompleted) != nullptr; }, 120s));
}

}  // namespace
