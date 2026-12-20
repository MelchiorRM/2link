// Phase 3 interruption tests (testing strategy §5: R1, R2, R4, and the
// repeated drops of R9) through Nodes over loopback TCP. A TcpProxy between
// the two plays the network: it can stop forwarding at an exact byte count, so
// the interruption point does not depend on timing, and it can reset every
// connection. Pass criterion for all: the file arrives intact, and no chunk is
// sent twice except those requested but not verified when the link went (at
// most 8 per interruption, the request window of spec §3.3.4).

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <limits>
#include <map>
#include <mutex>

#include "tcp_proxy.hpp"
#include "test_files.hpp"
#include "test_node.hpp"
#include "twolink/transfer/names.hpp"
#include "twolink/transfer/payloads.hpp"

namespace {

using namespace twolink::test;
using twolink::framing::FrameType;
using twolink::transfer::OutFrame;
using twolink::transport::SendResult;
using Kind = TransferEvent::Kind;
using Bytes = TcpProxy::Bytes;

constexpr std::size_t kChunk = twolink::transfer::kChunkSize;
constexpr std::size_t kWindow = 8;           // outstanding CHUNK_REQUESTs
constexpr std::size_t kSize = 32 * kChunk + 777;  // 33 chunks, a short last one

fs::path partial_file(const fs::path& dir) {
  if (fs::exists(dir)) {
    for (const auto& e : fs::directory_iterator(dir)) {
      if (e.path().extension() == ".part") return e.path();
    }
  }
  return {};
}

class Interruption : public NodeTest {
 protected:
  // b sends kSize bytes to a through the proxy; a accepts. Both resume.
  void start() {
    a.enable_resume();  // before connecting: TRANSFER_RESUME is in the handshake
    b.enable_resume(count_sends());
    a.listen();
    pair(a, b);
    b.node->disconnect(a.id());
    ASSERT_TRUE(run_until([&] { return !a.node->connected(b.id()); }));
    settle();

    proxy_.emplace(io_, a.endpoint());
    proxy_->tamper = [this](Bytes& chunk, bool to_a, std::size_t) {
      if (cut_ || (to_a && forwarded_ >= hold_after_)) {
        chunk.clear();  // swallowed: the receiver just stops hearing from b
        return;
      }
      if (!to_a) return;
      forwarded_ += chunk.size();
      if (forwarded_ > hold_after_) chunk.resize(chunk.size() - (forwarded_ - hold_after_));
    };
    ASSERT_TRUE(b.node->reconnect(a.id(), proxy_->endpoint()));
    ASSERT_TRUE(run_until([&] { return a.node->connected(b.id()) && b.node->connected(a.id()); }));

    src_ = write_file(b.dir / "out" / "movie.bin", kSize);
    ASSERT_EQ(b.node->send_file(a.id(), src_), SendResult::kStarted);
    ASSERT_TRUE(run_until([&] { return find_event(a, Kind::kOffered) != nullptr; }));
    ASSERT_TRUE(a.node->accept_transfer(b.id(), find_event(a, Kind::kOffered)->stream_id));
  }

  // Lets through about `fraction` of the file towards a, then nothing more.
  void hold_at(double fraction) {
    hold_after_ = forwarded_ + static_cast<std::size_t>(fraction * static_cast<double>(kSize));
  }
  bool held() const { return forwarded_ >= hold_after_; }

  // The receiver's program dies (kill -9): nothing more leaves it, the network
  // resets its connections, and it starts again from what is on its disk.
  void kill_receiver() {
    cut_ = true;
    a.restart(io_);
    proxy_->reset();
    a.enable_resume();
    a.listen();
    ASSERT_TRUE(run_until([&] { return failed(b) > 0; }));
  }

  // b reconnects (to `to`) and the transfer finishes on both sides.
  void resume_and_finish(const asio::ip::tcp::endpoint& to) {
    ASSERT_TRUE(b.node->reconnect(a.id(), to));
    ASSERT_TRUE(run_until([&] { return find_event(a, Kind::kCompleted) && find_event(b, Kind::kCompleted); },
                          30s))
        << "a failed " << failed(a) << ", b failed " << failed(b);
    EXPECT_EQ(count_events(a, Kind::kOffered), 1u);  // the user was asked once
    EXPECT_NE(find_event(a, Kind::kResumed), nullptr);
    EXPECT_EQ(read_file(twolink::transfer::path_from_utf8(find_event(a, Kind::kCompleted)->final_path)),
              pattern(kSize));
    EXPECT_TRUE(partial_file(a.dir / "downloads").empty());
  }

  static std::size_t failed(const TestNode& n) { return count_events(n, Kind::kFailed); }
  std::uint64_t received() { return a.node->transfers(b.id()).empty() ? 0 : a.node->transfers(b.id())[0].bytes_done; }

  // How often each chunk was sent (its first CHUNK_DATA frame, offset 0).
  std::function<void(OutFrame&)> count_sends() {
    return [this](OutFrame& f) {
      if (f.type != FrameType::kChunkData) return;
      const auto d = twolink::transfer::decode_chunk_data(f.payload);
      if (d && d->offset == 0) {
        const std::lock_guard lock(mutex_);
        ++sends_[d->index];
      }
    };
  }
  std::map<std::uint32_t, int> sends() {
    const std::lock_guard lock(mutex_);
    return sends_;
  }
  std::size_t sent_again() {
    const auto s = sends();
    return static_cast<std::size_t>(std::count_if(s.begin(), s.end(), [](const auto& p) { return p.second > 1; }));
  }
  int max_sends() {
    int m = 0;
    for (const auto& [index, n] : sends()) m = std::max(m, n);
    return m;
  }

  TestNode a{io_, "alpha"};
  TestNode b{io_, "beta"};
  std::optional<TcpProxy> proxy_;
  fs::path src_;
  std::size_t forwarded_ = 0;
  std::size_t hold_after_ = std::numeric_limits<std::size_t>::max();
  bool cut_ = false;
  std::mutex mutex_;
  std::map<std::uint32_t, int> sends_;
};

// --- R1: the receiver is killed at 10 %, 50 %, 99 % ----------------------------------

class ReceiverKilled : public Interruption, public ::testing::WithParamInterface<double> {};

TEST_P(ReceiverKilled, R1_ResumesWithoutSendingVerifiedChunksAgain) {
  start();
  hold_at(GetParam());
  ASSERT_TRUE(run_until([&] { return held(); }, 20s));
  settle();
  const std::uint64_t verified = received();
  ASSERT_EQ(find_event(a, Kind::kCompleted), nullptr);
  ASSERT_FALSE(partial_file(a.dir / "downloads").empty());
  kill_receiver();
  EXPECT_TRUE(find_event(b, Kind::kFailed)->resumable);

  resume_and_finish(a.endpoint());
  EXPECT_LE(sent_again(), kWindow) << "verified before the kill: " << verified;
  EXPECT_LE(max_sends(), 2);
  EXPECT_EQ(sends().size(), 33u);  // every chunk was sent at least once
}

INSTANTIATE_TEST_SUITE_P(At, ReceiverKilled, ::testing::Values(0.10, 0.50, 0.99),
                         [](const ::testing::TestParamInfo<double>& p) { return std::to_string(static_cast<int>(p.param * 100)) + "pct"; });

// --- R2: the connection is reset -------------------------------------------------------

TEST_F(Interruption, R2_ConnectionResetMidTransfer) {
  start();
  ASSERT_TRUE(run_until([&] { return received() >= 12 * kChunk; }, 20s));
  proxy_->reset();
  ASSERT_TRUE(run_until([&] { return failed(a) > 0 && failed(b) > 0; }));
  EXPECT_TRUE(find_event(a, Kind::kFailed)->resumable);
  EXPECT_TRUE(find_event(b, Kind::kFailed)->resumable);

  resume_and_finish(proxy_->endpoint());
  EXPECT_LE(sent_again(), kWindow);
  EXPECT_LE(max_sends(), 2);
}

// --- R4: the receiver died while writing a chunk -----------------------------------------

TEST_F(Interruption, R4_HalfWrittenChunkIsRequestedAgain) {
  start();
  hold_at(0.5);
  ASSERT_TRUE(run_until([&] { return held(); }, 20s));
  settle();
  ASSERT_GE(received(), 4 * kChunk);  // chunk 1 was verified and written
  kill_receiver();

  // The second half of chunk 1 never reached the disk.
  {
    std::fstream f(partial_file(a.dir / "downloads"), std::ios::in | std::ios::out | std::ios::binary);
    ASSERT_TRUE(f);
    f.seekp(static_cast<std::streamoff>(kChunk + kChunk / 2));
    const std::vector<char> zeros(kChunk / 2, 0);
    f.write(zeros.data(), static_cast<std::streamsize>(zeros.size()));
  }

  resume_and_finish(a.endpoint());
  EXPECT_EQ(sends()[0], 1);
  EXPECT_EQ(sends()[1], 2);  // failed its hash, requested again
  EXPECT_EQ(sends()[2], 1);
}

TEST_F(Interruption, R4_ShortenedPartialFile) {
  start();
  hold_at(0.5);
  ASSERT_TRUE(run_until([&] { return held(); }, 20s));
  settle();
  ASSERT_GE(received(), 6 * kChunk);
  kill_receiver();

  // The file ends in the middle of chunk 3: it had not been extended yet.
  fs::resize_file(partial_file(a.dir / "downloads"), 3 * kChunk + 100);

  resume_and_finish(a.endpoint());
  EXPECT_EQ(sends()[2], 1);
  EXPECT_EQ(sends()[3], 2);
  EXPECT_EQ(sends()[5], 2);
}

// --- R9 (part): a link that keeps dropping ------------------------------------------------

TEST_F(Interruption, R9_ResumesThroughRepeatedResets) {
  start();
  for (int drop = 1; drop <= 4; ++drop) {
    const std::size_t before = failed(b);
    ASSERT_TRUE(run_until([&] { return received() >= static_cast<std::uint64_t>(drop) * 6 * kChunk; }, 20s))
        << "drop " << drop;
    proxy_->reset();
    ASSERT_TRUE(run_until([&] { return failed(b) > before; })) << "drop " << drop;
    ASSERT_TRUE(b.node->reconnect(a.id(), proxy_->endpoint()));
  }
  ASSERT_TRUE(run_until([&] { return find_event(a, Kind::kCompleted) && find_event(b, Kind::kCompleted); }, 30s));
  EXPECT_EQ(count_events(a, Kind::kOffered), 1u);
  EXPECT_EQ(count_events(a, Kind::kResumed), 4u);
  EXPECT_EQ(read_file(twolink::transfer::path_from_utf8(find_event(a, Kind::kCompleted)->final_path)),
            pattern(kSize));
  EXPECT_LE(sent_again(), 4 * kWindow);
  EXPECT_LE(max_sends(), 5);
}

}  // namespace
