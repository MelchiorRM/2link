// Spec v0.2 §3.3 transfer engine (threat model F3, F5, F7, F9).

#include "twolink/transfer/engine.hpp"

#include <functional>
#include <memory>
#include <optional>
#include <vector>

#include <gtest/gtest.h>

namespace twolink::transfer {
namespace {

using framing::FrameType;
using Kind = TransferEvent::Kind;

std::vector<std::uint8_t> pattern(std::size_t n, std::uint8_t seed = 0) {
  std::vector<std::uint8_t> v(n);
  for (std::size_t k = 0; k < n; ++k) v[k] = static_cast<std::uint8_t>((k + seed) % 251);
  return v;
}

std::vector<Hash> leaves_of(const std::vector<std::uint8_t>& d) {
  std::vector<Hash> l;
  for (std::uint64_t i = 0; i < chunk_count(d.size()); ++i) {
    l.push_back(leaf_hash({d.data() + i * kChunkSize, chunk_length(d.size(), i)}));
  }
  return l;
}

class MemorySource final : public ChunkSource {
 public:
  explicit MemorySource(std::shared_ptr<std::vector<std::uint8_t>> d) : data_(std::move(d)) {}
  FileError read_at(std::uint64_t off, std::span<std::uint8_t> out) override {
    if (off + out.size() > data_->size()) return FileError::kIoError;
    std::copy_n(data_->begin() + static_cast<std::ptrdiff_t>(off), out.size(), out.begin());
    return FileError::kOk;
  }

 private:
  std::shared_ptr<std::vector<std::uint8_t>> data_;
};

struct SinkState {
  std::vector<std::uint8_t> data;
  bool finished = false;
  bool discarded = false;
  std::string local_name;
  bool fail_writes = false;
  bool fail_finish = false;
};

class MemorySink final : public ChunkSink {
 public:
  explicit MemorySink(std::shared_ptr<SinkState> s) : s_(std::move(s)) {}
  FileError write_at(std::uint64_t off, std::span<const std::uint8_t> d) override {
    if (s_->fail_writes) return FileError::kIoError;
    if (s_->data.size() < off + d.size()) s_->data.resize(off + d.size());
    std::copy(d.begin(), d.end(), s_->data.begin() + static_cast<std::ptrdiff_t>(off));
    return FileError::kOk;
  }
  FileError finish(std::string_view name, std::string& path) override {
    if (s_->fail_finish) return FileError::kIoError;
    s_->finished = true;
    s_->local_name = std::string(name);
    path = "/downloads/" + s_->local_name;
    return FileError::kOk;
  }
  void discard() noexcept override {
    s_->discarded = true;
    s_->data.clear();
  }

 private:
  std::shared_ptr<SinkState> s_;
};

// Two engines joined by an in-memory, in-order "connection".
class EnginePair : public ::testing::Test {
 protected:
  EnginePair() { rebuild(); }

  void rebuild() {
    sinks_.clear();
    a_ = std::make_unique<Engine>(config(true));
    b_ = std::make_unique<Engine>(config(false));
  }

  EngineConfig config(bool initiator) {
    EngineConfig c;
    c.bulk_initiator = initiator;
    c.max_file_size = max_size_;
    c.fits_free_space = [this](std::uint64_t) { return fits_; };
    c.open_sink = [this](const Offer&) -> std::unique_ptr<ChunkSink> {
      if (!sink_available_) return nullptr;
      sinks_.push_back(std::make_shared<SinkState>());
      return std::make_unique<MemorySink>(sinks_.back());
    };
    return c;
  }

  std::uint32_t send(Engine& from, const std::vector<std::uint8_t>& data, std::string name = "f.bin") {
    auto shared = std::make_shared<std::vector<std::uint8_t>>(data);
    sources_.push_back(shared);
    Offer o;
    o.id.fill(static_cast<std::uint8_t>(++offers_));
    o.name = std::move(name);
    o.size = data.size();
    auto leaves = leaves_of(data);
    o.root = merkle_root(leaves);
    const auto id = from.offer(o, std::move(leaves), std::make_unique<MemorySource>(shared), now_);
    EXPECT_TRUE(id);
    return id.value_or(0);
  }

  // Moves frames both ways until both are idle. Returns the first error.
  ErrorCode pump(std::size_t max_frames = 1'000'000) {
    for (std::size_t n = 0; n < max_frames; ++n) {
      bool moved = false;
      for (int dir = 0; dir < 2; ++dir) {
        Engine& from = dir == 0 ? *a_ : *b_;
        Engine& to = dir == 0 ? *b_ : *a_;
        auto f = from.next_frame(now_);
        if (!f) continue;
        moved = true;
        if (on_wire_) on_wire_(dir == 0, *f);
        ++frames_[static_cast<std::uint8_t>(f->type)];
        const ErrorCode e = to.on_frame(f->type, f->stream_id, f->payload, now_);
        if (e != ErrorCode::kNoError) return e;
      }
      if (!moved) return ErrorCode::kNoError;
    }
    return ErrorCode::kInternalError;
  }

  // Delivers frames from `from` to `to` only (one direction).
  std::vector<OutFrame> drain(Engine& from) {
    std::vector<OutFrame> out;
    while (auto f = from.next_frame(now_)) out.push_back(std::move(*f));
    return out;
  }

  static std::optional<TransferEvent> event(std::vector<TransferEvent>& evs, Kind k) {
    for (auto& e : evs) {
      if (e.kind == k) return e;
    }
    return std::nullopt;
  }

  std::uint32_t offer_and_accept(const std::vector<std::uint8_t>& data) {
    const auto id = send(*a_, data);
    EXPECT_EQ(pump(), ErrorCode::kNoError);
    EXPECT_TRUE(b_->accept(id, now_));
    return id;
  }

  Clock::time_point now_ = Clock::time_point{} + 1000s;
  std::unique_ptr<Engine> a_;
  std::unique_ptr<Engine> b_;
  std::vector<std::shared_ptr<SinkState>> sinks_;
  std::vector<std::shared_ptr<std::vector<std::uint8_t>>> sources_;
  std::function<void(bool a_to_b, OutFrame&)> on_wire_;
  std::map<std::uint8_t, int> frames_;
  std::uint64_t max_size_ = kMaxFileSize;
  bool fits_ = true;
  bool sink_available_ = true;
  int offers_ = 0;
};

TEST_F(EnginePair, F12_RoundTripSizes) {
  for (const std::size_t size : {std::size_t{0}, std::size_t{1}, std::size_t{kChunkSize},
                                 std::size_t{kChunkSize} + 1, 10 * std::size_t{kChunkSize} + 5}) {
    SCOPED_TRACE(size);
    rebuild();
    const auto data = pattern(size, static_cast<std::uint8_t>(size));
    const auto id = send(*a_, data, "report.pdf");
    ASSERT_EQ(pump(), ErrorCode::kNoError);
    auto bev = b_->take_events();
    const auto offered = event(bev, Kind::kOffered);
    ASSERT_TRUE(offered);
    EXPECT_EQ(offered->name, "report.pdf");
    EXPECT_EQ(offered->size, size);
    ASSERT_TRUE(b_->accept(id, now_));
    ASSERT_EQ(pump(), ErrorCode::kNoError);

    ASSERT_EQ(sinks_.size(), 1u);
    EXPECT_TRUE(sinks_[0]->finished);
    EXPECT_EQ(sinks_[0]->data, data);
    EXPECT_EQ(sinks_[0]->local_name, "report.pdf");
    auto aev = a_->take_events();
    EXPECT_TRUE(event(aev, Kind::kAccepted));
    EXPECT_TRUE(event(aev, Kind::kCompleted));
    bev = b_->take_events();
    const auto done = event(bev, Kind::kCompleted);
    ASSERT_TRUE(done);
    EXPECT_EQ(done->final_path, "/downloads/report.pdf");
    EXPECT_TRUE(a_->transfers().empty());
    EXPECT_TRUE(b_->transfers().empty());
    EXPECT_FALSE(a_->next_deadline());
  }
}

TEST_F(EnginePair, StreamIdsByRole) {
  EXPECT_EQ(send(*a_, pattern(10)), 2u);
  EXPECT_EQ(send(*a_, pattern(10)), 4u);
  EXPECT_EQ(send(*b_, pattern(10)), 3u);
  EXPECT_EQ(send(*b_, pattern(10)), 5u);
  EXPECT_EQ(pump(), ErrorCode::kNoError);
  EXPECT_EQ(a_->transfers().size(), 4u);
}

TEST_F(EnginePair, OfferRejectsInconsistentInputs) {
  Offer o;
  o.name = "x";
  o.size = 5;
  auto src = std::make_unique<MemorySource>(std::make_shared<std::vector<std::uint8_t>>(5));
  EXPECT_FALSE(a_->offer(o, {}, std::move(src), now_));  // leaves missing
  o.name = "../x";
  EXPECT_FALSE(a_->offer(o, leaves_of(pattern(5)), nullptr, now_));
}

TEST_F(EnginePair, F12_BothDirectionsAtOnce) {
  const auto d1 = pattern(3 * kChunkSize + 9, 1);
  const auto d2 = pattern(2 * kChunkSize + 1, 2);
  const auto ab = send(*a_, d1);
  const auto ba = send(*b_, d2);
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  ASSERT_TRUE(b_->accept(ab, now_));
  ASSERT_TRUE(a_->accept(ba, now_));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  ASSERT_EQ(sinks_.size(), 2u);
  EXPECT_EQ(sinks_[0]->data, d1);
  EXPECT_EQ(sinks_[1]->data, d2);
}

TEST_F(EnginePair, TransfersTakeTurns) {
  const auto d = pattern(4 * kChunkSize);
  const auto s1 = send(*a_, d);
  const auto s2 = send(*a_, d);
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  ASSERT_TRUE(b_->accept(s1, now_));
  ASSERT_TRUE(b_->accept(s2, now_));
  std::vector<std::uint32_t> data_streams;
  on_wire_ = [&](bool a_to_b, OutFrame& f) {
    if (a_to_b && f.type == FrameType::kChunkData) data_streams.push_back(f.stream_id);
  };
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  // Interleaved: neither transfer sends all its data before the other starts.
  ASSERT_GT(data_streams.size(), 10u);
  const auto first_s2 = std::find(data_streams.begin(), data_streams.end(), s2);
  const auto last_s1 = std::find(data_streams.rbegin(), data_streams.rend(), s1);
  EXPECT_LT(first_s2 - data_streams.begin(), data_streams.rend() - last_s1 - 1);
}

TEST_F(EnginePair, F7_UserRejects) {
  const auto id = send(*a_, pattern(1000));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  ASSERT_TRUE(b_->reject(id, now_));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  EXPECT_TRUE(sinks_.empty());  // nothing opened, nothing written
  auto aev = a_->take_events();
  const auto failed = event(aev, Kind::kFailed);
  ASSERT_TRUE(failed);
  EXPECT_EQ(failed->reason, TransferReason::kDeclined);
  EXPECT_TRUE(failed->by_peer);
  EXPECT_FALSE(b_->reject(id, now_));
  EXPECT_FALSE(b_->accept(id, now_));
}

TEST_F(EnginePair, F7_FramesBeforeAcceptAreFatal) {
  for (const auto type : {FrameType::kHashList, FrameType::kChunkData, FrameType::kTransferComplete,
                          FrameType::kTransferAccept, FrameType::kChunkAck}) {
    rebuild();
    const auto id = send(*a_, pattern(1000));
    ASSERT_EQ(pump(), ErrorCode::kNoError);
    const Bytes payload = type == FrameType::kHashList ? encode_hash_list(0, leaves_of(pattern(1000)))
                          : type == FrameType::kChunkData ? encode_chunk_data(0, 0, pattern(10))
                          : type == FrameType::kChunkAck  ? encode_chunk_index(0)
                                                          : Bytes{};
    EXPECT_EQ(b_->on_frame(type, id, payload, now_), ErrorCode::kProtocolError)
        << static_cast<int>(type);
    EXPECT_TRUE(sinks_.empty());
  }
  // TRANSFER_CANCEL before acceptance is fine.
  rebuild();
  const auto id = send(*a_, pattern(1000));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  EXPECT_EQ(b_->on_frame(FrameType::kTransferCancel, id, encode_reason(TransferReason::kCancelled), now_),
            ErrorCode::kNoError);
  EXPECT_TRUE(b_->transfers().empty());
}

TEST_F(EnginePair, F4_AutomaticRejections) {
  max_size_ = 1000;
  rebuild();
  send(*a_, pattern(1001));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  auto aev = a_->take_events();
  ASSERT_TRUE(event(aev, Kind::kFailed));
  EXPECT_EQ(event(aev, Kind::kFailed)->reason, TransferReason::kFileTooLarge);
  auto bev = b_->take_events();
  EXPECT_FALSE(event(bev, Kind::kOffered));  // never shown to the user

  max_size_ = kMaxFileSize;
  fits_ = false;
  rebuild();
  send(*a_, pattern(10));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  aev = a_->take_events();
  EXPECT_EQ(event(aev, Kind::kFailed)->reason, TransferReason::kInsufficientSpace);

  fits_ = true;
  sink_available_ = false;
  rebuild();
  const auto id = send(*a_, pattern(10));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  ASSERT_TRUE(b_->accept(id, now_));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  aev = a_->take_events();
  EXPECT_EQ(event(aev, Kind::kFailed)->reason, TransferReason::kIoError);
}

TEST_F(EnginePair, F5_PendingOfferLimit) {
  for (int i = 0; i < 9; ++i) send(*a_, pattern(10));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  auto bev = b_->take_events();
  EXPECT_EQ(std::count_if(bev.begin(), bev.end(), [](auto& e) { return e.kind == Kind::kOffered; }), 8);
  auto aev = a_->take_events();
  ASSERT_TRUE(event(aev, Kind::kFailed));
  EXPECT_EQ(event(aev, Kind::kFailed)->reason, TransferReason::kLimit);
  EXPECT_EQ(event(aev, Kind::kFailed)->stream_id, 18u);
}

TEST_F(EnginePair, F5_FifthAcceptedTransferWaitsForASlot) {
  std::vector<std::uint32_t> ids;
  for (int i = 0; i < 5; ++i) ids.push_back(send(*a_, pattern(2 * kChunkSize, static_cast<std::uint8_t>(i))));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  for (const auto id : ids) ASSERT_TRUE(b_->accept(id, now_));
  // Four ACCEPTs go out; the fifth is held.
  const auto frames = drain(*b_);
  EXPECT_EQ(std::count_if(frames.begin(), frames.end(),
                          [](auto& f) { return f.type == FrameType::kTransferAccept; }),
            4);
  const auto infos = b_->transfers();
  EXPECT_EQ(std::count_if(infos.begin(), infos.end(),
                          [](auto& i) { return i.state == TransferState::kQueued; }),
            1);
  for (const auto& f : frames) ASSERT_EQ(a_->on_frame(f.type, f.stream_id, f.payload, now_), ErrorCode::kNoError);
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  ASSERT_EQ(sinks_.size(), 5u);
  for (const auto& s : sinks_) EXPECT_TRUE(s->finished);
}

TEST_F(EnginePair, F3_CorruptChunkIsRequestedAgain) {
  int corrupted = 0;
  on_wire_ = [&](bool a_to_b, OutFrame& f) {
    if (a_to_b && f.type == FrameType::kChunkData && corrupted == 0) {
      f.payload.back() ^= 0x01;
      ++corrupted;
    }
  };
  const auto data = pattern(3 * kChunkSize);
  offer_and_accept(data);
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  ASSERT_EQ(sinks_.size(), 1u);
  EXPECT_EQ(sinks_[0]->data, data);
  EXPECT_EQ(frames_[static_cast<std::uint8_t>(FrameType::kChunkRequest)], 4);
}

TEST_F(EnginePair, F3_PersistentCorruptionEndsWithHashMismatch) {
  on_wire_ = [&](bool a_to_b, OutFrame& f) {
    if (a_to_b && f.type == FrameType::kChunkData) {
      const auto c = decode_chunk_data(f.payload);
      if (c && c->index == 1) f.payload.back() ^= 0x01;
    }
  };
  offer_and_accept(pattern(3 * kChunkSize));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  auto bev = b_->take_events();
  ASSERT_TRUE(event(bev, Kind::kFailed));
  EXPECT_EQ(event(bev, Kind::kFailed)->reason, TransferReason::kHashMismatch);
  EXPECT_TRUE(sinks_[0]->discarded);
  auto aev = a_->take_events();
  ASSERT_TRUE(event(aev, Kind::kFailed));
  EXPECT_TRUE(event(aev, Kind::kFailed)->by_peer);
}

TEST_F(EnginePair, F3_SubstitutedChunkFromAnotherFile) {
  const auto other = pattern(kChunkSize, 77);
  on_wire_ = [&](bool a_to_b, OutFrame& f) {
    if (!a_to_b || f.type != FrameType::kChunkData) return;
    const auto c = decode_chunk_data(f.payload);
    f.payload = encode_chunk_data(c->index, c->offset, {other.data() + c->offset, c->data.size()});
  };
  offer_and_accept(pattern(kChunkSize));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  auto bev = b_->take_events();
  EXPECT_EQ(event(bev, Kind::kFailed)->reason, TransferReason::kHashMismatch);
  EXPECT_FALSE(sinks_[0]->finished);
}

TEST_F(EnginePair, F3_BadHashListCancelsBeforeAnyRequest) {
  on_wire_ = [&](bool a_to_b, OutFrame& f) {
    if (a_to_b && f.type == FrameType::kHashList) f.payload[10] ^= 0x01;
  };
  offer_and_accept(pattern(3 * kChunkSize));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  EXPECT_EQ(frames_[static_cast<std::uint8_t>(FrameType::kChunkRequest)], 0);
  auto bev = b_->take_events();
  EXPECT_EQ(event(bev, Kind::kFailed)->reason, TransferReason::kHashMismatch);
  EXPECT_TRUE(sinks_[0]->discarded);
}

TEST_F(EnginePair, F3_SourceChangedAfterOffer) {
  const auto data = pattern(3 * kChunkSize);
  offer_and_accept(data);
  (*sources_[0])[kChunkSize + 5] ^= 0xFF;
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  auto aev = a_->take_events();
  ASSERT_TRUE(event(aev, Kind::kFailed));
  EXPECT_EQ(event(aev, Kind::kFailed)->reason, TransferReason::kSourceChanged);
  auto bev = b_->take_events();
  ASSERT_TRUE(event(bev, Kind::kFailed));
  EXPECT_EQ(event(bev, Kind::kFailed)->reason, TransferReason::kSourceChanged);
  EXPECT_TRUE(event(bev, Kind::kFailed)->by_peer);
  EXPECT_TRUE(sinks_[0]->discarded);
}

TEST_F(EnginePair, ReceiverWriteAndFinishErrors) {
  const auto id = send(*a_, pattern(2 * kChunkSize));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  ASSERT_TRUE(b_->accept(id, now_));
  sinks_[0]->fail_writes = true;
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  auto aev = a_->take_events();
  EXPECT_EQ(event(aev, Kind::kFailed)->reason, TransferReason::kIoError);

  rebuild();
  const auto id2 = send(*a_, pattern(10));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  ASSERT_TRUE(b_->accept(id2, now_));
  sinks_[0]->fail_finish = true;
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  aev = a_->take_events();
  EXPECT_EQ(event(aev, Kind::kFailed)->reason, TransferReason::kIoError);
  EXPECT_TRUE(sinks_[0]->discarded);
}

TEST_F(EnginePair, CancelBySenderMidTransfer) {
  const auto id = offer_and_accept(pattern(6 * kChunkSize));
  ASSERT_EQ(pump(20), ErrorCode::kInternalError);  // part-way
  ASSERT_TRUE(a_->cancel(id, now_));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  auto bev = b_->take_events();
  ASSERT_TRUE(event(bev, Kind::kFailed));
  EXPECT_TRUE(event(bev, Kind::kFailed)->by_peer);
  EXPECT_TRUE(sinks_[0]->discarded);
  EXPECT_FALSE(a_->cancel(id, now_));
}

TEST_F(EnginePair, LateFramesAfterLocalCancelAreDiscarded) {
  const auto id = offer_and_accept(pattern(6 * kChunkSize));
  ASSERT_EQ(pump(20), ErrorCode::kInternalError);
  auto in_flight = drain(*a_);  // data the sender already produced
  ASSERT_FALSE(in_flight.empty());
  ASSERT_TRUE(b_->cancel(id, now_));
  for (const auto& f : in_flight) {
    EXPECT_EQ(b_->on_frame(f.type, f.stream_id, f.payload, now_), ErrorCode::kNoError);
  }
  EXPECT_TRUE(sinks_[0]->discarded);
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  auto aev = a_->take_events();
  ASSERT_TRUE(event(aev, Kind::kFailed));
  EXPECT_TRUE(event(aev, Kind::kFailed)->by_peer);
}

TEST_F(EnginePair, AbortAllOnConnectionLoss) {
  offer_and_accept(pattern(4 * kChunkSize));
  ASSERT_EQ(pump(20), ErrorCode::kInternalError);
  b_->abort_all();
  a_->abort_all();
  auto bev = b_->take_events();
  ASSERT_TRUE(event(bev, Kind::kFailed));
  EXPECT_TRUE(event(bev, Kind::kFailed)->connection_lost);
  EXPECT_TRUE(sinks_[0]->discarded);
  EXPECT_FALSE(b_->has_output());
  EXPECT_FALSE(a_->has_output());
}

TEST_F(EnginePair, CancelAllAtExit) {
  send(*a_, pattern(10));
  send(*b_, pattern(10));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  a_->cancel_all(now_);
  EXPECT_TRUE(a_->transfers().empty());
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  EXPECT_TRUE(b_->transfers().empty());
}

TEST_F(EnginePair, ReceiverNeverHasMoreThanEightOutstanding) {
  std::size_t outstanding = 0;
  std::size_t peak = 0;
  on_wire_ = [&](bool a_to_b, OutFrame& f) {
    if (!a_to_b && f.type == FrameType::kChunkRequest) peak = std::max(peak, ++outstanding);
    if (a_to_b && f.type == FrameType::kChunkData) {
      const auto c = decode_chunk_data(f.payload);
      if (c->offset + c->data.size() == chunk_length(20 * kChunkSize, c->index)) --outstanding;
    }
  };
  offer_and_accept(pattern(20 * kChunkSize));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  EXPECT_EQ(peak, kMaxInflightChunks);
  EXPECT_TRUE(sinks_[0]->finished);
}

// --- Fatal frames at the sender (F5) -----------------------------------------

class SenderRules : public EnginePair {
 protected:
  // A transfer of 3 chunks, accepted, hash list sent, no requests yet.
  void SetUp() override {
    id_ = send(*a_, pattern(3 * kChunkSize));
    ASSERT_EQ(pump(), ErrorCode::kNoError);
    for (const auto& f : drain(*a_)) (void)f;
    ASSERT_EQ(a_->on_frame(FrameType::kTransferAccept, id_, {}, now_), ErrorCode::kNoError);
    while (a_->next_frame(now_)) {
    }
  }
  ErrorCode request(std::uint32_t i) {
    return a_->on_frame(FrameType::kChunkRequest, id_, encode_chunk_index(i), now_);
  }
  ErrorCode ack(std::uint32_t i) {
    return a_->on_frame(FrameType::kChunkAck, id_, encode_chunk_index(i), now_);
  }
  void send_all() {
    while (a_->next_frame(now_)) {
    }
  }
  std::uint32_t id_ = 0;
};

TEST_F(SenderRules, F5_OutOfRangeIndex) { EXPECT_EQ(request(3), ErrorCode::kProtocolError); }

TEST_F(SenderRules, F5_DuplicateOutstandingRequest) {
  EXPECT_EQ(request(1), ErrorCode::kNoError);
  EXPECT_EQ(request(1), ErrorCode::kProtocolError);
}

TEST_F(SenderRules, F5_NinthOutstandingRequest) {
  rebuild();
  id_ = send(*a_, pattern(20 * kChunkSize));
  send_all();
  ASSERT_EQ(a_->on_frame(FrameType::kTransferAccept, id_, {}, now_), ErrorCode::kNoError);
  send_all();
  for (std::uint32_t i = 0; i < 8; ++i) ASSERT_EQ(request(i), ErrorCode::kNoError);
  EXPECT_EQ(request(8), ErrorCode::kProtocolError);
  EXPECT_TRUE(a_->failed());
  EXPECT_FALSE(a_->next_frame(now_));
}

TEST_F(SenderRules, F5_RequestForAcknowledgedChunk) {
  ASSERT_EQ(request(0), ErrorCode::kNoError);
  send_all();
  ASSERT_EQ(ack(0), ErrorCode::kNoError);
  EXPECT_EQ(request(0), ErrorCode::kProtocolError);
}

TEST_F(SenderRules, F5_ThirdRepeatRequest) {
  for (int round = 0; round < 3; ++round) {
    ASSERT_EQ(request(0), ErrorCode::kNoError) << round;
    send_all();
  }
  EXPECT_EQ(request(0), ErrorCode::kProtocolError);  // 3rd repeat
}

TEST_F(SenderRules, F5_AckForUnsentChunk) {
  EXPECT_EQ(ack(0), ErrorCode::kProtocolError);
}

TEST_F(SenderRules, F5_AckBeforeTheChunkIsFullySent) {
  ASSERT_EQ(request(0), ErrorCode::kNoError);
  ASSERT_TRUE(a_->next_frame(now_));  // first of four CHUNK_DATA frames
  EXPECT_EQ(ack(0), ErrorCode::kProtocolError);
}

TEST_F(SenderRules, F5_DoubleAck) {
  ASSERT_EQ(request(0), ErrorCode::kNoError);
  send_all();
  ASSERT_EQ(ack(0), ErrorCode::kNoError);
  EXPECT_EQ(ack(0), ErrorCode::kProtocolError);
}

TEST_F(SenderRules, F5_CompleteBeforeEveryAck) {
  EXPECT_EQ(a_->on_frame(FrameType::kTransferComplete, id_, {}, now_), ErrorCode::kProtocolError);
}

TEST_F(SenderRules, F5_RejectAfterAccept) {
  EXPECT_EQ(a_->on_frame(FrameType::kTransferReject, id_, encode_reason(TransferReason::kDeclined), now_),
            ErrorCode::kProtocolError);
}

TEST_F(SenderRules, F5_SenderFrameTypesFromReceiver) {
  EXPECT_EQ(a_->on_frame(FrameType::kChunkData, id_, encode_chunk_data(0, 0, pattern(4)), now_),
            ErrorCode::kProtocolError);
}

TEST_F(SenderRules, F5_MalformedPayloads) {
  EXPECT_EQ(a_->on_frame(FrameType::kChunkRequest, id_, Bytes{0, 0, 1}, now_), ErrorCode::kProtocolError);
}

// --- Fatal frames at the receiver (F5) ---------------------------------------

class ReceiverRules : public EnginePair {
 protected:
  // b receives a 3-chunk transfer, accepted, with the hash list delivered.
  void SetUp() override {
    data_ = pattern(3 * kChunkSize);
    id_ = send(*a_, data_);
    ASSERT_EQ(pump(), ErrorCode::kNoError);
    ASSERT_TRUE(b_->accept(id_, now_));
    for (const auto& f : drain(*b_)) (void)f;  // ACCEPT
    ASSERT_EQ(rx(FrameType::kHashList, encode_hash_list(0, leaves_of(data_))), ErrorCode::kNoError);
    requests_ = drain(*b_);  // three CHUNK_REQUESTs
  }
  ErrorCode rx(FrameType type, const Bytes& payload, std::uint32_t stream = 0) {
    return b_->on_frame(type, stream == 0 ? id_ : stream, payload, now_);
  }
  ErrorCode chunk(std::uint32_t index, std::uint32_t offset, std::size_t n) {
    return rx(FrameType::kChunkData,
              encode_chunk_data(index, offset, {data_.data() + index * kChunkSize + offset, n}));
  }
  std::vector<std::uint8_t> data_;
  std::vector<OutFrame> requests_;
  std::uint32_t id_ = 0;
};

TEST_F(ReceiverRules, RequestsAllChunksInOrder) {
  ASSERT_EQ(requests_.size(), 3u);
  for (std::uint32_t i = 0; i < 3; ++i) {
    EXPECT_EQ(requests_[i].type, FrameType::kChunkRequest);
    EXPECT_EQ(decode_chunk_index(requests_[i].payload), i);
  }
}

TEST_F(ReceiverRules, F5_ChunkNotOldestRequest) { EXPECT_EQ(chunk(1, 0, 100), ErrorCode::kProtocolError); }

TEST_F(ReceiverRules, F5_WrongOffset) {
  ASSERT_EQ(chunk(0, 0, 100), ErrorCode::kNoError);
  EXPECT_EQ(chunk(0, 200, 100), ErrorCode::kProtocolError);
}

TEST_F(ReceiverRules, F5_DataPastTheChunk) {
  for (std::uint32_t k = 0; k < 4; ++k) {  // 4 * 65 511 = 262 044 of 262 144 bytes
    ASSERT_EQ(chunk(0, k * static_cast<std::uint32_t>(kMaxChunkData), kMaxChunkData), ErrorCode::kNoError);
  }
  EXPECT_EQ(rx(FrameType::kChunkData,
               encode_chunk_data(0, 4 * kMaxChunkData, std::vector<std::uint8_t>(101, 0))),
            ErrorCode::kProtocolError);
}

TEST_F(ReceiverRules, F5_UnrequestedChunkData) {
  rebuild();
  data_ = pattern(10);
  id_ = send(*a_, data_);
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  ASSERT_TRUE(b_->accept(id_, now_));
  // Hash list not yet complete: nothing requested.
  EXPECT_EQ(chunk(0, 0, 10), ErrorCode::kProtocolError);
}

TEST_F(ReceiverRules, F5_HashListAfterVerification) {
  EXPECT_EQ(rx(FrameType::kHashList, encode_hash_list(3, leaves_of(data_))), ErrorCode::kProtocolError);
}

TEST_F(ReceiverRules, F5_HashListWrongStartOrTooLong) {
  rebuild();
  data_ = pattern(3 * kChunkSize);
  id_ = send(*a_, data_);
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  ASSERT_TRUE(b_->accept(id_, now_));
  auto l = leaves_of(data_);
  EXPECT_EQ(rx(FrameType::kHashList, encode_hash_list(1, {l.data(), 1})), ErrorCode::kProtocolError);

  rebuild();
  id_ = send(*a_, data_);
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  ASSERT_TRUE(b_->accept(id_, now_));
  l.push_back(l[0]);
  EXPECT_EQ(rx(FrameType::kHashList, encode_hash_list(0, l)), ErrorCode::kProtocolError);
}

TEST_F(ReceiverRules, F5_ReceiverFrameTypesFromSender) {
  for (const auto type : {FrameType::kChunkRequest, FrameType::kChunkAck, FrameType::kTransferComplete,
                          FrameType::kTransferAccept}) {
    rebuild();
    SetUp();
    const Bytes p = (type == FrameType::kChunkRequest || type == FrameType::kChunkAck) ? encode_chunk_index(0) : Bytes{};
    EXPECT_EQ(rx(type, p), ErrorCode::kProtocolError) << static_cast<int>(type);
  }
}

TEST_F(ReceiverRules, F5_StreamRules) {
  const Bytes offer = encode_offer(Offer{TransferId{9}, "x", 1, merkle_root(leaves_of(pattern(1)))});
  // Our own parity (b is not the bulk initiator, so it owns odd IDs).
  EXPECT_EQ(rx(FrameType::kTransferOffer, offer, 3), ErrorCode::kProtocolError);
  rebuild();
  SetUp();
  // Reused / lower peer stream ID.
  EXPECT_EQ(rx(FrameType::kTransferOffer, offer, id_), ErrorCode::kProtocolError);
  rebuild();
  SetUp();
  // A frame on a stream that never existed.
  EXPECT_EQ(rx(FrameType::kTransferCancel, encode_reason(TransferReason::kCancelled), 40),
            ErrorCode::kProtocolError);
  rebuild();
  SetUp();
  // TRANSFER_RESUME is Phase 3.
  EXPECT_EQ(rx(FrameType::kTransferResume, {}), ErrorCode::kProtocolError);
  rebuild();
  SetUp();
  // Non-transfer frame types and streams.
  EXPECT_EQ(rx(FrameType::kMsg, {}), ErrorCode::kProtocolError);
  rebuild();
  SetUp();
  EXPECT_EQ(rx(FrameType::kTransferCancel, encode_reason(TransferReason::kCancelled), 1),
            ErrorCode::kProtocolError);
}

TEST_F(ReceiverRules, F5_DuplicateTransferId) {
  Offer o{};
  o.id.fill(1);  // the id send() gave the first offer
  o.name = "y";
  o.size = 1;
  o.root = merkle_root(leaves_of(pattern(1)));
  EXPECT_EQ(rx(FrameType::kTransferOffer, encode_offer(o), id_ + 2), ErrorCode::kProtocolError);
}

TEST_F(ReceiverRules, F5_MalformedOfferIsFatal) {
  EXPECT_EQ(rx(FrameType::kTransferOffer, Bytes{1, 2, 3}, id_ + 2), ErrorCode::kProtocolError);
}

TEST_F(ReceiverRules, AfterFatalEverythingIsIgnored) {
  ASSERT_EQ(chunk(2, 0, 10), ErrorCode::kProtocolError);
  EXPECT_TRUE(b_->failed());
  EXPECT_EQ(chunk(0, 0, 10), ErrorCode::kProtocolError);
  EXPECT_FALSE(b_->next_frame(now_));
  EXPECT_FALSE(b_->next_deadline());
}

// --- Timeouts (F9) -----------------------------------------------------------

TEST_F(EnginePair, F9_UnansweredOfferIsRejectedAfterFiveMinutes) {
  send(*a_, pattern(10));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  ASSERT_EQ(b_->next_deadline(), now_ + kOfferTimeout);
  now_ += kOfferTimeout - 1s;
  b_->on_tick(now_);
  EXPECT_EQ(b_->transfers().size(), 1u);
  now_ += 1s;
  b_->on_tick(now_);
  EXPECT_TRUE(b_->transfers().empty());
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  auto aev = a_->take_events();
  EXPECT_EQ(event(aev, Kind::kFailed)->reason, TransferReason::kTimeout);
}

TEST_F(EnginePair, F9_SenderGivesUpOnAnOffer) {
  send(*a_, pattern(10));
  drain(*a_);  // the offer is lost
  EXPECT_EQ(a_->next_deadline(), now_ + kOfferTimeout + kSenderOfferGrace);
  now_ += kOfferTimeout + kSenderOfferGrace;
  a_->on_tick(now_);
  auto aev = a_->take_events();
  EXPECT_EQ(event(aev, Kind::kFailed)->reason, TransferReason::kTimeout);
  const auto frames = drain(*a_);
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].type, FrameType::kTransferCancel);
}

TEST_F(EnginePair, F9_StalledReceiverAndSender) {
  offer_and_accept(pattern(4 * kChunkSize));
  ASSERT_EQ(pump(10), ErrorCode::kInternalError);  // part-way, then the link "stalls"
  ASSERT_TRUE(b_->next_deadline());
  now_ += kStallTimeout;
  b_->on_tick(now_);
  a_->on_tick(now_);
  auto bev = b_->take_events();
  ASSERT_TRUE(event(bev, Kind::kFailed));
  EXPECT_EQ(event(bev, Kind::kFailed)->reason, TransferReason::kTimeout);
  EXPECT_TRUE(sinks_[0]->discarded);
}

TEST_F(EnginePair, F9_QueuedTransferHasNoStallTimer) {
  std::vector<std::uint32_t> ids;
  for (int i = 0; i < 5; ++i) ids.push_back(send(*a_, pattern(10)));
  ASSERT_EQ(pump(), ErrorCode::kNoError);
  // Make four active transfers stall in kHashes by not delivering their lists.
  for (const auto id : ids) ASSERT_TRUE(b_->accept(id, now_));
  now_ += kStallTimeout;
  b_->on_tick(now_);
  // The four active ones time out; the queued one then becomes active.
  const auto infos = b_->transfers();
  ASSERT_EQ(infos.size(), 1u);
  EXPECT_EQ(infos[0].state, TransferState::kHashes);
}

}  // namespace
}  // namespace twolink::transfer
