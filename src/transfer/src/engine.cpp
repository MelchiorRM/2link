#include "twolink/transfer/engine.hpp"

#include <algorithm>
#include <utility>

#include "twolink/transfer/names.hpp"

namespace twolink::transfer {

using framing::FrameType;

namespace {

// Per-chunk state. Sender: kNone -> kQueued (requested, waiting or being sent)
// -> kSent -> kAcked, or kSent -> kQueued again on a repeat request.
// Receiver: kNone (missing) -> kQueued (requested) -> kHave, or back to kNone
// when the chunk fails verification.
enum ChunkState : std::uint8_t { kNone = 0, kQueued = 1, kSent = 2, kAcked = 3, kHave = 3 };

constexpr std::uint64_t kMaxChunkCount = std::uint64_t{1} << 32;  // index is a u32

class FileSource final : public ChunkSource {
 public:
  explicit FileSource(SourceFile f) : file_(std::move(f)) {}
  FileError read_at(std::uint64_t offset, std::span<std::uint8_t> out) override {
    return file_.read_at(offset, out);
  }

 private:
  SourceFile file_;
};

class FileSink final : public ChunkSink {
 public:
  explicit FileSink(IncomingFile f) : file_(std::move(f)) {}
  FileError write_at(std::uint64_t offset, std::span<const std::uint8_t> data) override {
    return file_.write_at(offset, data);
  }
  FileError finish(std::string_view local_name, std::string& final_path_utf8) override {
    std::filesystem::path p;
    const FileError e = file_.finish(local_name, p);
    if (e == FileError::kOk) final_path_utf8 = path_to_utf8(p);
    return e;
  }
  void discard() noexcept override { file_.discard(); }
  std::optional<std::vector<bool>> present(std::span<const Hash> leaves, std::uint64_t size,
                                           std::uint32_t first, std::uint32_t count) override {
    FileError e{};
    auto bits = present_chunks(file_, leaves, size, first, count, e);
    if (e != FileError::kOk) return std::nullopt;
    return bits;
  }
  void keep() noexcept override { file_.release(); }

 private:
  IncomingFile file_;
};

}  // namespace

std::unique_ptr<ChunkSource> make_source(SourceFile file) {
  return std::make_unique<FileSource>(std::move(file));
}

std::unique_ptr<ChunkSink> make_sink(IncomingFile file) {
  return std::make_unique<FileSink>(std::move(file));
}

struct Engine::Transfer {
  std::uint32_t stream = 0;
  Direction dir = Direction::kSend;
  TransferState state = TransferState::kOffered;
  Offer offer;
  std::uint64_t count = 0;  // chunks
  std::vector<Hash> leaves;
  std::vector<std::uint8_t> chunks;   // ChunkState per chunk
  std::vector<std::uint8_t> retries;  // repeat requests per chunk
  std::uint64_t bytes_done = 0;
  std::uint64_t done_chunks = 0;  // acknowledged (sender) or verified (receiver)
  Clock::time_point started{};
  Clock::time_point last_activity{};
  std::vector<std::uint8_t> buf;  // the chunk being sent or received
  // Resume (§3.3.7). Sender: a repeated offer. Receiver: resumed from a record.
  bool repeat = false;
  std::uint64_t resume_covered = 0;  // chunks covered by TRANSFER_RESUME so far

  // Sender.
  std::unique_ptr<ChunkSource> source;
  std::uint64_t hashes_sent = 0;
  std::deque<std::uint32_t> requests;
  std::optional<std::uint32_t> current;
  std::uint32_t sent_off = 0;
  bool requested = false;  // a CHUNK_REQUEST has arrived

  // Receiver.
  std::unique_ptr<ChunkSink> sink;
  std::deque<std::uint32_t> outstanding;
  std::deque<std::uint32_t> retry_queue;
  std::uint64_t next_new = 0;
  std::uint32_t recv_off = 0;
  LeafHasher hasher;
  bool checking = false;          // hashing the partial file, sending TRANSFER_RESUME
  std::uint64_t check_next = 0;   // next chunk to check
  std::vector<bool> resume_bits;  // checked chunks of the current TRANSFER_RESUME
};

TransferEvent Engine::event_for(const Transfer& t, TransferEvent::Kind kind) {
  TransferEvent ev;
  ev.kind = kind;
  ev.stream_id = t.stream;
  ev.direction = t.dir;
  ev.id = t.offer.id;
  ev.name = t.offer.name;
  ev.size = t.offer.size;
  ev.root = t.offer.root;
  ev.resumed = t.repeat;
  return ev;
}

bool Engine::resumable(const Transfer& t) const noexcept {
  if (!config_.resume) return false;
  // Accepted and not ended (§3.3.7). A receiver's queued transfer was
  // accepted by the user; a sender's kOffered was not answered yet.
  return t.state != TransferState::kOffered;
}

Engine::Engine(EngineConfig config)
    : config_(std::move(config)), next_own_stream_(config_.bulk_initiator ? 2u : 3u) {}

Engine::Engine(Engine&&) noexcept = default;
Engine& Engine::operator=(Engine&&) noexcept = default;

Engine::~Engine() {
  for (auto& [id, t] : transfers_) {
    if (t->sink) t->sink->discard();
  }
}

Engine::Transfer* Engine::find(std::uint32_t stream_id) {
  const auto it = transfers_.find(stream_id);
  return it == transfers_.end() ? nullptr : it->second.get();
}

void Engine::queue(FrameType type, std::uint32_t stream_id, Bytes payload) {
  control_.push_back(OutFrame{type, stream_id, std::move(payload)});
}

ErrorCode Engine::fatal() {
  failed_ = true;
  control_.clear();
  return ErrorCode::kProtocolError;
}

std::size_t Engine::active_incoming() const {
  return static_cast<std::size_t>(std::count_if(transfers_.begin(), transfers_.end(), [](const auto& e) {
    const Transfer& t = *e.second;
    return t.dir == Direction::kReceive &&
           (t.state == TransferState::kHashes || t.state == TransferState::kChunks);
  }));
}

void Engine::end(std::uint32_t stream_id, std::optional<OutFrame> frame, TransferEvent event) {
  if (frame) control_.push_back(std::move(*frame));
  events_.push_back(std::move(event));
  transfers_.erase(stream_id);
  activate_queued(now_);
}

void Engine::fail(Transfer& t, TransferReason reason, bool send_cancel, bool by_peer) {
  if (t.sink) t.sink->discard();
  TransferEvent ev = event_for(t, TransferEvent::Kind::kFailed);
  ev.reason = reason;
  ev.by_peer = by_peer;
  std::optional<OutFrame> frame;
  if (send_cancel) frame = OutFrame{FrameType::kTransferCancel, t.stream, encode_reason(reason)};
  end(t.stream, std::move(frame), std::move(ev));
}

// --- Sender ------------------------------------------------------------------

std::optional<std::uint32_t> Engine::offer(const Offer& offer, std::vector<Hash> leaves,
                                           std::unique_ptr<ChunkSource> source,
                                           Clock::time_point now, bool repeat) {
  now_ = now;
  const std::uint64_t count = chunk_count(offer.size);
  if (failed_ || !source || !is_valid_file_name(offer.name) || count > kMaxChunkCount ||
      leaves.size() != count || merkle_root(leaves) != offer.root ||
      next_own_stream_ > UINT32_MAX - 2) {
    return std::nullopt;
  }
  auto t = std::make_unique<Transfer>();
  t->stream = next_own_stream_;
  t->dir = Direction::kSend;
  t->offer = offer;
  t->count = count;
  t->leaves = std::move(leaves);
  t->chunks.assign(static_cast<std::size_t>(count), kNone);
  t->retries.assign(static_cast<std::size_t>(count), 0);
  t->started = t->last_activity = now;
  t->source = std::move(source);
  t->repeat = repeat && config_.resume;  // §3.3.7 needs both feature bits
  last_own_stream_ = next_own_stream_;
  next_own_stream_ += 2;
  queue(FrameType::kTransferOffer, t->stream, encode_offer(offer));
  const std::uint32_t id = t->stream;
  transfers_.emplace(id, std::move(t));
  return id;
}

ErrorCode Engine::on_sender_frame(Transfer& t, FrameType type, std::span<const std::uint8_t> payload,
                                  Clock::time_point now) {
  const bool serving = t.state == TransferState::kHashes || t.state == TransferState::kChunks;
  switch (type) {
    case FrameType::kTransferAccept: {
      if (t.state != TransferState::kOffered || !decode_empty(payload)) return fatal();
      t.state = t.count == 0 ? TransferState::kFinishing : TransferState::kHashes;
      t.last_activity = now;
      TransferEvent ev = event_for(t, TransferEvent::Kind::kAccepted);
      events_.push_back(std::move(ev));
      return ErrorCode::kNoError;
    }
    case FrameType::kTransferReject: {
      const auto reason = decode_reason(payload);
      if (t.state != TransferState::kOffered || !reason) return fatal();
      fail(t, is_reject_reason(*reason) ? *reason : TransferReason::kCancelled, false, true);
      return ErrorCode::kNoError;
    }
    case FrameType::kChunkRequest: {
      const auto index = decode_chunk_index(payload);
      if (!serving || !index || *index >= t.count) return fatal();
      // §3.3.7: after a TRANSFER_RESUME, every chunk is covered before a request.
      if (t.resume_covered != 0 && t.resume_covered != t.count) return fatal();
      t.requested = true;
      std::uint8_t& state = t.chunks[*index];
      if (state == kQueued || state == kAcked) return fatal();
      if (t.requests.size() + (t.current ? 1 : 0) >= kMaxInflightChunks) return fatal();
      if (state == kSent && ++t.retries[*index] > kChunkRetryLimit) return fatal();
      state = kQueued;
      t.requests.push_back(*index);
      return ErrorCode::kNoError;
    }
    case FrameType::kChunkAck: {
      const auto index = decode_chunk_index(payload);
      if (!serving || !index || *index >= t.count || t.chunks[*index] != kSent) return fatal();
      t.chunks[*index] = kAcked;
      t.bytes_done += chunk_length(t.offer.size, *index);
      if (++t.done_chunks == t.count) t.state = TransferState::kFinishing;
      return ErrorCode::kNoError;
    }
    case FrameType::kTransferCancel: {
      const auto reason = decode_reason(payload);
      if (!reason) return fatal();
      fail(t, *reason, false, true);
      return ErrorCode::kNoError;
    }
    case FrameType::kTransferResume: return on_resume(t, payload);
    case FrameType::kTransferComplete: {
      // §3.3.7: a repeated offer of a file the receiver already finished.
      const bool already_done = t.repeat && t.state == TransferState::kOffered;
      if ((t.state != TransferState::kFinishing && !already_done) || !decode_empty(payload)) {
        return fatal();
      }
      TransferEvent ev = event_for(t, TransferEvent::Kind::kCompleted);
      end(t.stream, std::nullopt, std::move(ev));
      return ErrorCode::kNoError;
    }
    default: return fatal();  // a receiver's frame type from the sender's peer
  }
}

ErrorCode Engine::on_resume(Transfer& t, std::span<const std::uint8_t> payload) {
  // §3.3.7: only for a repeated offer, after the whole hash list, before any
  // CHUNK_REQUEST, in order, from a peer that announced TRANSFER_RESUME.
  const auto r = decode_resume(payload);
  if (!config_.resume || !t.repeat || t.state != TransferState::kChunks || t.requested || !r ||
      r->first_index != t.resume_covered || !resume_bitmap_fits(*r, t.count)) {
    return fatal();
  }
  const std::uint32_t n = resume_span(t.count, r->first_index);
  for (std::uint32_t i = 0; i < n; ++i) {
    if (!r->present(i)) continue;
    const std::uint32_t index = r->first_index + i;
    t.chunks[index] = kAcked;
    t.bytes_done += chunk_length(t.offer.size, index);
    ++t.done_chunks;
  }
  t.resume_covered += n;
  if (t.done_chunks == t.count) t.state = TransferState::kFinishing;
  return ErrorCode::kNoError;
}

std::optional<OutFrame> Engine::data_frame(Transfer& t, Clock::time_point now) {
  if (t.dir == Direction::kReceive) return t.checking ? check_partial(t) : std::nullopt;
  if (t.state == TransferState::kHashes) {
    const auto n = static_cast<std::size_t>(
        std::min<std::uint64_t>(kMaxHashesPerFrame, t.count - t.hashes_sent));
    const auto first = static_cast<std::uint32_t>(t.hashes_sent);
    OutFrame f{FrameType::kHashList, t.stream,
               encode_hash_list(first, {t.leaves.data() + t.hashes_sent, n})};
    t.hashes_sent += n;
    if (t.hashes_sent == t.count) t.state = TransferState::kChunks;
    t.last_activity = now;
    return f;
  }
  if (t.state != TransferState::kChunks) return std::nullopt;
  if (!t.current) {
    if (t.requests.empty()) return std::nullopt;
    const std::uint32_t index = t.requests.front();
    t.requests.pop_front();
    const std::uint32_t len = chunk_length(t.offer.size, index);
    t.buf.resize(kChunkSize);
    const std::span<std::uint8_t> chunk(t.buf.data(), len);
    if (t.source->read_at(std::uint64_t{index} * kChunkSize, chunk) != FileError::kOk) {
      fail(t, TransferReason::kIoError, true, false);
      return std::nullopt;
    }
    if (leaf_hash(chunk) != t.leaves[index]) {  // §3.3.4: changed since the offer
      fail(t, TransferReason::kSourceChanged, true, false);
      return std::nullopt;
    }
    t.current = index;
    t.sent_off = 0;
  }
  const std::uint32_t index = *t.current;
  const std::uint32_t len = chunk_length(t.offer.size, index);
  const auto n = static_cast<std::uint32_t>(std::min<std::size_t>(kMaxChunkData, len - t.sent_off));
  OutFrame f{FrameType::kChunkData, t.stream,
             encode_chunk_data(index, t.sent_off, {t.buf.data() + t.sent_off, n})};
  t.sent_off += n;
  if (t.sent_off == len) {
    t.chunks[index] = kSent;
    t.current.reset();
  }
  t.last_activity = now;
  return f;
}

// --- Receiver ----------------------------------------------------------------

ErrorCode Engine::on_offer(std::uint32_t stream_id, std::span<const std::uint8_t> payload,
                           Clock::time_point now) {
  if (stream_id <= last_peer_stream_) return fatal();  // reused or decreasing ID
  last_peer_stream_ = stream_id;
  auto offer = decode_offer(payload);
  if (!offer) return fatal();
  std::size_t pending = 0;
  for (const auto& [id, t] : transfers_) {
    if (t->dir != Direction::kReceive) continue;
    if (t->offer.id == offer->id) return fatal();  // §3.3.2 step 1
    if (t->state == TransferState::kOffered) ++pending;
  }
  if (config_.resume && config_.find_record) {
    if (auto record = config_.find_record(offer->id)) {
      return on_repeated_offer(stream_id, std::move(*offer), *record, now);
    }
  }

  std::optional<TransferReason> refuse;
  if (pending >= kMaxPendingOffers) {
    refuse = TransferReason::kLimit;
  } else if (offer->size > config_.max_file_size || chunk_count(offer->size) > kMaxChunkCount) {
    refuse = TransferReason::kFileTooLarge;
  } else if (config_.fits_free_space && !config_.fits_free_space(offer->size)) {
    refuse = TransferReason::kInsufficientSpace;
  }
  TransferEvent ev;
  ev.stream_id = stream_id;
  ev.direction = Direction::kReceive;
  ev.id = offer->id;
  ev.name = offer->name;
  ev.size = offer->size;
  ev.root = offer->root;
  if (refuse) {
    queue(FrameType::kTransferReject, stream_id, encode_reason(*refuse));
    ev.kind = TransferEvent::Kind::kFailed;
    ev.reason = *refuse;
    events_.push_back(std::move(ev));
    return ErrorCode::kNoError;
  }

  auto t = std::make_unique<Transfer>();
  t->stream = stream_id;
  t->dir = Direction::kReceive;
  t->count = chunk_count(offer->size);
  t->offer = std::move(*offer);
  t->started = t->last_activity = now;
  transfers_.emplace(stream_id, std::move(t));
  ev.kind = TransferEvent::Kind::kOffered;
  events_.push_back(std::move(ev));
  return ErrorCode::kNoError;
}

bool Engine::accept(std::uint32_t stream_id, Clock::time_point now) {
  now_ = now;
  Transfer* t = find(stream_id);
  if (failed_ || t == nullptr || t->dir != Direction::kReceive || t->state != TransferState::kOffered) {
    return false;
  }
  t->state = TransferState::kQueued;
  activate_queued(now);
  return true;
}

bool Engine::reject(std::uint32_t stream_id, Clock::time_point now) {
  now_ = now;
  Transfer* t = find(stream_id);
  if (failed_ || t == nullptr || t->dir != Direction::kReceive ||
      (t->state != TransferState::kOffered && t->state != TransferState::kQueued)) {
    return false;
  }
  TransferEvent ev = event_for(*t, TransferEvent::Kind::kFailed);
  ev.reason = TransferReason::kDeclined;
  end(stream_id, OutFrame{FrameType::kTransferReject, stream_id, encode_reason(TransferReason::kDeclined)},
      std::move(ev));
  return true;
}

void Engine::activate_queued(Clock::time_point now) {
  if (activating_ || failed_) return;
  activating_ = true;
  while (active_incoming() < kMaxActiveIncoming) {
    const auto it = std::find_if(transfers_.begin(), transfers_.end(), [](const auto& e) {
      return e.second->dir == Direction::kReceive && e.second->state == TransferState::kQueued;
    });
    if (it == transfers_.end()) break;
    activate(*it->second, now);
  }
  activating_ = false;
}

void Engine::activate(Transfer& t, Clock::time_point now) {
  const auto& open = t.repeat && config_.reopen_sink ? config_.reopen_sink : config_.open_sink;
  t.sink = open ? open(t.offer) : nullptr;
  if (!t.sink) {
    TransferEvent ev = event_for(t, TransferEvent::Kind::kFailed);
    ev.reason = TransferReason::kIoError;
    end(t.stream, OutFrame{FrameType::kTransferReject, t.stream, encode_reason(TransferReason::kIoError)},
        std::move(ev));
    return;
  }
  queue(FrameType::kTransferAccept, t.stream);
  t.last_activity = now;
  t.chunks.assign(static_cast<std::size_t>(t.count), kNone);
  t.retries.assign(static_cast<std::size_t>(t.count), 0);
  if (t.count == 0) {
    // Empty file: the (empty) hash list is complete at acceptance (§3.3.3).
    if (merkle_root({}) != t.offer.root) {
      fail(t, TransferReason::kHashMismatch, true, false);
      return;
    }
    t.state = TransferState::kChunks;
    finish_incoming(t);
    return;
  }
  t.state = TransferState::kHashes;
  t.leaves.reserve(static_cast<std::size_t>(t.count));
}

ErrorCode Engine::on_receiver_frame(Transfer& t, FrameType type, std::span<const std::uint8_t> payload,
                                    Clock::time_point now) {
  if (type == FrameType::kTransferCancel) {
    const auto reason = decode_reason(payload);
    if (!reason) return fatal();
    fail(t, *reason, false, true);
    return ErrorCode::kNoError;
  }
  // §3.3: before our ACCEPT only TRANSFER_CANCEL is allowed.
  if (t.state == TransferState::kOffered || t.state == TransferState::kQueued) return fatal();
  switch (type) {
    case FrameType::kHashList: return on_hash_list(t, payload, now);
    case FrameType::kChunkData: return on_chunk_data(t, payload, now);
    default: return fatal();  // a sender's frame type from the receiver's peer
  }
}

ErrorCode Engine::on_hash_list(Transfer& t, std::span<const std::uint8_t> payload, Clock::time_point) {
  const auto list = decode_hash_list(payload);
  if (t.state != TransferState::kHashes || !list || list->first_index != t.leaves.size() ||
      list->count() > t.count - t.leaves.size()) {
    return fatal();
  }
  for (std::size_t i = 0; i < list->count(); ++i) t.leaves.push_back(list->at(i));
  if (t.leaves.size() < t.count) return ErrorCode::kNoError;
  if (merkle_root(t.leaves) != t.offer.root) {
    fail(t, TransferReason::kHashMismatch, true, false);
    return ErrorCode::kNoError;
  }
  t.state = TransferState::kChunks;
  if (t.repeat) {
    t.checking = true;  // §3.3.7: find what the partial file already holds first
    return ErrorCode::kNoError;
  }
  request_chunks(t);
  return ErrorCode::kNoError;
}

ErrorCode Engine::on_repeated_offer(std::uint32_t stream_id, Offer offer,
                                    const ResumeRecord& record, Clock::time_point now) {
  // §3.3.7: the user's consent covers exactly the file that was first offered.
  if (offer.name != record.offer.name || offer.size != record.offer.size ||
      offer.root != record.offer.root) {
    return fatal();
  }
  auto t = std::make_unique<Transfer>();
  t->stream = stream_id;
  t->dir = Direction::kReceive;
  t->count = chunk_count(offer.size);
  t->offer = std::move(offer);
  t->started = t->last_activity = now;
  t->repeat = true;
  if (record.completed) {  // the sender missed our TRANSFER_COMPLETE
    queue(FrameType::kTransferComplete, stream_id);
    events_.push_back(event_for(*t, TransferEvent::Kind::kCompleted));
    return ErrorCode::kNoError;
  }
  // §3.3.2 step 4, for the bytes still to be written.
  const std::uint64_t left = t->offer.size - std::min(record.partial_bytes, t->offer.size);
  if (config_.fits_free_space && !config_.fits_free_space(left)) {
    queue(FrameType::kTransferReject, stream_id, encode_reason(TransferReason::kInsufficientSpace));
    TransferEvent ev = event_for(*t, TransferEvent::Kind::kFailed);
    ev.reason = TransferReason::kInsufficientSpace;
    events_.push_back(std::move(ev));
    return ErrorCode::kNoError;
  }
  t->state = TransferState::kQueued;  // accepted before; the user is not asked again
  events_.push_back(event_for(*t, TransferEvent::Kind::kResumed));
  transfers_.emplace(stream_id, std::move(t));
  activate_queued(now);
  return ErrorCode::kNoError;
}

std::optional<OutFrame> Engine::check_partial(Transfer& t) {
  const auto span_first = static_cast<std::uint32_t>(t.resume_covered);
  const std::uint32_t n = resume_span(t.count, span_first);
  const auto batch = static_cast<std::uint32_t>(
      std::min<std::uint64_t>(kResumeCheckBatch, span_first + n - t.check_next));
  const auto first = static_cast<std::uint32_t>(t.check_next);
  const auto bits = t.sink->present(t.leaves, t.offer.size, first, batch);
  if (!bits || bits->size() != batch) {
    fail(t, TransferReason::kIoError, true, false);
    return std::nullopt;
  }
  for (std::uint32_t k = 0; k < batch; ++k) {
    const bool have = (*bits)[k];
    t.resume_bits.push_back(have);
    if (!have) continue;
    t.chunks[first + k] = kHave;
    t.bytes_done += chunk_length(t.offer.size, first + k);
    ++t.done_chunks;
  }
  t.check_next += batch;
  if (t.check_next < std::uint64_t{span_first} + n) return std::nullopt;  // more to check first

  OutFrame f{FrameType::kTransferResume, t.stream, encode_resume(span_first, t.resume_bits)};
  t.resume_bits.clear();
  t.resume_covered = t.check_next;
  t.last_activity = now_;
  if (t.check_next == t.count) {
    t.checking = false;
    if (t.done_chunks == t.count) {
      finish_incoming(t);  // queues TRANSFER_COMPLETE after this frame; ends t
    } else {
      request_chunks(t);
    }
  }
  return f;
}

void Engine::request_chunks(Transfer& t) {
  while (t.outstanding.size() < kMaxInflightChunks) {
    std::uint32_t index = 0;
    if (!t.retry_queue.empty()) {
      index = t.retry_queue.front();
      t.retry_queue.pop_front();
    } else if (t.next_new < t.count) {
      index = static_cast<std::uint32_t>(t.next_new++);
      if (t.chunks[index] == kHave) continue;  // found in the partial file (§3.3.7)
    } else {
      break;
    }
    t.chunks[index] = kQueued;
    t.outstanding.push_back(index);
    queue(FrameType::kChunkRequest, t.stream, encode_chunk_index(index));
  }
}

ErrorCode Engine::on_chunk_data(Transfer& t, std::span<const std::uint8_t> payload, Clock::time_point) {
  const auto data = decode_chunk_data(payload);
  if (t.state != TransferState::kChunks || !data || t.outstanding.empty() ||
      data->index != t.outstanding.front() || data->offset != t.recv_off) {
    return fatal();  // unrequested, out of order or misplaced data (§3.3.4)
  }
  const std::uint32_t index = data->index;
  const std::uint32_t len = chunk_length(t.offer.size, index);
  if (data->data.size() > len - t.recv_off) return fatal();
  t.buf.resize(kChunkSize);
  std::copy(data->data.begin(), data->data.end(), t.buf.begin() + t.recv_off);
  t.hasher.update(data->data);
  t.recv_off += static_cast<std::uint32_t>(data->data.size());
  if (t.recv_off < len) return ErrorCode::kNoError;

  t.outstanding.pop_front();
  t.recv_off = 0;
  if (t.hasher.finish() != t.leaves[index]) {
    if (++t.retries[index] > kChunkRetryLimit) {
      fail(t, TransferReason::kHashMismatch, true, false);
      return ErrorCode::kNoError;
    }
    t.chunks[index] = kNone;
    t.retry_queue.push_back(index);
    request_chunks(t);
    return ErrorCode::kNoError;
  }
  if (t.sink->write_at(std::uint64_t{index} * kChunkSize, {t.buf.data(), len}) != FileError::kOk) {
    fail(t, TransferReason::kIoError, true, false);
    return ErrorCode::kNoError;
  }
  t.chunks[index] = kHave;
  t.bytes_done += len;
  queue(FrameType::kChunkAck, t.stream, encode_chunk_index(index));
  if (++t.done_chunks == t.count) {
    finish_incoming(t);
  } else {
    request_chunks(t);
  }
  return ErrorCode::kNoError;
}

void Engine::finish_incoming(Transfer& t) {
  std::string final_path;
  if (t.sink->finish(local_file_name(t.offer.name), final_path) != FileError::kOk) {
    fail(t, TransferReason::kIoError, true, false);
    return;
  }
  t.sink.reset();  // the file is no longer ours to discard
  TransferEvent ev = event_for(t, TransferEvent::Kind::kCompleted);
  ev.final_path = std::move(final_path);
  end(t.stream, OutFrame{FrameType::kTransferComplete, t.stream, {}}, std::move(ev));
}

// --- Both --------------------------------------------------------------------

bool Engine::cancel(std::uint32_t stream_id, Clock::time_point now) {
  now_ = now;
  Transfer* t = find(stream_id);
  if (failed_ || t == nullptr) return false;
  fail(*t, TransferReason::kCancelled, true, false);
  return true;
}

void Engine::cancel_all(Clock::time_point now) {
  now_ = now;
  if (failed_) return;
  activating_ = true;  // do not start queued transfers while tearing down
  std::vector<std::uint32_t> ids;
  for (const auto& [id, t] : transfers_) ids.push_back(id);
  for (const auto id : ids) {
    if (Transfer* t = find(id)) fail(*t, TransferReason::kCancelled, true, false);
  }
  activating_ = false;
}

void Engine::abort_all() {
  for (auto& [id, t] : transfers_) {
    const bool keep = resumable(*t);
    if (t->sink) {
      if (keep) {
        t->sink->keep();
      } else {
        t->sink->discard();
      }
    }
    TransferEvent ev = event_for(*t, TransferEvent::Kind::kFailed);
    ev.connection_lost = true;
    ev.resumable = keep;
    events_.push_back(std::move(ev));
  }
  transfers_.clear();
  control_.clear();
}

ErrorCode Engine::on_frame(FrameType type, std::uint32_t stream_id,
                           std::span<const std::uint8_t> payload, Clock::time_point now) {
  now_ = now;
  if (failed_) return ErrorCode::kProtocolError;
  const auto raw = static_cast<std::uint8_t>(type);
  if (stream_id < framing::kFirstTransferStream || raw < 0x20 || raw > 0x29) return fatal();
  const bool own = ((stream_id % 2) == 0) == config_.bulk_initiator;
  if (type == FrameType::kTransferOffer) {
    if (own) return fatal();
    return on_offer(stream_id, payload, now);
  }
  Transfer* t = find(stream_id);
  if (t == nullptr) {
    // Ended locally while this frame was in flight: discard (§3.3.5).
    const bool existed = own ? stream_id <= last_own_stream_ : stream_id <= last_peer_stream_;
    return existed ? ErrorCode::kNoError : fatal();
  }
  t->last_activity = now;
  return t->dir == Direction::kSend ? on_sender_frame(*t, type, payload, now)
                                    : on_receiver_frame(*t, type, payload, now);
}

bool Engine::has_work(const Transfer& t) {
  if (t.dir == Direction::kReceive) return t.checking;
  if (t.state == TransferState::kHashes) return true;
  return t.state == TransferState::kChunks && (t.current || !t.requests.empty());
}

std::optional<OutFrame> Engine::next_frame(Clock::time_point now) {
  now_ = now;
  if (failed_) return std::nullopt;
  if (!control_.empty()) {
    OutFrame f = std::move(control_.front());
    control_.pop_front();
    return f;
  }
  // Transfers take turns, starting after the one that sent last.
  std::vector<std::uint32_t> order;
  for (auto it = transfers_.upper_bound(round_robin_); it != transfers_.end(); ++it) order.push_back(it->first);
  for (auto it = transfers_.begin(); it != transfers_.end() && it->first <= round_robin_; ++it) {
    order.push_back(it->first);
  }
  for (const auto id : order) {
    Transfer* t = find(id);
    if (t == nullptr || !has_work(*t)) continue;
    if (auto f = data_frame(*t, now)) {
      round_robin_ = id;
      return f;
    }
    if (!control_.empty()) {  // the transfer failed and queued a CANCEL
      OutFrame f = std::move(control_.front());
      control_.pop_front();
      return f;
    }
  }
  return std::nullopt;
}

bool Engine::has_output() const noexcept {
  if (failed_) return false;
  if (!control_.empty()) return true;
  return std::any_of(transfers_.begin(), transfers_.end(),
                     [](const auto& e) { return has_work(*e.second); });
}

std::optional<Clock::time_point> Engine::deadline(const Transfer& t) {
  if (t.dir == Direction::kReceive) {
    switch (t.state) {
      case TransferState::kOffered: return t.started + kOfferTimeout;
      case TransferState::kHashes: return t.last_activity + kStallTimeout;
      case TransferState::kChunks:
        if (t.checking) return std::nullopt;  // we owe the peer TRANSFER_RESUME
        return t.last_activity + kStallTimeout;
      default: return std::nullopt;  // kQueued waits for a slot, not for the peer
    }
  }
  switch (t.state) {
    case TransferState::kOffered:
      // §3.3.7: a repeated offer may wait for a slot; the receiver times it out.
      if (t.repeat) return std::nullopt;
      return t.started + kOfferTimeout + kSenderOfferGrace;
    case TransferState::kFinishing: return t.last_activity + kStallTimeout;
    case TransferState::kHashes:
    case TransferState::kChunks:
      if (has_work(t)) return std::nullopt;  // we owe the peer data
      return t.last_activity + kStallTimeout;
    default: return std::nullopt;
  }
}

void Engine::on_deadline(Transfer& t) {
  if (t.dir == Direction::kReceive && t.state == TransferState::kOffered) {
    TransferEvent ev = event_for(t, TransferEvent::Kind::kFailed);
    ev.reason = TransferReason::kTimeout;
    end(t.stream, OutFrame{FrameType::kTransferReject, t.stream, encode_reason(TransferReason::kTimeout)},
        std::move(ev));
    return;
  }
  fail(t, TransferReason::kTimeout, true, false);
}

void Engine::on_tick(Clock::time_point now) {
  now_ = now;
  if (failed_) return;
  std::vector<std::uint32_t> due;
  for (const auto& [id, t] : transfers_) {
    const auto d = deadline(*t);
    if (d && *d <= now) due.push_back(id);
  }
  for (const auto id : due) {
    if (Transfer* t = find(id)) {
      const auto d = deadline(*t);
      if (d && *d <= now) on_deadline(*t);
    }
  }
}

std::optional<Clock::time_point> Engine::next_deadline() const {
  std::optional<Clock::time_point> earliest;
  if (failed_) return earliest;
  for (const auto& [id, t] : transfers_) {
    const auto d = deadline(*t);
    if (d && (!earliest || *d < *earliest)) earliest = d;
  }
  return earliest;
}

std::vector<TransferEvent> Engine::take_events() { return std::exchange(events_, {}); }

std::vector<TransferInfo> Engine::transfers() const {
  std::vector<TransferInfo> out;
  for (const auto& [id, t] : transfers_) {
    out.push_back(
        TransferInfo{id, t->dir, t->state, t->offer.name, t->offer.size, t->bytes_done, t->offer.id});
  }
  return out;
}

}  // namespace twolink::transfer
