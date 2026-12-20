#pragma once

// Transfer engine, spec v0.3 §3.3 (threat model F3, F5, F7, F9, F13).
//
// One Engine serves the transfer streams of one bulk connection, in both
// directions. Like connection::Connection it is pure: the caller feeds it
// decrypted transfer frames, user actions and timer ticks, sends the frames it
// produces, and drains its events. Disk access goes through ChunkSource and
// ChunkSink, so tests run on memory.
//
// Output is pulled: next_frame() produces the next frame only when the caller
// has room for it, so file data is read and queued no faster than the
// connection drains. Small control frames (offers, answers, requests, acks)
// always come first; then the transfers take turns, one frame each.
//
// Protocol violations make on_frame() return kProtocolError. The caller must
// then close the connection; the engine ignores everything afterwards.
//
// Resume (§3.3.7) needs both peers to announce TRANSFER_RESUME
// (EngineConfig::resume). The caller keeps the records (TransferStore): it
// repeats offers with offer(..., repeat = true) and answers find_record() for
// the receiver. The engine checks a resumed partial file in batches of
// kResumeCheckBatch chunks, one batch per next_frame() call that has nothing
// else to send; while has_output() is true and next_frame() returned nothing,
// the caller should call next_frame() again soon (without waiting for the
// connection to drain).

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "twolink/core/error_code.hpp"
#include "twolink/framing/frame.hpp"
#include "twolink/transfer/file_io.hpp"
#include "twolink/transfer/hash.hpp"
#include "twolink/transfer/payloads.hpp"

namespace twolink::transfer {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

// Chunks of a resumed partial file hashed per next_frame() call (64 MiB).
inline constexpr std::uint32_t kResumeCheckBatch = 256;

// §6.5, §6.6.
inline constexpr Clock::duration kOfferTimeout = 300s;
inline constexpr Clock::duration kSenderOfferGrace = 30s;
inline constexpr Clock::duration kStallTimeout = 60s;
inline constexpr std::size_t kMaxPendingOffers = 8;
inline constexpr std::size_t kMaxActiveIncoming = 4;

// Sender side: where chunk data comes from.
class ChunkSource {
 public:
  virtual ~ChunkSource() = default;
  // Exactly out.size() bytes at offset.
  [[nodiscard]] virtual FileError read_at(std::uint64_t offset, std::span<std::uint8_t> out) = 0;
};

// Receiver side: where verified chunks go.
class ChunkSink {
 public:
  virtual ~ChunkSink() = default;
  [[nodiscard]] virtual FileError write_at(std::uint64_t offset,
                                           std::span<const std::uint8_t> data) = 0;
  // All chunks written: give the file its final name (from local_file_name()).
  [[nodiscard]] virtual FileError finish(std::string_view local_name,
                                         std::string& final_path_utf8) = 0;
  // The transfer failed: delete what was written.
  virtual void discard() noexcept = 0;
  // Resume (§3.3.7): for chunks [first, first + count), whether the file
  // already holds them, checked against `leaves`. Nothing: reading failed.
  // The default (a new, empty file) has none.
  [[nodiscard]] virtual std::optional<std::vector<bool>> present(std::span<const Hash> leaves,
                                                                 std::uint64_t size,
                                                                 std::uint32_t first,
                                                                 std::uint32_t count) {
    static_cast<void>(leaves);
    static_cast<void>(size);
    static_cast<void>(first);
    return std::vector<bool>(count, false);
  }
  // The transfer was interrupted but can be resumed: close the file and keep it.
  virtual void keep() noexcept {}
};

[[nodiscard]] std::unique_ptr<ChunkSource> make_source(SourceFile file);
[[nodiscard]] std::unique_ptr<ChunkSink> make_sink(IncomingFile file);

enum class TransferState : std::uint8_t {
  kOffered,    // sender: waiting for ACCEPT; receiver: waiting for the user
  kQueued,     // receiver: accepted by the user, waiting for a free slot
  kHashes,     // hash list being sent / received
  kChunks,     // chunks being sent / received
  kFinishing,  // sender: everything acknowledged, waiting for COMPLETE
};

struct TransferInfo {
  std::uint32_t stream_id = 0;  // handle for accept / reject / cancel
  Direction direction = Direction::kSend;
  TransferState state = TransferState::kOffered;
  std::string name;  // FILE_NAME as offered (sender's name, untrusted on receive)
  std::uint64_t size = 0;
  std::uint64_t bytes_done = 0;  // verified (receiver) or acknowledged (sender)
  TransferId id{};
};

struct TransferEvent {
  enum class Kind : std::uint8_t {
    kOffered,    // receiver: ask the user, then accept() or reject()
    kResumed,    // receiver: a repeated offer matched a record; not asked (§3.3.7)
    kAccepted,   // sender: the peer accepted
    kCompleted,  // receiver: `final_path`; sender: the peer has the file
    kFailed,     // `reason`, `by_peer`; `connection_lost` after abort_all()
  };
  Kind kind = Kind::kOffered;
  std::uint32_t stream_id = 0;
  Direction direction = Direction::kSend;
  TransferId id{};
  std::string name;
  std::uint64_t size = 0;
  Hash root{};
  std::string final_path;  // UTF-8
  TransferReason reason = TransferReason::kCancelled;
  bool by_peer = false;
  bool connection_lost = false;
  // kFailed after abort_all(): the partial file and the record are kept.
  bool resumable = false;
  // kAccepted, kCompleted: of a repeated offer (§3.3.7). A receiver's
  // kCompleted with `resumed` and no final_path answered a repeated offer of a
  // file it had already finished.
  bool resumed = false;
};

// What the receiver stored about a transfer (TransferStore), for find_record().
struct ResumeRecord {
  Offer offer;               // as first offered: the repeat must match it
  bool completed = false;    // the file was finished
  std::uint64_t partial_bytes = 0;  // size of the partial file, for the space check
};

struct OutFrame {
  framing::FrameType type = framing::FrameType::kTransferOffer;
  std::uint32_t stream_id = 0;
  Bytes payload;
};

struct EngineConfig {
  // Initiated the bulk connection: our streams are even, else odd (§3.3.1).
  bool bulk_initiator = true;
  std::uint64_t max_file_size = kMaxFileSize;
  // §3.3.2 step 4. Empty: always fits.
  std::function<bool(std::uint64_t size)> fits_free_space;
  // Called when an accepted offer becomes active. Nothing: the transfer is
  // rejected with IO_ERROR. Empty: every offer is rejected that way.
  std::function<std::unique_ptr<ChunkSink>(const Offer&)> open_sink;

  // --- Resume (§3.3.7) ---
  // Both peers announced TRANSFER_RESUME.
  bool resume = false;
  // Receiver: the record for a TRANSFER_ID from this peer, if any.
  std::function<std::optional<ResumeRecord>(const TransferId&)> find_record;
  // Receiver: reopens the partial file of a resumed transfer, or starts a new
  // one if it is gone. Empty: open_sink is used.
  std::function<std::unique_ptr<ChunkSink>(const Offer&)> reopen_sink;
};

class Engine {
 public:
  explicit Engine(EngineConfig config);
  Engine(Engine&&) noexcept;
  Engine& operator=(Engine&&) noexcept;
  Engine(const Engine&) = delete;
  Engine& operator=(const Engine&) = delete;
  ~Engine();  // discards unfinished incoming files

  // --- Sender -------------------------------------------------------------
  // Offers a file. `leaves` and offer.root come from hash_file(); offer.id is
  // random (CSPRNG) and offer.name passes is_valid_file_name(). Returns the
  // stream ID, or nothing if the inputs are inconsistent.
  // `repeat`: the offer of an interrupted transfer, with its old ID (§3.3.7).
  [[nodiscard]] std::optional<std::uint32_t> offer(const Offer& offer, std::vector<Hash> leaves,
                                                   std::unique_ptr<ChunkSource> source,
                                                   Clock::time_point now, bool repeat = false);

  // --- Receiver -----------------------------------------------------------
  // The user's decision on a kOffered incoming transfer. False if there is no
  // such pending offer.
  bool accept(std::uint32_t stream_id, Clock::time_point now);
  bool reject(std::uint32_t stream_id, Clock::time_point now);

  // --- Both ---------------------------------------------------------------
  // Cancels (CANCELLED) any open transfer. False if there is none.
  bool cancel(std::uint32_t stream_id, Clock::time_point now);
  // Program exit: cancels every transfer, queuing TRANSFER_CANCEL for each.
  void cancel_all(Clock::time_point now);
  // The bulk connection is gone, or the program exits with resume on: every
  // transfer fails and nothing is sent. With EngineConfig::resume, accepted
  // transfers are reported `resumable` and their partial files kept.
  void abort_all();

  // A decrypted frame on a transfer stream (type 0x20..0x29). kNoError or
  // kProtocolError (fatal: close the connection).
  [[nodiscard]] ErrorCode on_frame(framing::FrameType type, std::uint32_t stream_id,
                                   std::span<const std::uint8_t> payload, Clock::time_point now);

  [[nodiscard]] std::optional<OutFrame> next_frame(Clock::time_point now);
  [[nodiscard]] bool has_output() const noexcept;

  void on_tick(Clock::time_point now);
  [[nodiscard]] std::optional<Clock::time_point> next_deadline() const;

  [[nodiscard]] std::vector<TransferEvent> take_events();
  [[nodiscard]] std::vector<TransferInfo> transfers() const;
  [[nodiscard]] bool failed() const noexcept { return failed_; }

 private:
  struct Transfer;

  Transfer* find(std::uint32_t stream_id);
  ErrorCode on_offer(std::uint32_t stream_id, std::span<const std::uint8_t> payload,
                     Clock::time_point now);
  ErrorCode on_sender_frame(Transfer& t, framing::FrameType type,
                            std::span<const std::uint8_t> payload, Clock::time_point now);
  ErrorCode on_receiver_frame(Transfer& t, framing::FrameType type,
                              std::span<const std::uint8_t> payload, Clock::time_point now);
  ErrorCode on_hash_list(Transfer& t, std::span<const std::uint8_t> payload, Clock::time_point now);
  ErrorCode on_chunk_data(Transfer& t, std::span<const std::uint8_t> payload, Clock::time_point now);
  void activate(Transfer& t, Clock::time_point now);
  void activate_queued(Clock::time_point now);
  void request_chunks(Transfer& t);
  void finish_incoming(Transfer& t);
  ErrorCode on_resume(Transfer& t, std::span<const std::uint8_t> payload);
  ErrorCode on_repeated_offer(std::uint32_t stream_id, Offer offer, const ResumeRecord& record,
                              Clock::time_point now);
  std::optional<OutFrame> check_partial(Transfer& t);
  [[nodiscard]] static TransferEvent event_for(const Transfer& t, TransferEvent::Kind kind);
  [[nodiscard]] bool resumable(const Transfer& t) const noexcept;
  std::optional<OutFrame> data_frame(Transfer& t, Clock::time_point now);
  // Ends a transfer: queues `frame` (REJECT / CANCEL / COMPLETE) unless empty,
  // reports the outcome and forgets the stream.
  void end(std::uint32_t stream_id, std::optional<OutFrame> frame, TransferEvent event);
  void fail(Transfer& t, TransferReason reason, bool send_cancel, bool by_peer);
  ErrorCode fatal();
  void queue(framing::FrameType type, std::uint32_t stream_id, Bytes payload = {});
  [[nodiscard]] std::size_t active_incoming() const;
  [[nodiscard]] static bool has_work(const Transfer& t);
  [[nodiscard]] static std::optional<Clock::time_point> deadline(const Transfer& t);
  void on_deadline(Transfer& t);

  EngineConfig config_;
  std::map<std::uint32_t, std::unique_ptr<Transfer>> transfers_;
  std::deque<OutFrame> control_;
  std::vector<TransferEvent> events_;
  std::uint32_t next_own_stream_;
  std::uint32_t last_own_stream_ = 0;   // highest stream we opened, 0 if none
  std::uint32_t last_peer_stream_ = 0;  // highest stream the peer opened
  std::uint32_t round_robin_ = 0;       // last stream that produced data
  Clock::time_point now_{};             // time of the current call
  bool activating_ = false;
  bool failed_ = false;
};

}  // namespace twolink::transfer
