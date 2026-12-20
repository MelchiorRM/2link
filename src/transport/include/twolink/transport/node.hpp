#pragma once

// A 2Link node: listener, outgoing connections, pairing gate, trust store and
// the per-peer connection rules of spec v0.1.3 §6.4.
//
// - Incoming PAIR goes through the PairingGate (window, limits, rate limiter,
//   §4.6); outgoing PAIR is an explicit call and takes only the confirm slot.
// - Incoming RECONNECT is accepted only for keys in the trust store (§4.8).
// - A successful pairing stores the peer, replacing trusted records with the
//   same name (the explicit re-pair of §4.8), and closes the pairing window.
// - Per peer: at most one primary and one bulk connection. A duplicate is
//   resolved by the lower initiator device_id; if both connections have the
//   same initiator, the newer one wins (the older is presumed stale). A bulk
//   connection needs an established primary; closing the primary closes it.
// - File transfer (spec v0.2 §3.3): every bulk connection gets a
//   transfer::Engine. send_file() hashes the file on a worker thread, gets the
//   bulk connection if needed and offers the file. Only the primary connection's
//   initiator opens the bulk connection, to the primary's address; the other
//   side asks for it with BULK_REQUEST (spec v0.2.1 §6.4).
//   The engine's output is pulled whenever the bulk link's write queue runs
//   low, so file data is read no faster than the network takes it.
// - Resume (spec v0.3 §3.3.7), when TransferSettings::store is set and the
//   peer also announces TRANSFER_RESUME: the node keeps a record per accepted
//   transfer (receiver: when the user accepts; sender: on TRANSFER_ACCEPT),
//   keeps partial files when a connection drops or the node stops, offers
//   interrupted files again once the primary connection is back (hashing the
//   source again first), and deletes records and partial files that expire.
//
// Threading: like Link, everything runs on the io_context's thread.

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <asio.hpp>

#include "twolink/connection/pairing_gate.hpp"
#include "twolink/identity/device_id.hpp"
#include "twolink/identity/trust_store.hpp"
#include "twolink/transfer/engine.hpp"
#include "twolink/transfer/store.hpp"
#include "twolink/transport/link.hpp"

namespace twolink::transport {

// §9.
inline constexpr std::uint16_t kDefaultTcpPort = 47821;

using LinkId = std::uint64_t;

struct SasPrompt {
  LinkId link = 0;
  std::string sas;  // "123 456"
  identity::DeviceId device_id{};
  std::string name;
  // Trusted peers with the same name but another key: show an identity-change
  // warning (§4.8, IDENTITY_CHANGED). Confirming replaces them.
  std::vector<identity::DeviceId> same_name_as;
};

struct PeerInfo {
  LinkId link = 0;
  identity::DeviceId device_id{};
  std::string name;
  handshake::ConnectionRole role = handshake::ConnectionRole::kPrimary;
  bool paired = false;  // true: just paired; false: reconnected
};

struct ClosedInfo {
  LinkId link = 0;
  std::optional<identity::DeviceId> device_id;  // known once the handshake finished
  ErrorCode code = ErrorCode::kNoError;
  bool by_peer = false;
  bool transport_lost = false;
  std::string reason;
};

struct NodeObserver {
  std::function<void(const SasPrompt&)> on_sas;
  std::function<void(const PeerInfo&)> on_established;
  std::function<void(const identity::DeviceId&, const std::string& text)> on_message;
  std::function<void(const ClosedInfo&)> on_closed;
  // Transfer progress. A file that fails before it is offered (hashing error,
  // bulk connection failed) is reported as kFailed with stream_id 0.
  std::function<void(const identity::DeviceId&, const transfer::TransferEvent&)> on_transfer;
};

// §6.5 BULK_REQUEST_TIMEOUT (v0.2.1): files waiting for a requested bulk
// connection fail after this long.
inline constexpr Clock::duration kBulkRequestTimeout = std::chrono::seconds(15);

struct TransferSettings {
  // false: do not announce FILE_TRANSFER, so peers treat us like a v0.1
  // device and send no offers (§3.3.1).
  bool enabled = true;
  std::filesystem::path download_dir;  // empty: every offer is rejected (IO_ERROR)
  std::uint64_t max_file_size = transfer::kMaxFileSize;
  // Tests only: sees (and may alter) every outgoing transfer frame after the
  // engine made it, i.e. after the sender's own checks, to play a sender that
  // corrupts data. Empty in the application.
  std::function<void(transfer::OutFrame&)> outgoing_frame_hook{};
  // Records of interrupted transfers (§3.3.7); must outlive the Node. Null:
  // TRANSFER_RESUME is not announced and transfers end with their connection.
  transfer::TransferStore* store = nullptr;
};

// A transfer that was interrupted and will resume when the peer is back
// (§3.3.7): a record that is not running or being prepared.
struct InterruptedTransfer {
  transfer::TransferRecord record;
  std::uint64_t bytes_kept = 0;  // receiver: size of the partial file; sender: 0 (unknown)
};

enum class SendResult : std::uint8_t {
  kStarted,       // hashing; the offer follows (or an on_transfer kFailed)
  kNotConnected,  // no established primary connection to the peer
  kPeerTooOld,    // the peer did not announce FILE_TRANSFER
  kNoAddress,     // no address to open the bulk connection to (not expected)
  kNotFound,
  kNotRegular,
  kBadName,       // the file name is not valid UTF-8
  kIoError,
};

[[nodiscard]] std::string_view to_string(SendResult result) noexcept;

class Node {
 public:
  // `local` and `trust` must outlive the Node.
  Node(asio::io_context& io, const crypto::StaticKeyPair& local, identity::TrustStore& trust,
       std::string device_name, NodeObserver observer);
  ~Node();

  Node(const Node&) = delete;
  Node& operator=(const Node&) = delete;

  // Starts accepting on `at` (port 0 picks a free port).
  [[nodiscard]] std::error_code listen(const asio::ip::tcp::endpoint& at);
  [[nodiscard]] std::uint16_t port() const;
  // Closes the listener and every connection.
  void stop();

  // The local pairing window (§4.6).
  void open_pairing_window();
  void close_pairing_window();

  // Outgoing PAIR to `to` (explicit user action).
  LinkId pair(const asio::ip::tcp::endpoint& to);
  // Outgoing RECONNECT to a trusted peer; nullopt if `peer` is not trusted.
  std::optional<LinkId> reconnect(const identity::DeviceId& peer, const asio::ip::tcp::endpoint& to,
                                  handshake::ConnectionRole role = handshake::ConnectionRole::kPrimary);

  void confirm_sas(LinkId link);
  void reject_sas(LinkId link);

  // Over the peer's primary connection. kInternalError if not connected.
  [[nodiscard]] ErrorCode send_message(const identity::DeviceId& peer, std::string_view text);

  // --- File transfer ---------------------------------------------------------
  void set_transfer_settings(TransferSettings settings) { settings_ = std::move(settings); }
  [[nodiscard]] SendResult send_file(const identity::DeviceId& peer,
                                     const std::filesystem::path& path);
  // The user's decision on an incoming offer; false if there is no such offer.
  bool accept_transfer(const identity::DeviceId& peer, std::uint32_t stream_id);
  bool reject_transfer(const identity::DeviceId& peer, std::uint32_t stream_id);
  bool cancel_transfer(const identity::DeviceId& peer, std::uint32_t stream_id);
  // Open transfers on the peer's bulk connection.
  [[nodiscard]] std::vector<transfer::TransferInfo> transfers(const identity::DeviceId& peer) const;
  // Files being hashed or waiting for the bulk connection.
  [[nodiscard]] std::size_t preparing(const identity::DeviceId& peer) const;
  [[nodiscard]] bool supports_transfer(const identity::DeviceId& peer) const;
  // Resume (§3.3.7). Whether both sides announced TRANSFER_RESUME on the
  // current primary connection.
  [[nodiscard]] bool supports_resume(const identity::DeviceId& peer) const;
  // Interrupted transfers with the peer, oldest first; works while offline.
  [[nodiscard]] std::vector<InterruptedTransfer> interrupted(const identity::DeviceId& peer) const;
  // Drops one for good: its record, and the partial file on the receiver. The
  // sender will not offer it again; if the peer offers it again, the user is
  // asked as for a new file. False if there is no such interrupted transfer.
  bool forget_interrupted(const identity::DeviceId& peer, transfer::Direction direction,
                          const transfer::TransferId& id);
  void disconnect(const identity::DeviceId& peer);

  [[nodiscard]] bool connected(const identity::DeviceId& peer) const;
  [[nodiscard]] std::optional<LinkId> primary_link(const identity::DeviceId& peer) const;
  [[nodiscard]] std::optional<LinkId> bulk_link(const identity::DeviceId& peer) const;
  [[nodiscard]] std::size_t link_count() const noexcept { return links_.size(); }
  [[nodiscard]] const identity::DeviceId& device_id() const noexcept { return device_id_; }
  [[nodiscard]] connection::PairingGate& pairing_gate() noexcept { return gate_; }
  // §6.6 incoming message rate per connection, for connections made from now on.
  void set_message_rate_limit(std::size_t per_second) noexcept { message_rate_ = per_second; }

 private:
  struct Entry {
    std::shared_ptr<Link> link;
    std::shared_ptr<std::optional<connection::PairAttempt>> attempt;
    std::optional<identity::DeviceId> peer;
  };
  struct PreparedOffer {
    transfer::Offer offer;
    std::vector<transfer::Hash> leaves;
    std::unique_ptr<transfer::ChunkSource> source;
    std::filesystem::path path;
    bool repeat = false;  // an interrupted transfer offered again (§3.3.7)
  };
  struct PeerLinks {
    LinkId primary = 0;
    LinkId bulk = 0;
    // From the primary connection.
    bool file_transfer = false;
    bool primary_initiator = false;  // we dialed it, so we open the bulk connection
    std::optional<asio::ip::tcp::endpoint> bulk_endpoint;
    // Our outgoing bulk connection while it is being set up.
    LinkId bulk_attempt = 0;
    // We sent BULK_REQUEST and wait for the peer's bulk connection.
    std::shared_ptr<asio::steady_timer> bulk_request_timer;
    // The engine of the established bulk connection `engine_link`.
    std::unique_ptr<transfer::Engine> engine;
    LinkId engine_link = 0;
    std::shared_ptr<asio::steady_timer> engine_timer;
    std::size_t hashing = 0;
    std::vector<PreparedOffer> waiting;  // hashed, waiting for the engine
    // Resume (§3.3.7): both sides announced TRANSFER_RESUME.
    bool resume = false;
    // Our files being hashed, waiting or offered, by TRANSFER_ID: the source,
    // for the record when the peer accepts.
    std::map<transfer::TransferId, std::filesystem::path> outgoing;
    // Incoming offers waiting for the user, for the record when they accept.
    std::map<std::uint32_t, transfer::TransferEvent> offers;
  };

  void start_accept();
  void on_accept(asio::ip::tcp::socket socket);
  Link::EventHandler handler();
  void on_event(Link& link, connection::Event event);
  void on_established(Entry& entry, const connection::Event& event);
  // Applies §6.4; false if this link lost and is being closed.
  bool register_link(LinkId id, const identity::DeviceId& peer, handshake::ConnectionRole role);
  void on_closed(LinkId id, const connection::Event& event);
  [[nodiscard]] identity::DeviceId initiator_of(const Link& link,
                                                const identity::DeviceId& peer) const;
  [[nodiscard]] handshake::HandshakePayload local_payload() const;
  Link* find(LinkId id);
  const Link* find(LinkId id) const;
  void forget_later(LinkId id);

  // File transfer.
  // Hashes `file` on a worker thread, then offers it (on_prepared). `repeat`:
  // the record of an interrupted transfer, whose ID and root the offer keeps.
  void start_hashing(const identity::DeviceId& peer, std::filesystem::path path, std::string name,
                     transfer::SourceFile file, std::optional<transfer::TransferRecord> repeat);
  void on_prepared(const identity::DeviceId& peer, std::string name, std::uint64_t size,
                   std::optional<PreparedOffer> prepared, std::uint64_t worker,
                   std::optional<transfer::TransferRecord> repeat);
  // Resume (§3.3.7).
  [[nodiscard]] bool resume_on() const noexcept { return settings_.enabled && settings_.store; }
  // Offers our interrupted transfers to the peer again.
  void resume_outgoing(const identity::DeviceId& peer);
  // Keeps the records in step with a transfer event.
  void keep_records(const identity::DeviceId& peer, const transfer::TransferEvent& event);
  // Deletes expired records and their partial files.
  void expire_records();
  void drop_partials(const std::vector<transfer::TransferRecord>& removed);
  // Opens the bulk connection, or asks the peer to (BULK_REQUEST).
  void ensure_bulk(const identity::DeviceId& peer);
  // Dials the bulk connection (we initiated the primary).
  void open_bulk(const identity::DeviceId& peer);
  void start_engine(const identity::DeviceId& peer, Link& link);
  void submit_waiting(const identity::DeviceId& peer);
  void fail_waiting(const identity::DeviceId& peer, bool connection_lost,
                    transfer::TransferReason reason = transfer::TransferReason::kCancelled);
  // Delivers engine events, pulls frames into the bulk link, re-arms the timer.
  void after_engine(const identity::DeviceId& peer);
  void report(const identity::DeviceId& peer, const transfer::TransferEvent& event);
  transfer::EngineConfig engine_config(const identity::DeviceId& peer, bool bulk_initiator);
  void join_workers();

  asio::io_context& io_;
  const crypto::StaticKeyPair& local_;
  identity::TrustStore& trust_;
  std::string device_name_;
  identity::DeviceId device_id_;
  NodeObserver observer_;
  asio::ip::tcp::acceptor acceptor_;
  connection::PairingGate gate_;
  std::map<LinkId, Entry> links_;
  std::map<identity::DeviceId, PeerLinks> peers_;
  std::size_t message_rate_ = kMaxMessagesPerSecond;
  TransferSettings settings_;
  std::map<std::uint64_t, std::thread> workers_;  // hashing threads
  std::uint64_t next_worker_ = 1;
  std::shared_ptr<std::atomic<bool>> stopping_ = std::make_shared<std::atomic<bool>>(false);
  std::shared_ptr<bool> alive_ = std::make_shared<bool>(true);
};

}  // namespace twolink::transport
