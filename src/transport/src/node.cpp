#include "twolink/transport/node.hpp"

#include <chrono>
#include <utility>

#include "twolink/transfer/names.hpp"

namespace twolink::transport {

using connection::Event;
using handshake::ConnectionRole;
using handshake::HandshakeKind;
using identity::DeviceId;

Node::Node(asio::io_context& io, const crypto::StaticKeyPair& local, identity::TrustStore& trust,
           std::string device_name, NodeObserver observer)
    : io_(io),
      local_(local),
      trust_(trust),
      device_name_(std::move(device_name)),
      device_id_(identity::device_id_from_key(local.public_key())),
      observer_(std::move(observer)),
      acceptor_(io) {}

Node::~Node() {
  *alive_ = false;
  stop();
}

std::string_view to_string(SendResult result) noexcept {
  switch (result) {
    case SendResult::kStarted: return "started";
    case SendResult::kNotConnected: return "not connected";
    case SendResult::kPeerTooOld: return "the other device's 2link cannot receive files (too old)";
    case SendResult::kNoAddress: return "no address to reach the other device for file data";
    case SendResult::kNotFound: return "file not found";
    case SendResult::kNotRegular: return "not a regular file";
    case SendResult::kBadName: return "file name is not valid UTF-8";
    case SendResult::kIoError: return "cannot read the file";
  }
  return "unknown";
}

handshake::HandshakePayload Node::local_payload() const {
  handshake::HandshakePayload p{device_name_, ConnectionRole::kPrimary,
                                settings_.enabled ? handshake::kFeatureFileTransfer : 0u,
                                std::nullopt};
  if (const auto listening = port(); listening != 0) p.tcp_port = listening;
  return p;
}

// --- listening --------------------------------------------------------------------

std::error_code Node::listen(const asio::ip::tcp::endpoint& at) {
  std::error_code ec;
  acceptor_.open(at.protocol(), ec);
  if (!ec) acceptor_.set_option(asio::socket_base::reuse_address(true), ec);
  if (!ec) acceptor_.bind(at, ec);
  if (!ec) acceptor_.listen(asio::socket_base::max_listen_connections, ec);
  if (ec) {
    std::error_code ignored;
    acceptor_.close(ignored);
    return ec;
  }
  start_accept();
  return {};
}

std::uint16_t Node::port() const {
  std::error_code ec;
  const auto ep = acceptor_.local_endpoint(ec);
  return ec ? 0 : ep.port();
}

void Node::start_accept() {
  acceptor_.async_accept([this, alive = std::weak_ptr<bool>(alive_)](
                             const std::error_code& ec, asio::ip::tcp::socket socket) {
    const auto token = alive.lock();
    if (!token || !*token) return;
    if (ec) {
      if (ec != asio::error::operation_aborted && acceptor_.is_open()) start_accept();
      return;
    }
    on_accept(std::move(socket));
    start_accept();
  });
}

void Node::on_accept(asio::ip::tcp::socket socket) {
  std::error_code ec;
  const auto remote = socket.remote_endpoint(ec);
  if (ec) return;
  const std::string source = remote.address().to_string();

  auto attempt = std::make_shared<std::optional<connection::PairAttempt>>();
  connection::Hooks hooks;
  hooks.admit_pair = [this, attempt, source]() {
    switch (gate_.admit(source, Clock::now(), *attempt)) {
      case connection::PairingGate::Admit::kAccepted: return ErrorCode::kNoError;
      case connection::PairingGate::Admit::kRateLimited: return ErrorCode::kRateLimited;
      case connection::PairingGate::Admit::kWindowClosed:
      case connection::PairingGate::Admit::kBusy: return ErrorCode::kPairingRejected;
    }
    return ErrorCode::kPairingRejected;
  };
  hooks.is_trusted = [this](const crypto::PublicKey& key) {
    return trust_.find_by_key(key) != nullptr;
  };
  hooks.begin_confirm = [this, attempt]() { return attempt->has_value() && gate_.promote(**attempt); };

  auto link = Link::accept(std::move(socket), local_, local_payload(), std::move(hooks), handler());
  if (link->closed()) return;
  link->set_message_rate_limit(message_rate_);
  links_.emplace(link->id(), Entry{link, attempt, std::nullopt});
}

void Node::stop() {
  std::error_code ec;
  acceptor_.close(ec);
  join_workers();
  auto links = std::exchange(links_, {});
  peers_.clear();  // engines discard unfinished incoming files
  for (auto& [id, entry] : links) {
    if (entry.attempt && entry.attempt->has_value()) gate_.fail(**entry.attempt, Clock::now());
    entry.link->detach();
  }
}

void Node::open_pairing_window() { gate_.window().open(Clock::now()); }
void Node::close_pairing_window() { gate_.window().close(); }

// --- outgoing ---------------------------------------------------------------------

LinkId Node::pair(const asio::ip::tcp::endpoint& to) {
  auto attempt =
      std::make_shared<std::optional<connection::PairAttempt>>(gate_.begin_outgoing());
  connection::Hooks hooks;
  hooks.begin_confirm = [this, attempt]() { return attempt->has_value() && gate_.promote(**attempt); };
  connection::InitiatorParams params{HandshakeKind::kPair, ConnectionRole::kPrimary, std::nullopt,
                                     connection::random_conn_id()};
  auto link = Link::connect(io_, to, local_, local_payload(), params, std::move(hooks), handler());
  link->set_message_rate_limit(message_rate_);
  links_.emplace(link->id(), Entry{link, attempt, std::nullopt});
  return link->id();
}

std::optional<LinkId> Node::reconnect(const DeviceId& peer, const asio::ip::tcp::endpoint& to,
                                      ConnectionRole role) {
  const identity::PeerRecord* rec = trust_.find(peer);
  if (!rec) return std::nullopt;  // RECONNECT only to trusted peers (§4.8)
  connection::InitiatorParams params{HandshakeKind::kReconnect, role, rec->static_key,
                                     connection::random_conn_id()};
  auto link = Link::connect(io_, to, local_, local_payload(), params, {}, handler());
  link->set_message_rate_limit(message_rate_);
  links_.emplace(link->id(), Entry{link, nullptr, peer});
  return link->id();
}

// --- user actions ------------------------------------------------------------------

Link* Node::find(LinkId id) {
  const auto it = links_.find(id);
  return it == links_.end() ? nullptr : it->second.link.get();
}

const Link* Node::find(LinkId id) const {
  const auto it = links_.find(id);
  return it == links_.end() ? nullptr : it->second.link.get();
}

void Node::confirm_sas(LinkId link) {
  if (Link* l = find(link)) l->confirm_sas();
}

void Node::reject_sas(LinkId link) {
  if (Link* l = find(link)) l->reject_sas();
}

ErrorCode Node::send_message(const DeviceId& peer, std::string_view text) {
  const auto id = primary_link(peer);
  Link* l = id ? find(*id) : nullptr;
  return l ? l->send_message(text) : ErrorCode::kInternalError;
}

void Node::disconnect(const DeviceId& peer) {
  if (const auto id = primary_link(peer)) {
    if (Link* l = find(*id)) l->close(ErrorCode::kNoError);  // closes bulk too (§6.4)
  }
}

std::optional<LinkId> Node::primary_link(const DeviceId& peer) const {
  const auto it = peers_.find(peer);
  if (it == peers_.end() || it->second.primary == 0) return std::nullopt;
  return it->second.primary;
}

std::optional<LinkId> Node::bulk_link(const DeviceId& peer) const {
  const auto it = peers_.find(peer);
  if (it == peers_.end() || it->second.bulk == 0) return std::nullopt;
  return it->second.bulk;
}

bool Node::connected(const DeviceId& peer) const {
  const auto id = primary_link(peer);
  const Link* l = id ? find(*id) : nullptr;
  return l && l->state() == connection::State::kEstablished;
}

// --- events -------------------------------------------------------------------------

Link::EventHandler Node::handler() {
  return [this](Link& link, Event event) { on_event(link, std::move(event)); };
}

void Node::on_event(Link& link, Event event) {
  const auto it = links_.find(link.id());
  if (it == links_.end()) return;
  Entry& entry = it->second;

  switch (event.kind) {
    case Event::Kind::kSasReady: {
      const DeviceId id = identity::device_id_from_key(event.peer_key);
      entry.peer = id;
      SasPrompt prompt;
      prompt.link = link.id();
      prompt.sas = event.sas;
      prompt.device_id = id;
      prompt.name = event.peer.device_name;
      for (const identity::PeerRecord* r : trust_.find_by_name(event.peer.device_name)) {
        if (r->device_id != id) prompt.same_name_as.push_back(r->device_id);
      }
      if (observer_.on_sas) observer_.on_sas(prompt);
      return;
    }
    case Event::Kind::kEstablished: on_established(entry, event); return;
    case Event::Kind::kMessage:
      if (entry.peer && observer_.on_message) observer_.on_message(*entry.peer, event.text);
      return;
    case Event::Kind::kFrame: {
      if (!entry.peer) return;
      const DeviceId peer = *entry.peer;
      if (event.type == framing::FrameType::kBulkRequest) {
        // The Connection checked it came from the primary's responder.
        if (!settings_.enabled) {
          link.close(ErrorCode::kProtocolError);  // we did not announce FILE_TRANSFER
          return;
        }
        open_bulk(peer);
        return;
      }
      const auto pit = peers_.find(peer);
      if (pit == peers_.end() || !pit->second.engine || pit->second.engine_link != link.id()) return;
      const ErrorCode code =
          pit->second.engine->on_frame(event.type, event.stream_id, event.payload, Clock::now());
      if (code != ErrorCode::kNoError) link.close(code);  // §3.3: fatal for the connection
      after_engine(peer);
      return;
    }
    case Event::Kind::kClosed: on_closed(link.id(), event); return;
  }
}

void Node::on_established(Entry& entry, const Event& event) {
  const DeviceId peer = identity::device_id_from_key(event.peer_key);
  entry.peer = peer;
  const LinkId id = entry.link->id();

  if (event.paired) {
    const auto now = std::chrono::system_clock::now();
    if (trust_.add(identity::make_peer_record(event.peer_key, event.peer.device_name, now)) !=
        identity::TrustStoreStatus::kOk) {
      entry.link->close(ErrorCode::kInternalError);
      return;
    }
    // Explicit re-pair replaces trusted records with the same name (§4.8).
    std::vector<DeviceId> replaced;
    for (const identity::PeerRecord* r : trust_.find_by_name(event.peer.device_name)) {
      if (r->device_id != peer) replaced.push_back(r->device_id);
    }
    for (const DeviceId& old : replaced) static_cast<void>(trust_.remove(old));
    if (entry.attempt && entry.attempt->has_value()) gate_.succeed(**entry.attempt);
  }

  const ConnectionRole role = entry.link->connection()->role();
  const std::string name = event.peer.device_name;
  const bool paired = event.paired;
  if (!register_link(id, peer, role)) return;

  PeerLinks& pl = peers_[peer];
  if (role == ConnectionRole::kPrimary) {
    pl.file_transfer = event.peer.features &&
                       (*event.peer.features & handshake::kFeatureFileTransfer) != 0;
    // §6.4 (v0.2.1): the primary's initiator opens the bulk connection, to the
    // address and port it dialed; the responder asks with BULK_REQUEST.
    pl.primary_initiator = entry.link->connection()->noise_role() == crypto::Role::kInitiator;
    pl.bulk_endpoint.reset();
    if (pl.primary_initiator) {
      std::error_code ec;
      const auto addr = asio::ip::make_address(entry.link->remote_address(), ec);
      if (!ec) pl.bulk_endpoint = asio::ip::tcp::endpoint(addr, entry.link->remote_port());
    }
  } else {
    if (pl.bulk_attempt == id) pl.bulk_attempt = 0;
    if (pl.bulk_request_timer) {
      pl.bulk_request_timer->cancel();
      pl.bulk_request_timer.reset();
    }
    start_engine(peer, *entry.link);
  }
  if (observer_.on_established) observer_.on_established(PeerInfo{id, peer, name, role, paired});
}

DeviceId Node::initiator_of(const Link& link, const DeviceId& peer) const {
  return link.connection()->noise_role() == crypto::Role::kInitiator ? device_id_ : peer;
}

bool Node::register_link(LinkId id, const DeviceId& peer, ConnectionRole role) {
  PeerLinks& pl = peers_[peer];
  Link* self = find(id);

  if (role == ConnectionRole::kBulk) {
    const Link* primary = pl.primary ? find(pl.primary) : nullptr;
    if (!primary || primary->state() != connection::State::kEstablished) {
      self->close(ErrorCode::kProtocolError);  // bulk needs an established primary (§6.4)
      return false;
    }
    // §6.4 (v0.2.1): only the primary's initiator opens the bulk connection.
    if (self->connection()->noise_role() != primary->connection()->noise_role()) {
      self->close(ErrorCode::kProtocolError);
      return false;
    }
  }

  LinkId& slot = role == ConnectionRole::kPrimary ? pl.primary : pl.bulk;
  if (slot != 0 && slot != id) {
    Link* existing = find(slot);
    if (existing && !existing->closed()) {
      const DeviceId old_init = initiator_of(*existing, peer);
      const DeviceId new_init = initiator_of(*self, peer);
      // Simultaneous connect: lower initiator device_id wins. Same initiator:
      // the newer connection wins.
      const bool keep_existing = old_init != new_init && connection::initiator_wins(old_init, new_init);
      if (keep_existing) {
        self->close(ErrorCode::kDuplicateConnection);
        return false;
      }
      slot = id;
      existing->close(ErrorCode::kDuplicateConnection);
      return true;
    }
  }
  slot = id;
  return true;
}

void Node::on_closed(LinkId id, const Event& event) {
  auto it = links_.find(id);
  if (it == links_.end()) return;
  Entry& entry = it->second;
  if (entry.attempt && entry.attempt->has_value()) {
    gate_.fail(**entry.attempt, Clock::now());  // no-op if it already succeeded
  }

  ClosedInfo info{id, entry.peer, event.code, event.by_peer, event.transport_lost, event.reason};
  LinkId bulk_to_close = 0;
  std::vector<transfer::TransferEvent> lost;
  if (entry.peer) {
    const auto pit = peers_.find(*entry.peer);
    if (pit != peers_.end()) {
      PeerLinks& pl = pit->second;
      if (pl.engine_link == id && pl.engine) {
        pl.engine->abort_all();  // Phase 2: transfers end with the connection
        lost = pl.engine->take_events();
        pl.engine.reset();
        pl.engine_link = 0;
        if (pl.engine_timer) pl.engine_timer->cancel();
      }
      if (pl.primary == id) {
        pl.primary = 0;
        bulk_to_close = pl.bulk;  // closing the primary closes the bulk (§6.4)
        if (pl.bulk_request_timer) {
          pl.bulk_request_timer->cancel();
          pl.bulk_request_timer.reset();
        }
      }
      if (pl.bulk == id) pl.bulk = 0;
      const bool attempt_failed = pl.bulk_attempt == id;
      if (attempt_failed) pl.bulk_attempt = 0;
      if (pl.primary == 0 || (attempt_failed && pl.bulk == 0)) {
        fail_waiting(*entry.peer, pl.primary == 0);
      }
      if (pl.primary == 0 && pl.bulk == 0 && pl.hashing == 0) peers_.erase(pit);
    }
  }
  if (entry.peer) {
    for (const auto& e : lost) report(*entry.peer, e);
  }
  forget_later(id);
  if (observer_.on_closed) observer_.on_closed(info);
  if (bulk_to_close != 0) {
    if (Link* bulk = find(bulk_to_close)) bulk->close(ErrorCode::kNoError);
  }
}

void Node::forget_later(LinkId id) {
  // The Link may be running the callback that got us here: drop it later.
  asio::post(io_, [this, id, alive = std::weak_ptr<bool>(alive_)] {
    const auto token = alive.lock();
    if (token && *token) links_.erase(id);
  });
}

// --- file transfer ---------------------------------------------------------------

namespace {

constexpr std::size_t kBulkHighWater = 1024 * 1024;  // bytes queued before we stop pulling

transfer::TransferEvent failure(std::string name, std::uint64_t size, transfer::TransferReason reason,
                                bool connection_lost) {
  transfer::TransferEvent e;
  e.kind = transfer::TransferEvent::Kind::kFailed;
  e.direction = transfer::Direction::kSend;
  e.name = std::move(name);
  e.size = size;
  e.reason = reason;
  e.connection_lost = connection_lost;
  return e;
}

}  // namespace

transfer::EngineConfig Node::engine_config(bool bulk_initiator) {
  transfer::EngineConfig c;
  c.bulk_initiator = bulk_initiator;
  c.max_file_size = settings_.max_file_size;
  c.fits_free_space = [this](std::uint64_t size) {
    if (settings_.download_dir.empty()) return true;  // open_sink refuses instead
    if (transfer::ensure_download_dir(settings_.download_dir) != transfer::FileError::kOk) return false;
    return transfer::fits_free_space(settings_.download_dir, size);
  };
  c.open_sink = [this](const transfer::Offer& offer) -> std::unique_ptr<transfer::ChunkSink> {
    if (settings_.download_dir.empty() ||
        transfer::ensure_download_dir(settings_.download_dir) != transfer::FileError::kOk) {
      return nullptr;
    }
    transfer::FileError err{};
    auto file = transfer::IncomingFile::create(settings_.download_dir, offer.id, err);
    if (!file) return nullptr;
    return transfer::make_sink(std::move(*file));
  };
  return c;
}

SendResult Node::send_file(const DeviceId& peer, const std::filesystem::path& path) {
  if (!connected(peer)) return SendResult::kNotConnected;
  PeerLinks& pl = peers_[peer];
  if (!pl.file_transfer) return SendResult::kPeerTooOld;
  if (pl.primary_initiator && !pl.engine && pl.bulk == 0 && !pl.bulk_endpoint) return SendResult::kNoAddress;
  const auto name = transfer::wire_file_name(path);
  if (!name) return SendResult::kBadName;
  transfer::FileError err{};
  auto file = transfer::SourceFile::open(path, err);
  if (!file) {
    switch (err) {
      case transfer::FileError::kNotFound: return SendResult::kNotFound;
      case transfer::FileError::kNotRegular: return SendResult::kNotRegular;
      default: return SendResult::kIoError;
    }
  }

  // Hash on a worker thread so the connections keep running (a large file
  // takes seconds to minutes). The result comes back on the io thread.
  const std::uint64_t worker = next_worker_++;
  ++pl.hashing;
  auto stopping = stopping_;
  workers_.emplace(worker, std::thread([this, peer, worker, stopping, alive = std::weak_ptr<bool>(alive_),
                                        name = *name, file = std::move(*file)]() mutable {
    const std::uint64_t size = file.size();
    std::optional<PreparedOffer> prepared;
    std::vector<transfer::Hash> leaves;
    leaves.reserve(static_cast<std::size_t>(transfer::chunk_count(size)));
    std::vector<std::uint8_t> buf(transfer::kChunkSize);
    bool ok = true;
    for (std::uint64_t i = 0; ok && i < transfer::chunk_count(size); ++i) {
      if (stopping->load()) return;  // the Node is going away and joins us
      const auto len = transfer::chunk_length(size, i);
      ok = file.read_at(i * transfer::kChunkSize, {buf.data(), len}) == transfer::FileError::kOk;
      if (ok) leaves.push_back(transfer::leaf_hash({buf.data(), len}));
    }
    if (ok) {
      PreparedOffer p;
      // TRANSFER_ID: 16 bytes from the CSPRNG.
      const std::uint64_t r1 = connection::random_conn_id();
      const std::uint64_t r2 = connection::random_conn_id();
      for (int k = 0; k < 8; ++k) {
        p.offer.id[static_cast<std::size_t>(k)] = static_cast<std::uint8_t>(r1 >> (8 * k));
        p.offer.id[static_cast<std::size_t>(k + 8)] = static_cast<std::uint8_t>(r2 >> (8 * k));
      }
      p.offer.name = name;
      p.offer.size = size;
      p.offer.root = transfer::merkle_root(leaves);
      p.leaves = std::move(leaves);
      p.source = transfer::make_source(std::move(file));
      prepared = std::move(p);
    }
    asio::post(io_, [this, alive, peer, worker, name, size, prepared = std::move(prepared)]() mutable {
      const auto token = alive.lock();
      if (token && *token) on_prepared(peer, name, size, std::move(prepared), worker);
    });
  }));
  return SendResult::kStarted;
}

void Node::on_prepared(const DeviceId& peer, std::string name, std::uint64_t size,
                       std::optional<PreparedOffer> prepared, std::uint64_t worker) {
  if (const auto it = workers_.find(worker); it != workers_.end()) {
    it->second.join();  // it posted this as its last action
    workers_.erase(it);
  }
  const auto pit = peers_.find(peer);
  if (pit == peers_.end()) return;
  PeerLinks& pl = pit->second;
  --pl.hashing;
  if (!prepared) {
    report(peer, failure(std::move(name), size, transfer::TransferReason::kIoError, false));
  } else if (pl.primary == 0) {
    report(peer, failure(std::move(name), size, transfer::TransferReason::kCancelled, true));
  } else {
    pl.waiting.push_back(std::move(*prepared));
    if (pl.engine) {
      submit_waiting(peer);
      after_engine(peer);
    } else {
      ensure_bulk(peer);
    }
  }
  const auto again = peers_.find(peer);
  if (again != peers_.end() && again->second.primary == 0 && again->second.bulk == 0 &&
      again->second.hashing == 0) {
    peers_.erase(again);
  }
}

void Node::ensure_bulk(const DeviceId& peer) {
  const auto pit = peers_.find(peer);
  if (pit == peers_.end()) return;
  PeerLinks& pl = pit->second;
  if (pl.engine || pl.bulk != 0 || pl.bulk_attempt != 0 || pl.bulk_request_timer) return;  // on its way
  if (pl.primary_initiator) {
    open_bulk(peer);
    return;
  }
  // §6.4 (v0.2.1): we responded to the primary, so the peer opens it.
  Link* primary = find(pl.primary);
  if (primary == nullptr || primary->send_bulk_request() != ErrorCode::kNoError) {
    fail_waiting(peer, true);
    return;
  }
  auto timer = std::make_shared<asio::steady_timer>(io_, kBulkRequestTimeout);
  pl.bulk_request_timer = timer;
  timer->async_wait([this, peer, timer, alive = std::weak_ptr<bool>(alive_)](const std::error_code& ec) {
    const auto token = alive.lock();
    if (ec || !token || !*token) return;
    const auto it = peers_.find(peer);
    if (it == peers_.end() || it->second.bulk_request_timer != timer) return;
    it->second.bulk_request_timer.reset();
    if (!it->second.engine) fail_waiting(peer, false, transfer::TransferReason::kTimeout);
  });
}

void Node::open_bulk(const DeviceId& peer) {
  const auto pit = peers_.find(peer);
  if (pit == peers_.end()) return;
  PeerLinks& pl = pit->second;
  if (pl.engine || pl.bulk != 0 || pl.bulk_attempt != 0) return;  // ready or on its way
  std::optional<LinkId> id;
  if (pl.primary_initiator && pl.bulk_endpoint) id = reconnect(peer, *pl.bulk_endpoint, ConnectionRole::kBulk);
  if (!id) {
    fail_waiting(peer, true);
    return;
  }
  peers_[peer].bulk_attempt = *id;
}

void Node::start_engine(const DeviceId& peer, Link& link) {
  PeerLinks& pl = peers_[peer];
  if (pl.engine) {  // a duplicate bulk replaced the old one
    pl.engine->abort_all();
    for (const auto& e : pl.engine->take_events()) report(peer, e);
  }
  const bool initiator = link.connection()->noise_role() == crypto::Role::kInitiator;
  peers_[peer].engine = std::make_unique<transfer::Engine>(engine_config(initiator));
  peers_[peer].engine_link = link.id();
  if (!peers_[peer].engine_timer) peers_[peer].engine_timer = std::make_shared<asio::steady_timer>(io_);
  link.set_drain_handler([this, peer](Link&) { after_engine(peer); });
  submit_waiting(peer);
  after_engine(peer);
}

void Node::submit_waiting(const DeviceId& peer) {
  const auto pit = peers_.find(peer);
  if (pit == peers_.end() || !pit->second.engine) return;
  auto waiting = std::exchange(pit->second.waiting, {});
  for (auto& w : waiting) {
    const std::string name = w.offer.name;
    const std::uint64_t size = w.offer.size;
    const auto pit2 = peers_.find(peer);
    if (pit2 == peers_.end() || !pit2->second.engine ||
        !pit2->second.engine->offer(w.offer, std::move(w.leaves), std::move(w.source), Clock::now())) {
      report(peer, failure(name, size, transfer::TransferReason::kIoError, false));
    }
  }
}

void Node::fail_waiting(const DeviceId& peer, bool connection_lost, transfer::TransferReason reason) {
  const auto pit = peers_.find(peer);
  if (pit == peers_.end()) return;
  auto waiting = std::exchange(pit->second.waiting, {});
  for (const auto& w : waiting) report(peer, failure(w.offer.name, w.offer.size, reason, connection_lost));
}

void Node::report(const DeviceId& peer, const transfer::TransferEvent& event) {
  if (observer_.on_transfer) observer_.on_transfer(peer, event);
}

void Node::after_engine(const DeviceId& peer) {
  auto pit = peers_.find(peer);
  if (pit == peers_.end() || !pit->second.engine) return;
  for (const auto& e : pit->second.engine->take_events()) report(peer, e);

  // The observer may have changed things: look everything up again.
  pit = peers_.find(peer);
  if (pit == peers_.end() || !pit->second.engine) return;
  PeerLinks& pl = pit->second;
  Link* link = find(pl.engine_link);
  if (link == nullptr || link->closed()) return;
  const auto now = Clock::now();
  while (link->queued_bytes() < kBulkHighWater) {
    auto frame = pl.engine->next_frame(now);
    if (!frame) break;
    if (settings_.outgoing_frame_hook) settings_.outgoing_frame_hook(*frame);
    if (link->send_transfer(frame->type, frame->stream_id, frame->payload) != ErrorCode::kNoError) break;
    if (link->closed()) return;
  }
  // Frames sent may have ended transfers (CANCEL / COMPLETE are reported at once).
  for (const auto& e : pl.engine->take_events()) report(peer, e);

  // The engine checks a resumed partial file in batches between frames: if it
  // has more to do but produced nothing, come back after other work.
  const auto again_now = peers_.find(peer);
  if (again_now != peers_.end() && again_now->second.engine &&
      again_now->second.engine->has_output() && link->queued_bytes() < kBulkHighWater) {
    asio::post(io_, [this, peer, alive = std::weak_ptr<bool>(alive_)] {
      const auto token = alive.lock();
      if (token && *token) after_engine(peer);
    });
  }

  const auto again = peers_.find(peer);
  if (again == peers_.end() || !again->second.engine || !again->second.engine_timer) return;
  auto timer = again->second.engine_timer;
  const auto deadline = again->second.engine->next_deadline();
  if (!deadline) {
    timer->cancel();
    return;
  }
  timer->expires_at(*deadline);
  timer->async_wait([this, peer, alive = std::weak_ptr<bool>(alive_)](const std::error_code& ec) {
    const auto token = alive.lock();
    if (ec || !token || !*token) return;
    const auto it = peers_.find(peer);
    if (it == peers_.end() || !it->second.engine) return;
    it->second.engine->on_tick(Clock::now());
    after_engine(peer);
  });
}

bool Node::accept_transfer(const DeviceId& peer, std::uint32_t stream_id) {
  const auto pit = peers_.find(peer);
  if (pit == peers_.end() || !pit->second.engine) return false;
  const bool ok = pit->second.engine->accept(stream_id, Clock::now());
  after_engine(peer);
  return ok;
}

bool Node::reject_transfer(const DeviceId& peer, std::uint32_t stream_id) {
  const auto pit = peers_.find(peer);
  if (pit == peers_.end() || !pit->second.engine) return false;
  const bool ok = pit->second.engine->reject(stream_id, Clock::now());
  after_engine(peer);
  return ok;
}

bool Node::cancel_transfer(const DeviceId& peer, std::uint32_t stream_id) {
  const auto pit = peers_.find(peer);
  if (pit == peers_.end() || !pit->second.engine) return false;
  const bool ok = pit->second.engine->cancel(stream_id, Clock::now());
  after_engine(peer);
  return ok;
}

std::vector<transfer::TransferInfo> Node::transfers(const DeviceId& peer) const {
  const auto pit = peers_.find(peer);
  if (pit == peers_.end() || !pit->second.engine) return {};
  return pit->second.engine->transfers();
}

std::size_t Node::preparing(const DeviceId& peer) const {
  const auto pit = peers_.find(peer);
  return pit == peers_.end() ? 0 : pit->second.hashing + pit->second.waiting.size();
}

bool Node::supports_transfer(const DeviceId& peer) const {
  const auto pit = peers_.find(peer);
  return pit != peers_.end() && pit->second.file_transfer;
}

void Node::join_workers() {
  stopping_->store(true);
  for (auto& [id, t] : workers_) {
    if (t.joinable()) t.join();
  }
  workers_.clear();
  stopping_ = std::make_shared<std::atomic<bool>>(false);
}

}  // namespace twolink::transport
