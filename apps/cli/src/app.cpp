#include "app.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <map>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <asio.hpp>

#include "chat_commands.hpp"
#include "peers.hpp"
#include "twolink/core/version.hpp"
#include "twolink/crypto/keys.hpp"
#include "twolink/discovery/interfaces.hpp"
#include "twolink/discovery/service.hpp"
#include "twolink/handshake/payload.hpp"
#include "twolink/identity/device_name.hpp"
#include "twolink/identity/identity.hpp"
#include "twolink/identity/keystore.hpp"
#include "twolink/identity/trust_store.hpp"
#include "twolink/transfer/names.hpp"
#include "twolink/transfer/store.hpp"
#include "twolink/transport/node.hpp"

namespace twolink::cli {

namespace fs = std::filesystem;
using namespace std::chrono_literals;
using identity::DeviceId;

std::string printable(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size(); ++i) {
    const auto b = static_cast<unsigned char>(s[i]);
    if (b < 0x20 || b == 0x7F) {
      out += '?';
    } else if (b == 0xC2 && i + 1 < s.size() && static_cast<unsigned char>(s[i + 1]) >= 0x80 &&
               static_cast<unsigned char>(s[i + 1]) <= 0x9F) {
      out += '?';  // C1 control (U+0080..U+009F), e.g. CSI
      ++i;
    } else {
      out += static_cast<char>(b);
    }
  }
  return out;
}

namespace {

constexpr int kExitOk = 0;
constexpr int kExitFailed = 1;

// --- local state: identity, trust store, name ------------------------------------

struct Local {
  fs::path data_dir;
  std::unique_ptr<identity::FileKeystore> keystore;
  std::optional<identity::Identity> id;
  std::optional<identity::TrustStore> trust;
  std::optional<transfer::TransferStore> transfers;  // chat: interrupted transfers (§3.3.7)
  std::string name;
  bool created = false;
};

std::unique_ptr<Local> open_local(const Options& opts, std::ostream& err) {
  if (!crypto::initialize()) {
    err << "error: crypto library failed to initialise\n";
    return nullptr;
  }
  auto local = std::make_unique<Local>();
  if (opts.data_dir) {
    local->data_dir = *opts.data_dir;
  } else if (auto d = identity::default_data_dir()) {
    local->data_dir = *d;
  } else {
    err << "error: no data directory; set HOME or use --data-dir\n";
    return nullptr;
  }
  local->keystore = std::make_unique<identity::FileKeystore>(local->data_dir / "keys");

  const auto ks = identity::load_or_create_identity(*local->keystore, local->id, &local->created);
  if (ks != identity::KeystoreStatus::kOk) {
    err << "error: cannot load the device key (" << identity::to_string(ks) << ") in "
        << (local->data_dir / "keys").string() << "\n"
        << "The key is never replaced automatically: a new key would make this a new device\n"
        << "to every paired peer.\n";
    return nullptr;
  }
  const auto ts = identity::TrustStore::open(*local->keystore, local->data_dir / "trust-store.bin",
                                             local->trust);
  if (ts != identity::TrustStoreStatus::kOk) {
    err << "error: cannot open the trust store (" << identity::to_string(ts) << ")\n";
    return nullptr;
  }

  // Device name: --name (saved for later commands), else the saved name, else
  // the host name.
  const auto name_file = local->data_dir / "device-name";
  if (opts.name) {
    if (!handshake::is_valid_device_name(*opts.name)) {
      err << "error: --name must be 1 to 64 bytes of UTF-8\n";
      return nullptr;
    }
    local->name = *opts.name;
    if (identity::save_device_name(name_file, local->name) != identity::DeviceNameStatus::kOk) {
      err << "warning: cannot save the device name in " << name_file.string() << "\n";
    }
  } else if (const auto st = identity::load_device_name(name_file, local->name);
             st != identity::DeviceNameStatus::kOk) {
    if (st != identity::DeviceNameStatus::kNotFound) {
      err << "warning: ignoring the unreadable device name in " << name_file.string() << "\n";
    }
    local->name = sanitize_device_name(asio::ip::host_name());
  }
  return local;
}

std::string label(const DeviceId& id) { return identity::display_form(id); }

std::string reason_text(const transport::ClosedInfo& c) {
  if (!c.transport_lost && c.code == ErrorCode::kNoError) {
    return c.by_peer ? "the other device closed the connection" : "closed";
  }
  if (c.transport_lost && c.code == ErrorCode::kNoError) return "connection lost";
  if (c.transport_lost && c.code == ErrorCode::kTimeout) return "connection timed out";
  std::string text(to_string(c.code));
  if (c.by_peer) text += " (from the other device)";
  if (!c.reason.empty()) text += ": " + printable(c.reason);
  return text;
}

// --- standard input on a thread, delivered on the io_context ------------------------

void read_stdin(asio::io_context& io, std::function<void(std::optional<std::string>)> on_line) {
  std::thread([&io, on_line = std::move(on_line)] {
    std::string line;
    while (std::getline(std::cin, line)) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      asio::post(io, [on_line, line] { on_line(line); });
    }
    asio::post(io, [on_line] { on_line(std::nullopt); });
  }).detach();  // blocked in getline until exit; the process ends it
}

// The event loop lives for the whole process: the stdin thread may still post
// to it while a command is shutting down.
asio::io_context& process_io() {
  static auto* io = new asio::io_context;  // intentionally never destroyed
  return *io;
}

// --- a session: node + optional discovery ---------------------------------------------

class Session {
 public:
  Session(Local& local, const Options& opts, std::ostream& out, std::ostream& err)
      : local_(local), opts_(opts), out_(out), err_(err), io_(process_io()) {
    transport::NodeObserver obs;
    obs.on_sas = [this](const transport::SasPrompt& p) { on_sas(p); };
    obs.on_established = [this](const transport::PeerInfo& p) {
      if (on_established) on_established(p);
    };
    obs.on_message = [this](const DeviceId& from, const std::string& text) {
      out_ << "[" << peer_name(from) << "] " << printable(text) << std::endl;
    };
    obs.on_closed = [this](const transport::ClosedInfo& c) {
      if (pending_sas_ && *pending_sas_ == c.link) {
        pending_sas_.reset();
        out_ << "(the pairing attempt ended)" << std::endl;
      }
      if (on_closed) on_closed(c);
    };
    obs.on_transfer = [this](const DeviceId& from, const transfer::TransferEvent& e) {
      if (on_transfer) on_transfer(from, e);
    };
    node_ = std::make_unique<transport::Node>(io_, local.id->key, *local.trust, local.name,
                                              std::move(obs));
  }

  ~Session() {
    discovery_.reset();
    node_.reset();
  }

  bool listen() {
    const auto ec = node_->listen({asio::ip::address_v4::any(), opts_.port});
    if (ec) {
      err_ << "error: cannot listen on TCP port " << opts_.port << ": " << ec.message() << "\n";
      return false;
    }
    return true;
  }

  void start_discovery(std::uint16_t tcp_port) {
    if (opts_.no_discovery) return;
    discovery::ServiceConfig cfg;
    cfg.listen_port = opts_.discovery_port;
    discovery_ = std::make_unique<discovery::DiscoveryService>(
        io_, discovery::make_announcement(local_.name, local_.id->key.public_key(), tcp_port), cfg,
        [this](const discovery::Announcement& a) { return local_.trust->find_by_key(a.static_key) != nullptr; });
    if (const auto ec = discovery_->start()) {
      err_ << "warning: discovery unavailable on UDP port " << opts_.discovery_port << ": "
           << ec.message() << "\n";
      discovery_.reset();
    }
  }

  // Lines typed by the user. Answers a pending SAS question first.
  void on_input(std::optional<std::string> line) {
    if (pending_sas_) {
      const transport::LinkId link = *pending_sas_;
      pending_sas_.reset();
      const bool yes = line && (*line == "y" || *line == "Y" || *line == "yes");
      if (yes) {
        out_ << "Confirmed. Waiting for the other device..." << std::endl;
        node_->confirm_sas(link);
      } else {
        out_ << "Rejected." << std::endl;
        node_->reject_sas(link);
      }
      return;
    }
    if (on_line) on_line(std::move(line));
  }

  std::optional<asio::ip::tcp::endpoint> resolve(const HostPort& hp) {
    asio::ip::tcp::resolver resolver(io_);
    std::error_code ec;
    const auto results = resolver.resolve(hp.host, std::to_string(hp.port), ec);
    if (ec || results.empty()) {
      err_ << "error: cannot resolve " << hp.host << ": " << ec.message() << "\n";
      return std::nullopt;
    }
    return results.begin()->endpoint();
  }

  std::string peer_name(const DeviceId& id) const {
    if (const auto* r = local_.trust->find(id)) return printable(r->name);
    return label(id);
  }

  int run() {
    io_.restart();
    auto guard = asio::make_work_guard(io_);
    io_.run();
    return exit_code_;
  }

  void finish(int code, std::chrono::milliseconds linger = 0ms) {
    exit_code_ = code;
    if (linger == 0ms) {
      io_.stop();
      return;
    }
    auto timer = std::make_shared<asio::steady_timer>(io_, linger);  // let CLOSE go out
    timer->async_wait([this, timer](const std::error_code&) { io_.stop(); });
  }

  asio::io_context& io() { return io_; }
  transport::Node& node() { return *node_; }
  discovery::DiscoveryService* discovery() { return discovery_.get(); }
  Local& local() { return local_; }

  std::function<void(const transport::PeerInfo&)> on_established;
  std::function<void(const transport::ClosedInfo&)> on_closed;
  std::function<void(std::optional<std::string>)> on_line;
  std::function<void(const DeviceId&, const transfer::TransferEvent&)> on_transfer;

 private:
  void on_sas(const transport::SasPrompt& p) {
    out_ << "\nPairing with \"" << printable(p.name) << "\" (" << label(p.device_id) << ")\n"
         << "\n    Verification code:  " << p.sas << "\n\n";
    if (!p.same_name_as.empty()) {
      out_ << "WARNING: you already trust a different device named \"" << printable(p.name)
           << "\" (" << label(p.same_name_as.front()) << ").\n"
           << "This may be a new installation of it, or an impostor. Confirming replaces it.\n\n";
    }
    out_ << "Compare it with the code on the other device.\n"
         << "Do both screens show the same code? [y/N] " << std::flush;
    pending_sas_ = p.link;
  }

  Local& local_;
  const Options& opts_;
  std::ostream& out_;
  std::ostream& err_;
  asio::io_context& io_;
  std::unique_ptr<transport::Node> node_;
  std::unique_ptr<discovery::DiscoveryService> discovery_;
  std::optional<transport::LinkId> pending_sas_;
  int exit_code_ = kExitFailed;
};

// --- commands -------------------------------------------------------------------------

// Addresses another device can use to reach this one: physical interfaces, or
// every interface when there is no physical one.
std::vector<discovery::LocalInterface> reachable_interfaces() {
  auto all = discovery::local_ipv4_interfaces();
  std::vector<discovery::LocalInterface> physical;
  for (const auto& i : all) {
    if (!i.is_virtual) physical.push_back(i);
  }
  return physical.empty() ? all : physical;
}

std::string with_port(const asio::ip::address_v4& a, std::uint16_t port) {
  return port == kDefaultPort ? a.to_string() : a.to_string() + ":" + std::to_string(port);
}

int cmd_id(const Options& opts, std::ostream& out, std::ostream& err) {
  auto local = open_local(opts, err);
  if (!local) return kExitFailed;
  if (local->created) out << "Created a new device identity.\n";
  out << "Device name: " << local->name << "\n"
      << "Device ID:   " << label(local->id->device_id) << "\n"
      << "Full ID:     " << identity::to_hex(local->id->device_id) << "\n"
      << "Data:        " << local->data_dir.string() << "\n"
      << "Paired:      " << local->trust->peers().size() << " device(s)\n";
  const auto ifaces = reachable_interfaces();
  for (std::size_t n = 0; n < ifaces.size(); ++n) {
    out << (n == 0 ? "Address:     " : "             ") << ifaces[n].address.to_string() << "  ("
        << printable(ifaces[n].name) << ")\n";
  }
  return kExitOk;
}

int cmd_pair_listen(const Options& opts, std::ostream& out, std::ostream& err) {
  auto local = open_local(opts, err);
  if (!local) return kExitFailed;
  Session s(*local, opts, out, err);
  if (!s.listen()) return kExitFailed;
  s.start_discovery(s.node().port());
  s.node().open_pairing_window();
  if (s.discovery()) s.discovery()->set_pairing_open(true);
  out << "Pairing window open for 5 minutes on TCP port " << s.node().port() << ".\n"
      << "This device: \"" << local->name << "\" (" << label(local->id->device_id) << ")\n"
      << "On the other device run:\n";
  // Command and note columns, aligned.
  std::vector<std::pair<std::string, std::string>> hints;
  if (s.discovery()) hints.emplace_back("2link pair", "finds this device on the network");
  const auto ifaces = reachable_interfaces();
  if (ifaces.empty()) hints.emplace_back("2link pair <this computer's address>", "");
  for (const auto& i : ifaces) {
    hints.emplace_back("2link pair " + with_port(i.address, s.node().port()), printable(i.name));
  }
  std::size_t width = 0;
  for (const auto& h : hints) width = std::max(width, h.first.size());
  for (const auto& [cmd, note] : hints) {
    out << "  " << cmd;
    if (!note.empty()) out << std::string(width - cmd.size() + 2, ' ') << "(" << note << ")";
    out << "\n";
  }
  out << "Press Enter on an empty line to cancel.\n" << std::flush;

  asio::steady_timer window(s.io(), connection::kPairWindow);
  window.async_wait([&](const std::error_code& ec) {
    if (ec) return;
    out << "The pairing window closed." << std::endl;
    s.finish(kExitFailed);
  });
  bool paired = false;
  s.on_established = [&](const transport::PeerInfo& p) {
    if (!p.paired) return;
    paired = true;
    out << "Paired with \"" << printable(p.name) << "\" (" << label(p.device_id) << ")." << std::endl;
    s.finish(kExitOk, 300ms);
  };
  s.on_closed = [&](const transport::ClosedInfo& c) {
    if (paired) return;        // the link closing while we exit is not a failure
    if (!c.device_id) return;  // refused before the handshake finished: nothing to tell
    out << "Pairing attempt failed: " << reason_text(c) << std::endl;
  };
  s.on_line = [&](std::optional<std::string> line) {
    if (line && !line->empty()) {
      out << "(no pairing request yet; press Enter on an empty line to cancel)" << std::endl;
      return;
    }
    out << "Cancelled." << std::endl;
    s.finish(kExitFailed);
  };
  read_stdin(s.io(), [&](std::optional<std::string> line) { s.on_input(std::move(line)); });
  return s.run();
}

const char* status_tag(discovery::DeviceStatus status) {
  switch (status) {
    case discovery::DeviceStatus::kPaired: return "paired";
    case discovery::DeviceStatus::kUnverified: return "unverified";
    case discovery::DeviceStatus::kUnverifiedNameClash:
      return "unverified - WARNING: uses the name of a paired device";
  }
  return "unverified";
}

// Devices announcing an open pairing window (§8.1), in table order.
std::vector<discovery::DiscoveredDevice> ready_to_pair(const discovery::DiscoveryService& d) {
  std::vector<discovery::DiscoveredDevice> result;
  for (auto& dev : d.table().devices(discovery::Clock::now())) {
    if (dev.announcement.pairing_open) result.push_back(std::move(dev));
  }
  return result;
}

// `pair` without an address waits this long for listeners: at least kMin to
// collect several, at most kMax (one announcement interval plus margin).
constexpr auto kPairScanMin = 1500ms;
constexpr auto kPairScanMax = 6s;

int cmd_pair_connect(const std::string& target, const Options& opts, std::ostream& out,
                     std::ostream& err) {
  auto local = open_local(opts, err);
  if (!local) return kExitFailed;
  if (target.empty() && opts.no_discovery) {
    err << "error: 'pair' without an address needs discovery; give the address instead\n";
    return kExitFailed;
  }
  Session s(*local, opts, out, err);

  bool paired = false;
  s.on_established = [&](const transport::PeerInfo& p) {
    if (!p.paired) return;
    paired = true;
    out << "Paired with \"" << printable(p.name) << "\" (" << label(p.device_id) << ")." << std::endl;
    s.finish(kExitOk, 300ms);
  };
  s.on_closed = [&](const transport::ClosedInfo& c) {
    if (paired) return;  // the link closing while we exit is not a failure
    out << "Pairing failed: " << reason_text(c) << std::endl;
    if (!c.device_id) {
      out << "(Is \"2link pair --listen\" running on the other device?)" << std::endl;
    }
    s.finish(kExitFailed);
  };
  auto connect = [&](const asio::ip::tcp::endpoint& ep, const std::string& shown) {
    out << "Connecting to " << shown << "..." << std::endl;
    s.on_line = [](std::optional<std::string>) {};
    s.node().pair(ep);
  };

  asio::steady_timer poll(s.io());
  std::vector<discovery::DiscoveredDevice> offered;
  std::function<void()> scan;
  const auto pick = [&](std::size_t index) {
    const auto& d = offered[index];
    std::error_code ec;
    const auto addr = asio::ip::make_address(d.address, ec);
    if (ec) {
      out << "Pairing failed: bad address " << printable(d.address) << std::endl;
      s.finish(kExitFailed);
      return;
    }
    connect({addr, d.announcement.tcp_port}, d.address + ":" + std::to_string(d.announcement.tcp_port));
  };

  if (!target.empty()) {
    const auto hp = parse_host_port(target, kDefaultPort);
    const auto ep = s.resolve(*hp);
    if (!ep) return kExitFailed;
    connect(*ep, hp->host + ":" + std::to_string(ep->port()));
  } else {
    s.start_discovery(opts.port);
    if (!s.discovery()) return kExitFailed;
    out << "Looking for devices with an open pairing window (2link pair --listen)...\n"
        << "Press Enter to cancel." << std::endl;
    s.on_line = [&](std::optional<std::string>) {
      out << "Cancelled." << std::endl;
      s.finish(kExitFailed);
    };
    const auto started = std::chrono::steady_clock::now();
    scan = [&] {
      offered = ready_to_pair(*s.discovery());
      const auto elapsed = std::chrono::steady_clock::now() - started;
      if (elapsed < (offered.empty() ? std::chrono::steady_clock::duration(kPairScanMax)
                                     : std::chrono::steady_clock::duration(kPairScanMin))) {
        poll.expires_after(250ms);
        poll.async_wait([&](const std::error_code& ec) {
          if (!ec) scan();
        });
        return;
      }
      if (offered.empty()) {
        out << "No device with an open pairing window was found.\n"
            << "Run \"2link pair --listen\" on the other device and try again, or give its\n"
            << "address: 2link pair <address>   (\"2link id\" on that device shows it)" << std::endl;
        s.finish(kExitFailed);
        return;
      }
      out << "Devices ready to pair:\n";
      for (std::size_t n = 0; n < offered.size(); ++n) {
        const auto& d = offered[n];
        out << "  " << (n + 1) << ") \"" << printable(d.announcement.device_name) << "\"  "
            << label(d.announcement.device_id) << "  " << printable(d.address) << "  ["
            << status_tag(discovery::classify(d.announcement, *local->trust)) << "]\n";
      }
      if (offered.size() == 1) {
        out << "Pair with it? [Y/n] " << std::flush;
      } else {
        out << "Pair with which device? [1-" << offered.size() << ", Enter to cancel] " << std::flush;
      }
      s.on_line = [&](std::optional<std::string> line) {
        const std::string answer = line.value_or("");
        if (offered.size() == 1) {
          if (line && (answer.empty() || answer == "y" || answer == "Y" || answer == "yes")) {
            pick(0);
          } else {
            out << "Cancelled." << std::endl;
            s.finish(kExitFailed);
          }
          return;
        }
        if (!line || answer.empty()) {
          out << "Cancelled." << std::endl;
          s.finish(kExitFailed);
          return;
        }
        std::size_t choice = 0;
        for (const char c : answer) {
          if (c < '0' || c > '9' || choice > offered.size()) {
            choice = 0;
            break;
          }
          choice = choice * 10 + static_cast<std::size_t>(c - '0');
        }
        if (choice == 0 || choice > offered.size()) {
          out << "Type a number from 1 to " << offered.size() << ", or press Enter to cancel: "
              << std::flush;
          return;
        }
        pick(choice - 1);
      };
    };
    scan();
  }
  read_stdin(s.io(), [&](std::optional<std::string> line) { s.on_input(std::move(line)); });
  return s.run();
}

int cmd_peers(const Options& opts, std::ostream& out, std::ostream& err) {
  auto local = open_local(opts, err);
  if (!local) return kExitFailed;
  const auto& peers = local->trust->peers();
  if (peers.empty()) {
    out << "No paired devices. Pair with: 2link pair --listen / 2link pair <host>\n";
  } else {
    out << "Paired devices:\n";
    for (const auto& r : peers) {
      out << "  " << label(r.device_id) << "  " << printable(r.name) << "  (paired "
          << format_utc(r.first_paired_at) << ")\n";
    }
  }
  if (!opts.scan) return kExitOk;

  if (opts.no_discovery) {
    err << "error: --scan needs discovery\n";
    return kExitFailed;
  }
  Session s(*local, opts, out, err);
  s.start_discovery(opts.port);
  if (!s.discovery()) return kExitFailed;
  out << "Scanning the LAN for " << 6 << " seconds..." << std::endl;
  asio::steady_timer t(s.io(), 6s);
  t.async_wait([&](const std::error_code&) { s.finish(kExitOk); });
  s.run();

  const auto found = s.discovery()->table().devices(discovery::Clock::now());
  if (found.empty()) {
    out << "No devices found.\n";
    return kExitOk;
  }
  out << "Devices on the LAN:\n";
  for (const auto& d : found) {
    out << "  " << label(d.announcement.device_id) << "  " << printable(d.announcement.device_name)
        << "  " << d.address << ":" << d.announcement.tcp_port << "  ["
        << status_tag(discovery::classify(d.announcement, *local->trust))
        << (d.announcement.pairing_open ? ", pairing open" : "") << "]\n";
  }
  return kExitOk;
}

// --- file transfer in chat ---------------------------------------------------------

std::string state_text(const transfer::TransferInfo& t) {
  const bool send = t.direction == transfer::Direction::kSend;
  switch (t.state) {
    case transfer::TransferState::kOffered: return send ? "waiting for the other device" : "waiting for /accept";
    case transfer::TransferState::kQueued: return "queued";
    case transfer::TransferState::kHashes: return "starting";
    case transfer::TransferState::kChunks: return send ? "sending" : "receiving";
    case transfer::TransferState::kFinishing: return "finishing";
  }
  return "";
}

std::string failure_text(const transfer::TransferEvent& e) {
  if (e.connection_lost) return "connection lost";
  std::string text(transfer::to_string(e.reason));
  if (e.by_peer) text += " by the other device";
  return text;
}

// How a transfer that did not complete ended: "rejected", "cancelled by the
// other device", "failed: timed out"...
std::string ending_text(const transfer::TransferEvent& e) {
  if (!e.connection_lost && (e.reason == transfer::TransferReason::kDeclined ||
                             e.reason == transfer::TransferReason::kCancelled)) {
    std::string text = e.reason == transfer::TransferReason::kDeclined ? "rejected" : "cancelled";
    if (e.by_peer) text += " by the other device";
    return text;
  }
  return "failed: " + failure_text(e);
}

// The transfers a command without a number could mean.
std::vector<std::uint32_t> candidates(const std::vector<transfer::TransferInfo>& all, bool incoming_offers_only) {
  std::vector<std::uint32_t> ids;
  for (const auto& t : all) {
    if (incoming_offers_only && (t.direction != transfer::Direction::kReceive ||
                                 t.state != transfer::TransferState::kOffered)) {
      continue;
    }
    ids.push_back(t.stream_id);
  }
  return ids;
}

constexpr auto kProgressInterval = 5s;

int cmd_chat(const std::string& query, const Options& opts, std::ostream& out, std::ostream& err) {
  auto local = open_local(opts, err);
  if (!local) return kExitFailed;
  const PeerMatch m = resolve_peer(*local->trust, query);
  if (m.result != PeerMatch::Result::kFound) {
    err << (m.result == PeerMatch::Result::kNotFound ? "error: no paired device matches \""
                                                     : "error: several paired devices match \"")
        << printable(query) << "\"; see 2link peers\n";
    return kExitFailed;
  }
  const DeviceId peer = m.matches.front()->device_id;
  const std::string name = printable(m.matches.front()->name);

  Session s(*local, opts, out, err);
  std::optional<fs::path> downloads = opts.download_dir ? opts.download_dir : identity::default_download_dir();
  if (!downloads) {
    err << "warning: no Downloads folder found; incoming files will be declined (use --download-dir)\n";
  }
  transport::TransferSettings transfer_settings{true, downloads.value_or(fs::path{})};
  const auto store_status = transfer::TransferStore::open(*local->keystore, local->data_dir / "transfers.bin",
                                                          local->transfers);
  if (store_status == transfer::StoreStatus::kOk) {
    transfer_settings.store = &*local->transfers;
  } else {
    err << "warning: interrupted transfers cannot be resumed (" << transfer::to_string(store_status) << ")\n";
  }
  s.node().set_transfer_settings(std::move(transfer_settings));
  const bool listening = s.listen();  // the peer may connect to us instead
  s.start_discovery(listening ? s.node().port() : opts.port);
  std::optional<asio::ip::tcp::endpoint> fixed;
  if (opts.host) {
    fixed = s.resolve(*parse_host_port(*opts.host, kDefaultPort));
    if (!fixed) return kExitFailed;
  } else if (!s.discovery() && !listening) {
    err << "error: neither listening nor discovering; use --host\n";
    return kExitFailed;
  }

  bool connected = false;
  bool quitting = false;
  std::optional<transport::LinkId> attempt;
  out << "Looking for \"" << name << "\" (" << label(peer) << ")... type /help for commands, /quit to leave."
      << std::endl;

  asio::steady_timer retry(s.io());
  std::function<void()> try_connect = [&] {
    if (!s.node().connected(peer) && !attempt) {
      std::optional<asio::ip::tcp::endpoint> to = fixed;
      if (!to && s.discovery()) {
        if (const auto d = s.discovery()->table().find(peer, discovery::Clock::now())) {
          std::error_code ec;
          const auto addr = asio::ip::make_address(d->address, ec);
          if (!ec) to = asio::ip::tcp::endpoint(addr, d->announcement.tcp_port);
        }
      }
      if (to) attempt = s.node().reconnect(peer, *to);  // pins the trusted key (§4.8)
    }
    retry.expires_after(2s);
    retry.async_wait([&](const std::error_code& ec) {
      if (!ec && !quitting) try_connect();
    });
  };

  s.on_established = [&](const transport::PeerInfo& p) {
    if (p.device_id != peer || p.role != handshake::ConnectionRole::kPrimary) return;
    attempt.reset();
    if (!connected) out << "Connected to \"" << name << "\"." << std::endl;
    connected = true;
  };
  s.on_closed = [&](const transport::ClosedInfo& c) {
    if (attempt && *attempt == c.link) attempt.reset();
    if (connected && !quitting && !s.node().connected(peer)) {
      connected = false;
      out << "Disconnected from \"" << name << "\" (" << reason_text(c) << "). Reconnecting..."
          << std::endl;
    }
  };
  // When data started moving: the sender's ACCEPT, or our /accept.
  std::map<std::uint32_t, std::chrono::steady_clock::time_point> started;
  auto took = [&](std::uint32_t id, std::uint64_t size, bool resumed) {
    const auto it = started.find(id);
    if (it == started.end()) return std::string{};
    const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - it->second).count();
    started.erase(it);
    // A resumed transfer moved only the missing part this time: no speed.
    if (resumed) return ": " + format_size(size) + ", resumed, last part in " + format_duration(secs);
    return ": " + format_size(size) + " in " + format_duration(secs) + ", " + format_rate(size, secs);
  };

  s.on_transfer = [&](const DeviceId& from, const transfer::TransferEvent& e) {
    if (from != peer) return;
    const std::string file = "#" + std::to_string(e.stream_id) + " \"" + printable(e.name) + "\"";
    using K = transfer::TransferEvent::Kind;
    switch (e.kind) {
      case K::kOffered:
        out << "[" << name << "] offers " << file << " (" << format_size(e.size) << "). /accept "
            << e.stream_id << " or /reject " << e.stream_id << std::endl;
        return;
      case K::kResumed:  // accepted before the connection was lost (§3.3.7)
        started[e.stream_id] = std::chrono::steady_clock::now();
        out << "(resuming " << file << ")" << std::endl;
        return;
      case K::kAccepted:
        started[e.stream_id] = std::chrono::steady_clock::now();
        if (e.resumed) {  // offered again after an interruption (§3.3.7)
          out << "(" << file << " resuming, sending what is missing)" << std::endl;
        } else {
          out << "(" << file << " accepted, sending)" << std::endl;
        }
        return;
      case K::kCompleted:
        if (e.direction == transfer::Direction::kReceive && e.final_path.empty()) {
          started.erase(e.stream_id);  // offered again after we finished it (§3.3.7)
          out << "(" << file << " was already received)" << std::endl;
        } else if (e.direction == transfer::Direction::kReceive) {
          out << "(received " << file << took(e.stream_id, e.size, e.resumed) << "; saved as " << printable(e.final_path)
              << ")" << std::endl;
        } else {
          out << "(sent " << file << took(e.stream_id, e.size, e.resumed) << ")" << std::endl;
        }
        return;
      case K::kFailed:
        started.erase(e.stream_id);
        if (e.resumable) {  // kept: it continues on the next connection (§3.3.7)
          const std::string what = e.stream_id == 0 ? "\"" + printable(e.name) + "\"" : file;
          out << "(" << what << " interrupted; it continues when \"" << name << "\" is back)" << std::endl;
        } else if (e.stream_id == 0) {  // failed before it was offered
          out << "(\"" << printable(e.name) << "\" not sent: " << failure_text(e) << ")" << std::endl;
        } else {
          out << "(" << file << " " << ending_text(e) << ")" << std::endl;
        }
        return;
    }
  };

  // Progress of running transfers, when it changed.
  asio::steady_timer progress(s.io());
  std::map<std::uint32_t, std::uint64_t> shown;
  std::function<void()> show_progress = [&] {
    std::map<std::uint32_t, std::uint64_t> now;
    for (const auto& t : s.node().transfers(peer)) {
      if (t.state != transfer::TransferState::kChunks) continue;
      now[t.stream_id] = t.bytes_done;
      const auto it = shown.find(t.stream_id);
      if (it != shown.end() && it->second == t.bytes_done) continue;
      out << "(#" << t.stream_id << " \"" << printable(t.name) << "\" " << format_percent(t.bytes_done, t.size)
          << ", " << format_size(t.bytes_done) << " of " << format_size(t.size) << ")" << std::endl;
    }
    shown = std::move(now);
    progress.expires_after(kProgressInterval);
    progress.async_wait([&](const std::error_code& ec) {
      if (!ec && !quitting) show_progress();
    });
  };
  progress.expires_after(kProgressInterval);
  progress.async_wait([&](const std::error_code& ec) {
    if (!ec && !quitting) show_progress();
  });

  // A command without a number means the only transfer it can apply to.
  auto pick = [&](std::optional<std::uint32_t> id, bool offers_only, const char* command) {
    if (id) return id;
    const auto ids = candidates(s.node().transfers(peer), offers_only);
    if (ids.size() == 1) return std::optional<std::uint32_t>{ids.front()};
    if (ids.empty()) {
      out << (offers_only ? "(no incoming offer)" : "(no transfers)") << std::endl;
    } else {
      out << "(give the transfer number, e.g. " << command << " " << ids.front()
          << "; /transfers lists them)" << std::endl;
    }
    return std::optional<std::uint32_t>{};
  };

  s.on_line = [&](std::optional<std::string> line) {
    const ChatCommand c = line ? parse_chat_line(*line) : ChatCommand{ChatCommand::Kind::kQuit, {}, {}};
    using K = ChatCommand::Kind;
    switch (c.kind) {
      case K::kQuit:
        quitting = true;
        retry.cancel();
        progress.cancel();
        if (s.node().supports_resume(peer)) {
          // §3.3.7: leaving interrupts transfers instead of cancelling them.
          const std::size_t open = s.node().transfers(peer).size() + s.node().preparing(peer);
          if (open != 0) out << "(" << open << " transfer(s) paused; they continue the next time you connect)" << std::endl;
        } else {
          for (const auto& t : s.node().transfers(peer)) static_cast<void>(s.node().cancel_transfer(peer, t.stream_id));
        }
        s.node().disconnect(peer);
        s.finish(kExitOk, 300ms);
        return;
      case K::kHelp: out << chat_help() << std::flush; return;
      case K::kInvalid: out << "(" << c.text << ")" << std::endl; return;
      case K::kMessage: {
        if (c.text.empty()) return;
        if (!s.node().connected(peer)) {
          out << "(not connected; message not sent)" << std::endl;
          return;
        }
        const ErrorCode e = s.node().send_message(peer, c.text);
        if (e != ErrorCode::kNoError) out << "(not sent: " << to_string(e) << ")" << std::endl;
        return;
      }
      case K::kSend: {
        const fs::path path = transfer::path_from_utf8(c.text);
        const auto r = s.node().send_file(peer, path);
        if (r == transport::SendResult::kStarted) {
          out << "(preparing \"" << printable(c.text) << "\")" << std::endl;
        } else {
          out << "(not sent: " << transport::to_string(r) << ")" << std::endl;
        }
        return;
      }
      case K::kAccept:
      case K::kReject: {
        const auto id = pick(c.id, true, c.kind == K::kAccept ? "/accept" : "/reject");
        if (!id) return;
        // Start the clock first: an empty file completes inside accept_transfer().
        if (c.kind == K::kAccept) started[*id] = std::chrono::steady_clock::now();
        const bool ok = c.kind == K::kAccept ? s.node().accept_transfer(peer, *id)
                                             : s.node().reject_transfer(peer, *id);
        if (!ok) {
          if (c.kind == K::kAccept) started.erase(*id);
          out << "(no incoming offer #" << *id << ")" << std::endl;
        }
        return;
      }
      case K::kCancel: {
        if (c.interrupted) {  // /cancel rN: an interrupted transfer, also while offline
          const auto list = s.node().interrupted(peer);
          if (!c.id || *c.id > list.size()) {
            out << "(no interrupted transfer r" << c.id.value_or(0) << "; see /transfers)" << std::endl;
            return;
          }
          const auto& r = list[*c.id - 1].record;
          if (s.node().forget_interrupted(peer, r.direction, r.id)) {
            out << "(\"" << printable(r.name) << "\" dropped; it will not continue)" << std::endl;
          } else {
            out << "(could not drop \"" << printable(r.name) << "\")" << std::endl;
          }
          return;
        }
        const auto id = pick(c.id, false, "/cancel");
        if (id && !s.node().cancel_transfer(peer, *id)) out << "(no transfer #" << *id << ")" << std::endl;
        return;
      }
      case K::kTransfers: {
        const auto all = s.node().transfers(peer);
        const std::size_t preparing = s.node().preparing(peer);
        const auto paused = s.node().interrupted(peer);
        if (all.empty() && preparing == 0 && paused.empty()) out << "(no transfers)\n";
        for (const auto& t : all) {
          out << "  #" << t.stream_id << (t.direction == transfer::Direction::kSend ? "  to    " : "  from  ")
              << "\"" << printable(t.name) << "\"  " << format_size(t.size) << "  "
              << format_percent(t.bytes_done, t.size) << "  " << state_text(t) << "\n";
        }
        if (preparing != 0) out << "  " << preparing << " file(s) being prepared\n";
        const auto now = transfer::unix_seconds(std::chrono::system_clock::now());
        for (std::size_t i = 0; i < paused.size(); ++i) {
          const auto& r = paused[i].record;
          const bool sending = r.direction == transfer::Direction::kSend;
          out << "  r" << (i + 1) << (sending ? "  to    " : "  from  ") << "\"" << printable(r.name) << "\"  "
              << format_size(r.size) << "  interrupted " << format_age(now - r.last_activity) << " ago";
          if (!sending) out << ", " << format_size(paused[i].bytes_kept) << " kept";
          out << "\n";
        }
        if (!paused.empty()) {
          out << "  (interrupted transfers continue when connected; /cancel r<n> drops one)\n";
        }
        out << std::flush;
        return;
      }
    }
  };
  if (const auto paused = s.node().interrupted(peer); !paused.empty()) {
    out << "(" << paused.size() << " interrupted transfer(s) with \"" << name
        << "\" continue when connected; /transfers lists them)" << std::endl;
  }
  try_connect();
  read_stdin(s.io(), [&](std::optional<std::string> line) { s.on_input(std::move(line)); });
  return s.run();
}

}  // namespace

int run(const Command& command, std::ostream& out, std::ostream& err) {
  switch (command.kind) {
    case Command::Kind::kHelp: out << usage(); return kExitOk;
    case Command::Kind::kVersion:
      out << "2link " << library_version() << " (protocol v" << static_cast<int>(kProtocolVersion)
          << ")\n";
      return kExitOk;
    case Command::Kind::kId: return cmd_id(command.options, out, err);
    case Command::Kind::kPairListen: return cmd_pair_listen(command.options, out, err);
    case Command::Kind::kPairConnect:
      return cmd_pair_connect(command.target, command.options, out, err);
    case Command::Kind::kPeers: return cmd_peers(command.options, out, err);
    case Command::Kind::kChat: return cmd_chat(command.target, command.options, out, err);
  }
  return kExitFailed;
}

}  // namespace twolink::cli
