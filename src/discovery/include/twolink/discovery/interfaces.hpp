#pragma once

// This computer's IPv4 network interfaces: the addresses to show for pairing,
// and the per-interface broadcast addresses discovery announces to.
//
// Announcing to 255.255.255.255 is not enough: Windows (and Linux) send a
// limited broadcast out of one interface only, chosen by route metric, which
// is often a virtual adapter (Hyper-V, WSL, Docker) rather than the Wi-Fi or
// Ethernet the other PC is on.

#include <optional>
#include <string>
#include <vector>

#include <asio/ip/address_v4.hpp>

namespace twolink::discovery {

struct LocalInterface {
  std::string name;  // "Wi-Fi", "wlan0", ... (UTF-8)
  asio::ip::address_v4 address;
  unsigned prefix_length = 0;  // 0..32
  // Hyper-V, WSL, Docker, VirtualBox, VMware and similar adapters: shown last
  // and only when there is nothing else.
  bool is_virtual = false;

  // The directed broadcast address, or nothing for /31 and /32 links.
  [[nodiscard]] std::optional<asio::ip::address_v4> broadcast() const;
};

// Up, non-loopback IPv4 interfaces, physical ones first. Empty if the list
// cannot be read.
[[nodiscard]] std::vector<LocalInterface> local_ipv4_interfaces();

// Name-based guess used by local_ipv4_interfaces(); exposed for tests.
[[nodiscard]] bool looks_virtual(const std::string& name, const std::string& description);

// Physical interfaces first, otherwise in input order.
void sort_interfaces(std::vector<LocalInterface>& interfaces);

}  // namespace twolink::discovery
