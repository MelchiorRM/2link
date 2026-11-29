#include "twolink/discovery/interfaces.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <string_view>

namespace twolink::discovery {

std::optional<asio::ip::address_v4> LocalInterface::broadcast() const {
  if (prefix_length >= 31) return std::nullopt;
  const std::uint32_t host_mask = prefix_length == 0 ? 0xFFFFFFFFu : (0xFFFFFFFFu >> prefix_length);
  return asio::ip::address_v4(address.to_uint() | host_mask);
}

bool looks_virtual(const std::string& name, const std::string& description) {
  auto lower = [](std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
  };
  const std::string n = lower(name);
  const std::string d = lower(description);
  // Linux interface name prefixes.
  constexpr std::array<std::string_view, 9> prefixes{"docker", "br-",    "veth",   "virbr", "vboxnet",
                                                     "vmnet",  "lxcbr", "cni",    "flannel"};
  for (const auto p : prefixes) {
    if (n.starts_with(p)) return true;
  }
  // Windows friendly names and adapter descriptions.
  constexpr std::array<std::string_view, 6> words{"vethernet", "hyper-v", "virtualbox",
                                                  "vmware",    "wsl",     "virtual adapter"};
  for (const auto w : words) {
    if (n.find(w) != std::string::npos || d.find(w) != std::string::npos) return true;
  }
  return false;
}

void sort_interfaces(std::vector<LocalInterface>& interfaces) {
  std::stable_partition(interfaces.begin(), interfaces.end(),
                        [](const LocalInterface& i) { return !i.is_virtual; });
}

}  // namespace twolink::discovery
