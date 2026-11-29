#include "twolink/discovery/interfaces.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>

#include <bit>
#include <cstring>
#include <utility>

namespace twolink::discovery {

std::vector<LocalInterface> local_ipv4_interfaces() {
  std::vector<LocalInterface> result;
  ifaddrs* list = nullptr;
  if (getifaddrs(&list) != 0) return result;
  for (const ifaddrs* ifa = list; ifa != nullptr; ifa = ifa->ifa_next) {
    if (ifa->ifa_addr == nullptr || ifa->ifa_addr->sa_family != AF_INET) continue;
    if ((ifa->ifa_flags & IFF_UP) == 0 || (ifa->ifa_flags & IFF_LOOPBACK) != 0) continue;
    sockaddr_in addr{};
    std::memcpy(&addr, ifa->ifa_addr, sizeof addr);
    LocalInterface li;
    li.name = ifa->ifa_name != nullptr ? ifa->ifa_name : "";
    li.address = asio::ip::address_v4(ntohl(addr.sin_addr.s_addr));
    if (ifa->ifa_netmask != nullptr) {
      sockaddr_in mask{};
      std::memcpy(&mask, ifa->ifa_netmask, sizeof mask);
      li.prefix_length = static_cast<unsigned>(std::popcount(ntohl(mask.sin_addr.s_addr)));
    } else {
      li.prefix_length = 32;
    }
    li.is_virtual = looks_virtual(li.name, {});
    result.push_back(std::move(li));
  }
  freeifaddrs(list);
  sort_interfaces(result);
  return result;
}

}  // namespace twolink::discovery
