#include "twolink/discovery/interfaces.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <cstring>
#include <utility>
#include <vector>

namespace twolink::discovery {

namespace {

std::string utf8(const wchar_t* w) {
  if (w == nullptr || *w == L'\0') return {};
  const int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
  if (n <= 1) return {};
  std::string s(static_cast<std::size_t>(n - 1), '\0');
  WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
  return s;
}

}  // namespace

std::vector<LocalInterface> local_ipv4_interfaces() {
  std::vector<LocalInterface> result;
  constexpr ULONG kFlags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
  ULONG size = 16 * 1024;
  std::vector<unsigned char> buf;
  ULONG rc = ERROR_BUFFER_OVERFLOW;
  for (int attempt = 0; attempt < 3 && rc == ERROR_BUFFER_OVERFLOW; ++attempt) {
    buf.resize(size);
    rc = GetAdaptersAddresses(AF_INET, kFlags, nullptr,
                              reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &size);
  }
  if (rc != NO_ERROR) return result;

  for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()); a != nullptr; a = a->Next) {
    if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
    const std::string name = utf8(a->FriendlyName);
    const bool is_virtual = looks_virtual(name, utf8(a->Description));
    for (auto* u = a->FirstUnicastAddress; u != nullptr; u = u->Next) {
      const SOCKADDR* sa = u->Address.lpSockaddr;
      if (sa == nullptr || sa->sa_family != AF_INET) continue;
      sockaddr_in addr{};
      std::memcpy(&addr, sa, sizeof addr);
      LocalInterface li;
      li.name = name;
      li.address = asio::ip::address_v4(ntohl(addr.sin_addr.s_addr));
      li.prefix_length = u->OnLinkPrefixLength <= 32 ? u->OnLinkPrefixLength : 32;
      li.is_virtual = is_virtual;
      if (li.address.is_loopback() || li.address.is_unspecified()) continue;
      result.push_back(std::move(li));
    }
  }
  sort_interfaces(result);
  return result;
}

}  // namespace twolink::discovery
