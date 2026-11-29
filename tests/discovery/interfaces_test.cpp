// Local interface list and directed broadcast addresses (spec v0.1.5 §8.1).

#include "twolink/discovery/interfaces.hpp"

#include <gtest/gtest.h>

#include <vector>

namespace {

using namespace twolink::discovery;
using asio::ip::make_address_v4;

LocalInterface iface(const char* addr, unsigned prefix, bool is_virtual = false) {
  LocalInterface i;
  i.address = make_address_v4(addr);
  i.prefix_length = prefix;
  i.is_virtual = is_virtual;
  return i;
}

TEST(Interfaces, DirectedBroadcast) {
  EXPECT_EQ(iface("172.20.10.2", 28).broadcast(), make_address_v4("172.20.10.15"));
  EXPECT_EQ(iface("192.168.1.20", 24).broadcast(), make_address_v4("192.168.1.255"));
  EXPECT_EQ(iface("10.1.2.3", 8).broadcast(), make_address_v4("10.255.255.255"));
  EXPECT_EQ(iface("10.1.2.3", 0).broadcast(), make_address_v4("255.255.255.255"));
  EXPECT_FALSE(iface("10.0.0.1", 31).broadcast());  // point-to-point
  EXPECT_FALSE(iface("10.0.0.1", 32).broadcast());
}

TEST(Interfaces, VirtualAdaptersAreRecognised) {
  EXPECT_TRUE(looks_virtual("vEthernet (WSL (Hyper-V firewall))", "Hyper-V Virtual Ethernet Adapter"));
  EXPECT_TRUE(looks_virtual("vEthernet (Default Switch)", ""));
  EXPECT_TRUE(looks_virtual("Ethernet 3", "VirtualBox Host-Only Ethernet Adapter"));
  EXPECT_TRUE(looks_virtual("docker0", ""));
  EXPECT_TRUE(looks_virtual("veth12ab", ""));
  EXPECT_TRUE(looks_virtual("virbr0", ""));
  EXPECT_FALSE(looks_virtual("Wi-Fi", "Intel(R) Dual Band Wireless-AC 8265"));
  EXPECT_FALSE(looks_virtual("Ethernet", "Intel(R) Ethernet Connection (4) I219-LM"));
  EXPECT_FALSE(looks_virtual("wlan0", ""));
  EXPECT_FALSE(looks_virtual("enp3s0", ""));
}

TEST(Interfaces, PhysicalFirst) {
  std::vector<LocalInterface> v{iface("172.17.96.1", 20, true), iface("172.20.10.2", 28),
                                iface("172.20.16.1", 20, true), iface("192.168.5.4", 24)};
  sort_interfaces(v);
  EXPECT_EQ(v[0].address, make_address_v4("172.20.10.2"));
  EXPECT_EQ(v[1].address, make_address_v4("192.168.5.4"));
  EXPECT_TRUE(v[2].is_virtual);
  EXPECT_TRUE(v[3].is_virtual);
}

TEST(Interfaces, ListHasNoLoopback) {
  const auto list = local_ipv4_interfaces();
  for (const auto& i : list) {
    EXPECT_FALSE(i.address.is_loopback()) << i.name;
    EXPECT_LE(i.prefix_length, 32u);
  }
  // Physical interfaces come before virtual ones.
  bool seen_virtual = false;
  for (const auto& i : list) {
    if (i.is_virtual) seen_virtual = true;
    else EXPECT_FALSE(seen_virtual) << i.name;
  }
}

}  // namespace
