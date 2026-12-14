// File transfer through Nodes over loopback TCP: the bulk connection opened on
// demand, the engine behind it, and the FILE_TRANSFER / TCP_PORT handshake
// fields (spec v0.2 §3.3, §4.3, §6.4).

#include <gtest/gtest.h>

#include <algorithm>

#include "test_files.hpp"
#include "test_node.hpp"
#include "twolink/transfer/names.hpp"

namespace {

using namespace twolink::test;
using twolink::transfer::TransferEvent;
using twolink::transfer::TransferReason;
using twolink::transport::SendResult;
using twolink::transport::TransferSettings;

using Kind = TransferEvent::Kind;

const TransferEvent* find(const TestNode& n, Kind kind) { return find_event(n, kind); }

std::size_t bulk_links(const TestNode& n) {
  return static_cast<std::size_t>(std::count_if(n.established.begin(), n.established.end(),
                                                [](const PeerInfo& p) { return p.role == ConnectionRole::kBulk; }));
}

void receive_into(TestNode& n) { n.node->set_transfer_settings(TransferSettings{true, n.dir / "downloads"}); }

TEST_F(NodeTest, SendFileEndToEnd) {  // §3.3.1
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  a.listen();
  pair(a, b);
  receive_into(a);
  ASSERT_TRUE(b.node->supports_transfer(a.id()));

  const std::size_t size = 3 * 262'144 + 1234;  // three full chunks and a short one
  const fs::path src = write_file(b.dir / "out" / "report.bin", size);
  ASSERT_EQ(b.node->send_file(a.id(), src), SendResult::kStarted);

  ASSERT_TRUE(run_until([&] { return find(a, Kind::kOffered) != nullptr; }));
  const TransferEvent offered = *find(a, Kind::kOffered);
  EXPECT_EQ(offered.name, "report.bin");
  EXPECT_EQ(offered.size, size);
  EXPECT_EQ(bulk_links(b), 1u);  // b opened the bulk connection to a's listening port

  ASSERT_TRUE(a.node->accept_transfer(b.id(), offered.stream_id));
  ASSERT_TRUE(run_until([&] { return find(a, Kind::kCompleted) && find(b, Kind::kCompleted); }));
  ASSERT_NE(find(b, Kind::kAccepted), nullptr);
  const fs::path got = twolink::transfer::path_from_utf8(find(a, Kind::kCompleted)->final_path);
  EXPECT_EQ(read_file(got), pattern(size));
  EXPECT_TRUE(a.node->transfers(b.id()).empty());
  EXPECT_TRUE(b.node->transfers(a.id()).empty());
  EXPECT_EQ(find(a, Kind::kFailed), nullptr);
  EXPECT_EQ(find(b, Kind::kFailed), nullptr);
}

TEST_F(NodeTest, PrimaryResponderAsksForTheBulkConnection) {  // v0.2.1 §6.4 BULK_REQUEST
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  a.listen();  // b does not listen: a could not dial it
  pair(a, b);
  receive_into(b);
  const fs::path src = write_file(a.dir / "out" / "small.txt", 100);

  // a responded to the primary connection, so b (its initiator) opens the bulk one.
  ASSERT_EQ(a.node->send_file(b.id(), src), SendResult::kStarted);
  ASSERT_TRUE(run_until([&] { return find(b, Kind::kOffered) != nullptr; }));
  EXPECT_EQ(bulk_links(a), 1u);
  ASSERT_TRUE(b.node->accept_transfer(a.id(), find(b, Kind::kOffered)->stream_id));
  ASSERT_TRUE(run_until([&] { return find(b, Kind::kCompleted) && find(a, Kind::kCompleted); }));
  EXPECT_EQ(read_file(twolink::transfer::path_from_utf8(find(b, Kind::kCompleted)->final_path)), pattern(100));
}

TEST_F(NodeTest, BulkFromThePrimaryResponderIsRefused) {  // v0.2.1 §6.4
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  a.listen();
  b.listen();
  pair(a, b);  // b initiated the primary
  const std::size_t before = b.closed_with(ErrorCode::kProtocolError);
  ASSERT_TRUE(a.node->reconnect(b.id(), b.endpoint(), ConnectionRole::kBulk));
  ASSERT_TRUE(run_until([&] { return b.closed_with(ErrorCode::kProtocolError) > before; }));
  EXPECT_FALSE(a.node->bulk_link(b.id()));
  EXPECT_FALSE(b.node->bulk_link(a.id()));
  EXPECT_TRUE(a.node->connected(b.id()));  // the primary is unaffected
}

TEST_F(NodeTest, RejectedOfferFailsOnTheSender) {  // §3.3.2
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  a.listen();
  pair(a, b);
  receive_into(a);
  ASSERT_EQ(b.node->send_file(a.id(), write_file(b.dir / "out" / "x.bin", 10)), SendResult::kStarted);
  ASSERT_TRUE(run_until([&] { return find(a, Kind::kOffered) != nullptr; }));
  ASSERT_TRUE(a.node->reject_transfer(b.id(), find(a, Kind::kOffered)->stream_id));
  ASSERT_TRUE(run_until([&] { return find(b, Kind::kFailed) != nullptr; }));
  EXPECT_EQ(find(b, Kind::kFailed)->reason, TransferReason::kDeclined);
  EXPECT_TRUE(find(b, Kind::kFailed)->by_peer);
  EXPECT_TRUE(fs::is_empty(a.dir / "downloads"));
}

TEST_F(NodeTest, PeerWithoutFileTransferGetsNoOffer) {  // F10, §3.3.1
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  a.node->set_transfer_settings(TransferSettings{false, {}});  // a acts like a v0.1 device
  a.listen();
  pair(a, b);
  EXPECT_FALSE(b.node->supports_transfer(a.id()));
  EXPECT_EQ(b.node->send_file(a.id(), write_file(b.dir / "out" / "x.bin", 10)), SendResult::kPeerTooOld);
  settle();
  EXPECT_EQ(bulk_links(a), 0u);
  EXPECT_EQ(bulk_links(b), 0u);
  EXPECT_TRUE(a.transfers.empty());
}

TEST_F(NodeTest, LosingThePrimaryFailsOpenTransfers) {  // §3.3.1, §6.4
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  a.listen();
  pair(a, b);
  receive_into(a);
  ASSERT_EQ(b.node->send_file(a.id(), write_file(b.dir / "out" / "big.bin", 8 * 1024 * 1024)),
            SendResult::kStarted);
  ASSERT_TRUE(run_until([&] { return find(a, Kind::kOffered) != nullptr; }));
  ASSERT_TRUE(a.node->accept_transfer(b.id(), find(a, Kind::kOffered)->stream_id));
  b.node->disconnect(a.id());  // closing the primary closes the bulk connection

  ASSERT_TRUE(run_until([&] { return find(a, Kind::kFailed) && find(b, Kind::kFailed); }));
  EXPECT_EQ(find(a, Kind::kCompleted), nullptr);
  EXPECT_EQ(find(b, Kind::kCompleted), nullptr);
  EXPECT_TRUE(find(a, Kind::kFailed)->connection_lost);
  EXPECT_TRUE(find(b, Kind::kFailed)->connection_lost);
  settle();
  EXPECT_TRUE(fs::is_empty(a.dir / "downloads"));  // the partial file is deleted
}

TEST_F(NodeTest, SendFileChecksTheFileFirst) {
  TestNode a(io_, "alpha");
  TestNode b(io_, "beta");
  a.listen();
  pair(a, b);
  EXPECT_EQ(b.node->send_file(a.id(), b.dir / "missing.bin"), SendResult::kNotFound);
  fs::create_directories(b.dir / "folder");
  EXPECT_EQ(b.node->send_file(a.id(), b.dir / "folder"), SendResult::kNotRegular);
  TestNode c(io_, "gamma");
  EXPECT_EQ(c.node->send_file(a.id(), write_file(c.dir / "x.bin", 1)), SendResult::kNotConnected);
}

}  // namespace
