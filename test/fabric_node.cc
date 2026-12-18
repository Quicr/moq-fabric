#include <doctest/doctest.h>

#include "exact_bytes.h"
#include "fabric/messages/node_info.h"

#include <iostream>

TEST_CASE("Validate Node ID")
{
    using namespace moq::fabric;

    CHECK_THROWS(NodeId().Value("1234")); // Invalid to not include a colon
    CHECK_THROWS(NodeId().Value("1.70000:1.2"));

    CHECK(51539607586 == NodeId().Value("12:34"));
    CHECK(281483566645282 == NodeId().Value("1.2:34"));
    CHECK_EQ("1234.5678:100.6109", NodeId().Value(347364508091815901));
}

TEST_CASE("Serialize Node Info")
{
    using namespace moq::fabric;

    NodeInfo ni;

    ni.type = NodeType::kEdge;
    ni.id = NodeId().Value("12:34");
    ni.contact = "localhost:1234";
    ni.latitude = 47.6482974;
    ni.longitude = -122.5327124;
    ni.metric = 250;

    ni.path.push_back({ NodeId().Value("1:1"), 54321, 100 });
    ni.path.push_back({ NodeId().Value("2:2"), 12345, 400 });

    std::vector<uint8_t> data;
    data.reserve(10000000);
    data << ni;

    ni.contact = "hello:1234";
    data << ni;

    auto net_data = ni.Serialize();

    CHECK_EQ(net_data.size(), 92);
    CHECK_EQ(ni.SumMetric(), 750);

    NodeInfo decoded_ni(net_data);

    CHECK_EQ(ni.id, decoded_ni.id);

    CHECK_EQ(ni.type, decoded_ni.type);
    CHECK_EQ(ni.contact, decoded_ni.contact);
    CHECK_EQ(ni.longitude, decoded_ni.longitude);
    CHECK_EQ(ni.latitude, decoded_ni.latitude);
    CHECK_EQ(ni.metric, decoded_ni.metric);
    CHECK_EQ(decoded_ni.SumMetric(), 750);

    for (size_t i = 0; i < ni.path.size(); i++) {
        CHECK_EQ(ni.path.at(i).id, decoded_ni.path.at(i).id);
        CHECK_EQ(ni.path.at(i).srtt_us, decoded_ni.path.at(i).srtt_us);
        CHECK_EQ(ni.path.at(i).metric, decoded_ni.path.at(i).metric);
    }
}

namespace {
    std::vector<uint8_t> ValidNodeInfo()
    {
        using namespace moq::fabric;

        NodeInfo ni;
        ni.type = NodeType::kEdge;
        ni.id = NodeId().Value("12:34");
        ni.contact = "abc";
        ni.metric = 250;
        ni.path.push_back({ NodeId().Value("1:1"), 54321, 100 });
        return ni.Serialize();
    }

    bool NodeInfoRejects(std::span<const uint8_t> bytes)
    {
        const ExactBytes wire(bytes);
        try {
            moq::fabric::NodeInfo decoded(wire.span());
        } catch (const std::exception&) {
            return true;
        }
        return false;
    }
}

TEST_CASE("Node info cut short anywhere before the metric is rejected")
{
    const auto valid = ValidNodeInfo();
    // id, type, contact length, "abc", longitude, latitude, metric
    constexpr std::size_t kNoPathSize = 8 + 1 + 1 + 3 + 8 + 8 + 8;

    for (std::size_t length = 0; length < kNoPathSize; ++length) {
        CAPTURE(length);
        CHECK(NodeInfoRejects({ valid.data(), length }));
    }
}

TEST_CASE("Node info with a contact length past the end is rejected")
{
    auto bytes = ValidNodeInfo();
    // One-byte uintvar after id and type. 0x7F claims 127 contact bytes.
    bytes[9] = 0x7F;
    CHECK(NodeInfoRejects(bytes));
}

TEST_CASE("Node info that ends in a partial path item is rejected")
{
    auto bytes = ValidNodeInfo();
    bytes.push_back(0);
    CHECK(NodeInfoRejects(bytes));
}
