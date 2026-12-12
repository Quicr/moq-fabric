#include <doctest/doctest.h>

#include "exact_bytes.h"
#include "fabric/messages/node_info.h"
#include "fabric/messages/subscribe_node_set.h"

#include <iostream>

TEST_CASE("Serialize Subscribe Node Set")
{
    using namespace moq::fabric;

    SubscribeNodeSet sns;

    sns.id = 0x1234;
    sns.priority = 127;
    sns.nodes.emplace(NodeId().Value("1:1"));
    sns.nodes.emplace(NodeId().Value("200:300"));

    auto net_data = sns.Serialize(false);

    CHECK_EQ(net_data.size(), 23);
    CHECK_EQ(net_data.size(), sns.SizeBytes(false));

    SubscribeNodeSet decoded(net_data);

    CHECK_EQ(sns.id, decoded.id);
    CHECK_EQ(sns.priority, decoded.priority);
    CHECK_EQ(sns.nodes.size(), decoded.nodes.size());

    CHECK_EQ(*sns.nodes.begin(), *decoded.nodes.begin());
}

namespace {
    bool SnsRejects(std::initializer_list<uint8_t> bytes, bool withdraw)
    {
        const ExactBytes wire(bytes);
        try {
            moq::fabric::SubscribeNodeSet decoded(wire.span(), withdraw);
        } catch (const std::exception&) {
            return true;
        }
        return false;
    }
}

TEST_CASE("A subscribe node set that counts more nodes than it carries is rejected")
{
    // id 1, priority 1, 65535 nodes, and no node ids.
    CHECK(SnsRejects({ 0x00, 0x00, 0x00, 0x01, 0x01, 0xFF, 0xFF }, false));
}

TEST_CASE("A subscribe node set shorter than its header is rejected")
{
    CHECK(SnsRejects({}, false));
    CHECK(SnsRejects({ 0x00, 0x00, 0x00, 0x01 }, false));
}

TEST_CASE("A subscribe node set withdraw without an id is rejected")
{
    CHECK(SnsRejects({}, true));
    CHECK(SnsRejects({ 0x00, 0x00 }, true));
}
