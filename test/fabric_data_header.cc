#include <doctest/doctest.h>

#include "fabric/messages/data_header.h"

#include <iostream>

using namespace moq::fabric;

TEST_CASE("Serialize Data Header Datagram")
{
    std::string test_data = "This is a test data payload";
    std::vector<uint8_t> data(test_data.begin(), test_data.end());

    DataHeader data_hdr;
    data_hdr.type = DataType::kDatagram;
    data_hdr.sns_id = 0x1234;
    data_hdr.track_full_name_hash = 0xabcdef;
    data_hdr.scope_id = ScopeId{ 0x1122334455667788 };

    auto net_data = data_hdr.Serialize();

    CHECK_EQ(net_data.size(), 22);
    CHECK_EQ(net_data[0], 22);

    DataHeader decoded(net_data);

    CHECK_EQ(data_hdr.type, decoded.type);
    CHECK_EQ(data_hdr.sns_id, decoded.sns_id);
    CHECK_EQ(data_hdr.track_full_name_hash, decoded.track_full_name_hash);
    CHECK_EQ(data_hdr.scope_id, decoded.scope_id);
}

TEST_CASE("Serialize Data Header new stream")
{
    DataHeader data_header;
    data_header.type = DataType::kNewStream;
    data_header.sns_id = 0x1234;
    data_header.priority = 100;
    data_header.ttl = 5000;
    data_header.track_full_name_hash = 0xabcdef;
    data_header.scope_id = ScopeId{ 0x1122334455667788 };

    auto net_data = data_header.Serialize();

    CHECK_EQ(net_data.size(), 27);
    CHECK_EQ(net_data[0], 27);

    DataHeader decoded(net_data);

    CHECK_EQ(data_header.type, decoded.type);
    CHECK_EQ(data_header.sns_id, decoded.sns_id);
    CHECK_EQ(data_header.track_full_name_hash, decoded.track_full_name_hash);
    CHECK_EQ(data_header.scope_id, decoded.scope_id);
    CHECK_EQ(data_header.priority, decoded.priority);
    CHECK_EQ(data_header.ttl, decoded.ttl);
}

TEST_CASE("Serialize Data Header fetch stream")
{
    DataHeader data_header;
    data_header.type = DataType::kFetchNewStream;
    data_header.requester_node_id = 0x1122334455667788;
    data_header.request_id = 0x42;
    data_header.priority = 7;

    auto net_data = data_header.Serialize();

    CHECK_EQ(net_data.size(), 19);
    CHECK_EQ(net_data[0], 19);

    DataHeader decoded(net_data);

    CHECK_EQ(decoded.type, DataType::kFetchNewStream);
    CHECK_EQ(decoded.requester_node_id, data_header.requester_node_id);
    CHECK_EQ(decoded.request_id, data_header.request_id);
    CHECK_EQ(decoded.priority, data_header.priority);
}

TEST_CASE("Serialize Data Header existing stream")
{
    std::string test_data = "This is a test data payload";
    std::vector<uint8_t> data(test_data.begin(), test_data.end());

    DataHeader data_header;
    data_header.type = DataType::kExistingStream;
    data_header.sns_id = 0x1234;
    data_header.priority = 100;
    data_header.ttl = 5000;
    data_header.track_full_name_hash = 0xabcdef;

    auto net_data = data_header.Serialize();

    // Existing stream type produces no serialized data
    CHECK_EQ(net_data.size(), 0);
}
