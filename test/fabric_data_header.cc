#include <doctest/doctest.h>

#include "exact_bytes.h"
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

TEST_CASE("Serialize Data Header node channel")
{
    for (const auto type : { DataType::kAppData,
                             DataType::kControlSignaling,
                             DataType::kFetchNewStream,
                             DataType::kFetchExistingStream }) {
        DataHeader data_header;
        data_header.type = type;
        data_header.sns_id = 0x1234;
        data_header.source_node_id = 0x0102030405060708;
        data_header.priority = 7;
        data_header.ttl = 250;

        auto net_data = data_header.Serialize();

        CHECK_EQ(net_data.size(), kChannelHeaderSize);
        CHECK_EQ(net_data[0], kChannelHeaderSize);

        DataHeader decoded(net_data);

        CHECK_EQ(decoded.type, type);
        CHECK_EQ(decoded.sns_id, data_header.sns_id);
        CHECK_EQ(decoded.source_node_id, data_header.source_node_id);
        CHECK_EQ(decoded.priority, data_header.priority);
        CHECK_EQ(decoded.ttl, data_header.ttl);
    }
}

TEST_CASE("A short node channel header is rejected")
{
    DataHeader data_header;
    data_header.type = DataType::kAppData;
    auto net_data = data_header.Serialize();
    net_data[0] = 6;
    net_data.resize(6);

    DataHeader decoded;
    CHECK_THROWS(decoded.Deserialize(net_data));
}

TEST_CASE("A header too short for its type or with an unknown type is rejected")
{
    for (const auto type : { DataType::kDatagram, DataType::kNewStream, DataType::kAppData }) {
        DataHeader data_header;
        data_header.type = type;
        auto net_data = data_header.Serialize();
        net_data[0] = 2;

        DataHeader decoded;
        CHECK_THROWS(decoded.Deserialize(net_data));
    }

    const std::vector<uint8_t> unknown_type{ 2, 0x7f };
    const std::vector<uint8_t> no_type{ 1 };
    const std::vector<uint8_t> past_end{ 30, static_cast<uint8_t>(DataType::kNewStream) };
    DataHeader decoded;
    CHECK_THROWS(decoded.Deserialize(unknown_type));
    CHECK_THROWS(decoded.Deserialize(no_type));
    CHECK_THROWS(decoded.Deserialize(past_end));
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

namespace {
    // Deserialize may report malformed input by throwing or by returning false.
    bool Rejects(std::initializer_list<uint8_t> bytes)
    {
        const ExactBytes wire(bytes);
        try {
            DataHeader header;
            return !header.Deserialize(wire.span());
        } catch (const std::exception&) {
            return true;
        }
    }
}

TEST_CASE("A data header shorter than the fields of its type is rejected")
{
    // A new stream header needs 27 bytes.
    CHECK(Rejects({ 0x02, 0x02 }));
    // A datagram header needs 22 bytes.
    CHECK(Rejects({ 0x02, 0x00 }));
    // The length byte alone does not cover the type.
    CHECK(Rejects({ 0x00 }));
}

TEST_CASE("A data header with an unknown type is rejected")
{
    CHECK(Rejects({ 0x02, 0x7F }));
}
