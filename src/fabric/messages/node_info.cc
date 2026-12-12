// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause

#include "node_info.h"
#include "fabric/byte_reader.h"
#include "fabric/uintvar.h"

#include <cstring>

namespace moq::fabric {

    uint64_t NodeInfo::SumSrtt() const
    {
        uint64_t sum{ 0 };
        for (const auto& item : path) {
            sum += item.srtt_us;
        }

        return sum;
    }

    uint64_t NodeInfo::SumMetric() const
    {
        uint64_t sum = metric;
        for (const auto& item : path) {
            sum += item.metric;
        }

        return sum;
    }

    uint32_t NodeInfo::SizeBytes() const
    {
        return sizeof(id) + sizeof(type) + UintVar(contact.size()).Size() + contact.size() + sizeof(longitude) +
               sizeof(latitude) + sizeof(metric) + (path.size() * sizeof(NodePathItem));
    }

    NodeInfo::NodeInfo(std::span<uint8_t const> serialized_data)
    {
        ByteReader reader(serialized_data);

        id = reader.Read<uint64_t>();
        type = static_cast<NodeType>(reader.Read<uint8_t>());

        const auto contact_len = reader.ReadUintVar();
        if (contact_len > reader.Remaining()) {
            throw std::out_of_range("Node info contact exceeds serialized data");
        }
        const auto contact_bytes = reader.ReadBytes(static_cast<std::size_t>(contact_len));
        contact.assign(contact_bytes.begin(), contact_bytes.end());

        longitude = reader.Read<double>();
        latitude = reader.Read<double>();
        metric = reader.Read<uint64_t>();

        if (reader.Remaining() % sizeof(NodePathItem) != 0) {
            throw std::out_of_range("Node info ends in a partial path item");
        }
        while (!reader.Empty()) {
            NodePathItem item;
            std::memcpy(&item, reader.ReadBytes(sizeof(NodePathItem)).data(), sizeof(NodePathItem));
            path.push_back(item);
        }
    }

    std::vector<uint8_t>& operator<<(std::vector<uint8_t>& data, const NodeInfo& node_info)
    {
        auto id_bytes = BytesOf(node_info.id);
        data.insert(data.end(), id_bytes.rbegin(), id_bytes.rend());

        data.push_back(static_cast<uint8_t>(node_info.type));

        auto contact_len = UintVar(node_info.contact.size());
        data.insert(data.end(), contact_len.begin(), contact_len.end());
        data.insert(data.end(), node_info.contact.begin(), node_info.contact.end());

        auto long_bytes = BytesOf(node_info.longitude);
        data.insert(data.end(), long_bytes.rbegin(), long_bytes.rend());

        auto lat_bytes = BytesOf(node_info.latitude);
        data.insert(data.end(), lat_bytes.rbegin(), lat_bytes.rend());

        auto metric_bytes = BytesOf(node_info.metric);
        data.insert(data.end(), metric_bytes.rbegin(), metric_bytes.rend());

        for (const auto& path_ni : node_info.path) {
            data.insert(data.end(),
                        reinterpret_cast<const uint8_t*>(&path_ni),
                        reinterpret_cast<const uint8_t*>(&path_ni) + sizeof(NodePathItem));
        }

        return data;
    }

    std::vector<uint8_t> NodeInfo::Serialize(bool include_common_header, bool withdraw) const
    {
        std::vector<uint8_t> data;

        if (include_common_header) {
            data.reserve(kCommonHeadersSize + SizeBytes());
            data.push_back(kProtocolVersion);
            uint16_t type = static_cast<uint16_t>(withdraw ? MsgType::kNodeInfoWithdrawn : MsgType::kNodeInfoAdvertise);
            auto type_bytes = BytesOf(type);
            data.insert(data.end(), type_bytes.rbegin(), type_bytes.rend());
            auto ni_size = SizeBytes();
            auto data_len_bytes = BytesOf(ni_size);
            data.insert(data.end(), data_len_bytes.rbegin(), data_len_bytes.rend());
        } else {
            data.reserve(SizeBytes());
        }

        data << *this;
        return data;
    }

}
