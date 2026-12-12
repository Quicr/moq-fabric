// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause

#include "info_base.h"
#include "wire.h"

#include <stdexcept>

namespace moq::fabric {
    using wire::Append;
    using wire::Read;

    template<>
    SubscribeInfo::InfoBase(std::span<const uint8_t> serialized_data)
    {
        auto it = serialized_data.begin();
        const auto end = serialized_data.end();

        details.epoch = Read<uint16_t>(it, end);
        details.seq = Read<uint16_t>(it, end);
        track.source_node_id = Read<uint64_t>(it, end);
        track.scope_id = ScopeId{ Read<uint64_t>(it, end) };

        details.track_hash.track_namespace_hash = Read<uint64_t>(it, end);
        details.track_hash.track_name_hash = Read<uint64_t>(it, end);
        details.track_hash.track_fullname_hash = Read<uint64_t>(it, end);
        track.fullname_hash = details.track_hash.track_fullname_hash;

        details.priority = Read<uint8_t>(it, end);
        details.delivery_timeout = Read<uint64_t>(it, end);
        details.expires = Read<uint64_t>(it, end);
        details.forward = Read<uint64_t>(it, end);

        if (Read<uint8_t>(it, end) != 0) {
            details.new_group_request_id = Read<uint64_t>(it, end);
        }

        wire::ReadName(it, end, track.name_space, track.name);
    }

    template<>
    uint32_t SubscribeInfo::SizeBytes() const
    {
        return sizeof(details.epoch) + sizeof(details.seq) + sizeof(track.source_node_id) +
               sizeof(track.scope_id.value) + 24 /* namespace, name, and full name hashes */
               + sizeof(details.priority) + sizeof(details.delivery_timeout) + sizeof(details.expires) +
               sizeof(details.forward) + 1 /* new group present */
               + (details.new_group_request_id.has_value() ? sizeof(uint64_t) : 0) +
               wire::NameSize(track.name_space, track.name);
    }

    template<>
    std::vector<uint8_t> SubscribeInfo::Serialize(bool include_common_header, bool withdraw, bool is_origin)
    {
        if (is_origin) {
            if (details.seq < 0xFFFF)
                details.seq++;
            else
                details.seq = 0;
        }

        std::vector<uint8_t> data;
        const auto size = SizeBytes();
        if (include_common_header) {
            wire::WriteHeader(
              data, withdraw ? MsgType::kSubscribeInfoWithdrawn : MsgType::kSubscribeInfoAdvertised, size);
        } else {
            data.reserve(size);
        }

        Append(data, details.epoch);
        Append(data, details.seq);
        Append(data, track.source_node_id);
        Append(data, track.scope_id.value);
        Append(data, details.track_hash.track_namespace_hash);
        Append(data, details.track_hash.track_name_hash);
        Append(data, details.track_hash.track_fullname_hash);
        Append(data, details.priority);
        Append(data, details.delivery_timeout);
        Append(data, details.expires);
        Append(data, details.forward);
        Append(data, static_cast<uint8_t>(details.new_group_request_id.has_value() ? 1 : 0));
        if (details.new_group_request_id.has_value()) {
            Append(data, *details.new_group_request_id);
        }
        wire::AppendName(data, track.name_space, track.name);
        return data;
    }

    template<>
    AnnounceInfo::InfoBase(std::span<const uint8_t> serialized_data)
    {
        auto it = serialized_data.begin();
        const auto end = serialized_data.end();

        track.source_node_id = Read<uint64_t>(it, end);
        track.scope_id = ScopeId{ Read<uint64_t>(it, end) };
        track.fullname_hash = Read<uint64_t>(it, end);
        wire::ReadName(it, end, track.name_space, track.name);

        details.flags = Read<uint8_t>(it, end);
        const auto encoding = Read<uint8_t>(it, end);
        if (!IsEncoding(encoding)) {
            throw std::invalid_argument("announce info encoding is not a known MoQT draft");
        }
        details.encoding = static_cast<Encoding>(encoding);
    }

    template<>
    uint32_t AnnounceInfo::SizeBytes() const
    {
        return sizeof(track.source_node_id) + sizeof(track.scope_id.value) + sizeof(track.fullname_hash) +
               wire::NameSize(track.name_space, track.name) + 2;
    }

    template<>
    std::vector<uint8_t> AnnounceInfo::Serialize(bool include_common_header, bool withdraw) const
    {
        std::vector<uint8_t> data;
        const auto size = SizeBytes();
        if (include_common_header) {
            wire::WriteHeader(
              data, withdraw ? MsgType::kAnnounceInfoWithdrawn : MsgType::kAnnounceInfoAdvertised, size);
        } else {
            data.reserve(size);
        }

        Append(data, track.source_node_id);
        Append(data, track.scope_id.value);
        Append(data, track.fullname_hash);
        wire::AppendName(data, track.name_space, track.name);
        data.push_back(details.flags);
        data.push_back(static_cast<uint8_t>(details.encoding));
        return data;
    }
}
