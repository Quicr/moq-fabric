// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "fabric/common.h"
#include "fabric/name.h"
#include "fabric/uintvar.h"

#include <algorithm>
#include <span>
#include <stdexcept>
#include <vector>

namespace moq::fabric::wire {

    using Cursor = std::span<const uint8_t>::iterator;

    /// Reads one big-endian integer. Throws std::out_of_range when the message is too short.
    template<typename T>
    T Read(Cursor& it, const Cursor end)
    {
        if (static_cast<std::size_t>(end - it) < sizeof(T)) {
            throw std::out_of_range("Control message truncated");
        }

        const T value = ValueOf<T>({ it, it + static_cast<std::ptrdiff_t>(sizeof(T)) });
        it += sizeof(T);
        return value;
    }

    template<typename T>
    void Append(std::vector<uint8_t>& data, const T& value)
    {
        const auto bytes = BytesOf(value);
        data.insert(data.end(), bytes.rbegin(), bytes.rend());
    }

    /// Reads one varint. Throws std::out_of_range when the message is too short.
    inline uint64_t ReadVarint(Cursor& it, const Cursor end)
    {
        if (it == end || static_cast<std::size_t>(end - it) < UintVar::Size(*it)) {
            throw std::out_of_range("Control message truncated");
        }

        const UintVar value({ it, end });
        it += static_cast<std::ptrdiff_t>(value.Size());
        return value.Get();
    }

    inline void AppendVarint(std::vector<uint8_t>& data, uint64_t value)
    {
        const UintVar encoded(value);
        data.insert(data.end(), encoded.begin(), encoded.end());
    }

    inline void WriteHeader(std::vector<uint8_t>& data, MsgType type, uint32_t size)
    {
        data.reserve(kCommonHeadersSize + size);
        data.push_back(kProtocolVersion);
        Append(data, static_cast<uint16_t>(type));
        Append(data, size);
    }

    /// A common header whose length FinishMessage fills in once the body is written.
    inline std::vector<uint8_t> StartMessage(MsgType type)
    {
        std::vector<uint8_t> data;
        WriteHeader(data, type, 0);
        return data;
    }

    inline std::vector<uint8_t> FinishMessage(std::vector<uint8_t> data)
    {
        const auto length = static_cast<uint32_t>(data.size() - kCommonHeadersSize);
        const auto bytes = BytesOf(length);
        std::copy(bytes.rbegin(), bytes.rend(), data.begin() + 3);
        return data;
    }

    /// Bytes of NAME: the tuple count, each tuple with its length, then the name with its length.
    inline uint32_t NameSize(const NameSpace& name_space, const std::vector<uint8_t>& name)
    {
        return 1 + sizeof(uint16_t) * static_cast<uint32_t>(name_space.GetEntries().size()) +
               static_cast<uint32_t>(name_space.size()) + sizeof(uint16_t) + static_cast<uint32_t>(name.size());
    }

    inline void AppendName(std::vector<uint8_t>& data, const NameSpace& name_space, const std::vector<uint8_t>& name)
    {
        const auto& entries = name_space.GetEntries();
        data.push_back(static_cast<uint8_t>(entries.size()));
        for (const auto& entry : entries) {
            Append(data, static_cast<uint16_t>(entry.size()));
            data.insert(data.end(), entry.begin(), entry.end());
        }

        Append(data, static_cast<uint16_t>(name.size()));
        data.insert(data.end(), name.begin(), name.end());
    }

    inline void ReadName(Cursor& it, const Cursor end, NameSpace& name_space, std::vector<uint8_t>& name)
    {
        const auto num_entries = Read<uint8_t>(it, end);
        std::vector<std::span<const uint8_t>> entries;
        entries.reserve(num_entries);

        for (uint8_t i = 0; i < num_entries; ++i) {
            const auto len = Read<uint16_t>(it, end);
            if (static_cast<std::size_t>(end - it) < len) {
                throw std::out_of_range("Namespace entry exceeds serialized data");
            }

            entries.emplace_back(it, it + len);
            it += len;
        }

        name_space = NameSpace(std::span<const std::span<const uint8_t>>{ entries });

        const auto name_size = Read<uint16_t>(it, end);
        if (static_cast<std::size_t>(end - it) < name_size) {
            throw std::out_of_range("Name exceeds serialized data");
        }

        name.assign(it, it + name_size);
        it += name_size;
    }

} // namespace moq::fabric::wire
