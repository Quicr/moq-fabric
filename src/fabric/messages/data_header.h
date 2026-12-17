// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "fabric/common.h"
#include "subscribe_info.h"
#include <moq/fabric/types.h>

namespace moq::fabric {

    /// Bytes in the fabric header at the start of a node channel stream.
    constexpr uint8_t kChannelHeaderSize = 19;
    /// Bytes in the fabric header at the start of a datagram.
    constexpr uint8_t kDatagramHeaderSize = 22;
    /// Bytes in the fabric header at the start of a new track stream.
    constexpr uint8_t kNewStreamHeaderSize = 27;

    /**
     * @brief Data object to be sent to subscribers
     *
     * @details Data objects are initially enqueued at full size of the object, which may be very large.
     *    They are then sliced and transmitted based on QUIC-transport MTU and other byte limitations. Bytes
     *    are pipelined to relays to avoid hop by hop delays. The edge relay buffers up to the object length
     *     before transmitting to the client. This will change when the MoQT implementation supports pipelining.
     */
    class DataHeader
    {
      public:
        // @note: Header variables vary by type
        uint8_t header_len{ 0 };                 ///< Size of header length in bytes (up to start of payload bytes)
        DataType type{ DataType::kNewStream };   ///< Type of the data object
        SubscribeNodeSetId sns_id{ 0 };          ///< SNS ID used by the peer
        std::uint64_t track_full_name_hash{ 0 }; ///< Full Track name (aka track alias)
        ScopeId scope_id;                        ///< MOQT scope of the track
        NodeIdValueType source_node_id{ 0 };     ///< Channel only; Node that created the channel

        uint8_t priority{ 1 }; ///< Stream only; Priority for new stream
        uint32_t ttl{ 2000 };  ///< Stream only; Time to live in millis for stream objects

        /**
         * @brief Encode data hader into bytes that can be written on the wire
         */
        std::vector<uint8_t> Serialize();

        /**
         * Deserialize read data from the network
         *
         * @param serialized_data
         * @return True if successful, false if not enough data
         * @throws std::invalid_argument when the header length does not fit the data or the type,
         *         or the type is unknown
         */
        bool Deserialize(std::span<uint8_t const> serialized_data);

        DataHeader() = default;
        DataHeader(SubscribeNodeSetId sns_id, std::uint64_t full_name_hash, DataType type);
        DataHeader(std::span<uint8_t const> serialized_data);

        uint32_t SizeBytes() const;

        TrackKey Track() const { return { scope_id, track_full_name_hash }; }

      private:
    };

    std::vector<uint8_t>& operator<<(std::vector<uint8_t>& data, const DataHeader& data_header);

} // namespace moq::fabric