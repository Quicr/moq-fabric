// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause

#pragma once

#include "fabric/common.h"
#include "fabric/uintvar.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace moq::fabric {

    /// Reads big-endian fields from a received message. A read past the end throws std::out_of_range.
    class ByteReader
    {
      public:
        explicit ByteReader(std::span<const std::uint8_t> data)
          : data_(data)
        {
        }

        std::size_t Remaining() const { return data_.size() - offset_; }
        bool Empty() const { return offset_ == data_.size(); }
        std::size_t Consumed() const { return offset_; }

        std::span<const std::uint8_t> ReadBytes(std::size_t size)
        {
            if (size > Remaining()) {
                throw std::out_of_range("Message truncated");
            }
            const auto bytes = data_.subspan(offset_, size);
            offset_ += size;
            return bytes;
        }

        template<typename T>
        T Read()
        {
            return ValueOf<T>(ReadBytes(sizeof(T)));
        }

        std::uint64_t ReadUintVar()
        {
            if (Empty()) {
                throw std::out_of_range("Message truncated");
            }
            return UintVar(ReadBytes(UintVar::Size(data_[offset_]))).Get();
        }

        std::span<const std::uint8_t> ReadRest() { return ReadBytes(Remaining()); }

      private:
        std::span<const std::uint8_t> data_;
        std::size_t offset_{ 0 };
    };

} // namespace moq::fabric
