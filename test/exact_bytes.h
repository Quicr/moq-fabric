// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <vector>

// A heap copy with no slack after the last byte, so AddressSanitizer reports any read past the end.
// An empty copy still has a valid pointer.
class ExactBytes
{
  public:
    ExactBytes(std::span<const uint8_t> bytes)
      : size_(bytes.size())
      , data_(new uint8_t[bytes.size()])
    {
        if (size_ != 0) {
            std::memcpy(data_.get(), bytes.data(), size_);
        }
    }

    ExactBytes(std::initializer_list<uint8_t> bytes)
      : ExactBytes(std::vector<uint8_t>(bytes))
    {
    }

    std::span<const uint8_t> span() const { return { data_.get(), size_ }; }

  private:
    std::size_t size_;
    std::unique_ptr<uint8_t[]> data_;
};
