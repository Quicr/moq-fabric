// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "cityhash.h"

#include <moq/fabric/types.h>

#include <compare>
#include <cstdint>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace moq::fabric {

    /**
     * @brief Namespace tuples, hashed the same way as a MoQ track namespace
     */
    class NameSpace
    {
      public:
        NameSpace() = default;

        explicit NameSpace(const std::vector<std::vector<uint8_t>>& entries) { Assign(entries); }

        explicit NameSpace(std::span<const std::span<const uint8_t>> entries)
        {
            std::vector<std::vector<uint8_t>> owned;
            owned.reserve(entries.size());
            for (const auto& entry : entries) {
                owned.emplace_back(entry.begin(), entry.end());
            }
            Assign(owned);
        }

        template<typename... S, std::enable_if_t<std::is_same_v<std::common_type_t<S...>, std::string>, bool> = true>
        explicit NameSpace(S&&... entries)
        {
            std::vector<std::vector<uint8_t>> owned;
            owned.reserve(sizeof...(S));
            (owned.emplace_back(entries.begin(), entries.end()), ...);
            Assign(std::move(owned));
        }

        NameSpace(const NameSpace& other) { Assign(other.entries_); }
        NameSpace& operator=(const NameSpace& other)
        {
            if (this != &other) {
                Assign(other.entries_);
            }
            return *this;
        }
        NameSpace(NameSpace&& other) noexcept { Assign(other.entries_); }
        NameSpace& operator=(NameSpace&& other) noexcept
        {
            if (this != &other) {
                Assign(other.entries_);
            }
            return *this;
        }

        const std::vector<std::span<const uint8_t>>& GetEntries() const noexcept { return spans_; }
        const std::vector<uint64_t>& GetHashes() const noexcept { return hashes_; }
        std::size_t size() const noexcept { return bytes_.size(); }

        /// Ordered hash of the tuples.
        ///
        /// An empty namespace is the CityHash of zero bytes. One tuple is the
        /// CityHash of that tuple. Each later value is the CityHash of the
        /// previous hash, as 8 big-endian bytes, followed by the next tuple.
        uint64_t Hash() const noexcept { return hash_; }

        friend bool operator==(const NameSpace& lhs, const NameSpace& rhs) noexcept
        {
            return lhs.entries_ == rhs.entries_;
        }

        bool HasSamePrefix(const NameSpace& other) const noexcept
        {
            const auto prefix_size = std::min(hashes_.size(), other.hashes_.size());
            for (std::size_t i = 0; i < prefix_size; ++i) {
                if (hashes_[i] != other.hashes_[i]) {
                    return false;
                }
            }
            return true;
        }

      private:
        void Assign(const std::vector<std::vector<uint8_t>>& entries)
        {
            entries_ = entries;
            bytes_.clear();
            spans_.clear();
            hashes_.clear();
            spans_.reserve(entries_.size());
            hashes_.reserve(entries_.size());
            for (const auto& entry : entries_) {
                bytes_.insert(bytes_.end(), entry.begin(), entry.end());
            }
            std::size_t offset = 0;
            for (const auto& entry : entries_) {
                spans_.emplace_back(bytes_.data() + offset, entry.size());
                hashes_.push_back(hash(std::span<const uint8_t>(entry.data(), entry.size())));
                offset += entry.size();
            }

            if (hashes_.empty()) {
                hash_ = hash(std::span<const uint8_t>{});
                return;
            }

            hash_ = hashes_.front();
            for (std::size_t i = 1; i < spans_.size(); ++i) {
                hash_ = HashPreviousAndTuple(hash_, spans_[i]);
            }
        }

        /// CityHash of `previous` in big-endian followed by `tuple`.
        static uint64_t HashPreviousAndTuple(uint64_t previous, std::span<const uint8_t> tuple)
        {
            std::vector<uint8_t> material(sizeof(previous) + tuple.size());
            for (std::size_t i = 0; i < sizeof(previous); ++i) {
                material[i] = static_cast<uint8_t>(previous >> (56 - (8 * i)));
            }
            for (std::size_t i = 0; i < tuple.size(); ++i) {
                material[sizeof(previous) + i] = tuple[i];
            }
            return hash(std::span<const uint8_t>(material.data(), material.size()));
        }

        std::vector<std::vector<uint8_t>> entries_;
        std::vector<uint8_t> bytes_;
        std::vector<std::span<const uint8_t>> spans_;
        std::vector<uint64_t> hashes_;
        uint64_t hash_{ hash(std::span<const uint8_t>{}) };
    };

    struct FullName
    {
        NameSpace name_space;
        std::vector<uint8_t> name;
        ScopeId scope_id;
    };

    inline NameSpace ToNamespace(const std::vector<std::vector<uint8_t>>& entries)
    {
        if (entries.empty()) {
            return {};
        }
        return NameSpace(entries);
    }

    inline FullName ToFullName(const TrackName& name)
    {
        return { ToNamespace(name.name_space), name.name, name.scope_id };
    }

    /// Takes any track with a NameSpace `name_space`, a `name`, and a `scope_id`.
    template<typename Track>
    TrackName ToTrackName(const Track& track)
    {
        TrackName out;
        out.name = track.name;
        out.scope_id = track.scope_id;
        for (const auto& entry : track.name_space.GetEntries()) {
            out.name_space.emplace_back(entry.begin(), entry.end());
        }
        return out;
    }

    /// A full-name hash is unique only inside one scope.
    struct TrackKey
    {
        ScopeId scope_id;
        std::uint64_t fullname_hash{ 0 };

        friend std::strong_ordering operator<=>(const TrackKey&, const TrackKey&) = default;
    };

    struct TrackHash
    {
        uint64_t track_namespace_hash{ 0 };
        uint64_t track_name_hash{ 0 };
        uint64_t track_fullname_hash{ 0 };

        TrackHash() = default;

        TrackHash(uint64_t name_space, uint64_t name) noexcept
          : track_namespace_hash{ name_space }
          , track_name_hash{ name }
        {
            hash_combine(track_fullname_hash, track_namespace_hash);
            hash_combine(track_fullname_hash, track_name_hash);
        }

        TrackHash(const NameSpace& name_space, std::span<const uint8_t> name) noexcept
          : TrackHash(name_space.Hash(), hash(name))
        {
        }

        TrackHash(const FullName& full) noexcept
          : TrackHash(full.name_space, full.name)
        {
        }

        explicit TrackHash(const TrackName& name) noexcept
          : TrackHash(NameSpace(name.name_space), std::span<const uint8_t>(name.name.data(), name.name.size()))
        {
        }
    };

} // namespace moq::fabric
