// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause

#include <doctest/doctest.h>

#include <moq/fabric/types.h>

namespace {
    using namespace moq::fabric;

    // Overrides only the callbacks that predate scopes.
    class SingleScopeDelegate : public Delegate
    {
      public:
        void OnPeerUnsubscribe(std::uint64_t track_hash, bool) override { unsubscribes.push_back(track_hash); }

        void OnPeerNamespace(const std::vector<std::vector<uint8_t>>& name_space, Encoding, bool) override
        {
            namespaces.push_back(name_space);
        }

        void OnPeerData(std::uint64_t,
                        std::uint64_t track_hash,
                        bool,
                        std::optional<std::uint64_t>,
                        std::shared_ptr<const std::vector<uint8_t>>) override
        {
            data.push_back(track_hash);
        }

        void OnPeerStreamClosed(std::uint64_t, std::uint64_t track_hash, std::uint64_t, bool) override
        {
            closed.push_back(track_hash);
        }

        std::vector<std::uint64_t> unsubscribes;
        std::vector<std::vector<std::vector<uint8_t>>> namespaces;
        std::vector<std::uint64_t> data;
        std::vector<std::uint64_t> closed;
    };
}

TEST_CASE("Callbacks without a scope receive scope 0 only")
{
    SingleScopeDelegate app;
    Delegate& delegate = app;
    const std::vector<std::vector<uint8_t>> name_space{ { 'a' } };
    auto bytes = std::make_shared<const std::vector<uint8_t>>(std::vector<uint8_t>{ 1 });

    for (const ScopeId scope_id : { ScopeId{}, ScopeId{ 7 } }) {
        const std::uint64_t hash = 100 + scope_id.value;
        delegate.OnPeerUnsubscribe(scope_id, hash, false);
        delegate.OnPeerNamespace(scope_id, name_space, Encoding::kMoqt18, false);
        delegate.OnPeerData(1, scope_id, hash, true, 5, bytes);
        delegate.OnPeerStreamClosed(1, scope_id, hash, 5, false);
    }

    CHECK_EQ(app.unsubscribes, std::vector<std::uint64_t>{ 100 });
    CHECK_EQ(app.namespaces.size(), 1);
    CHECK_EQ(app.data, std::vector<std::uint64_t>{ 100 });
    CHECK_EQ(app.closed, std::vector<std::uint64_t>{ 100 });
}
