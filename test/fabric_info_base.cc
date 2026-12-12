
#include <doctest/doctest.h>
#include <filesystem>
#include <fstream>
#include <random>

#include "fabric/forwarding_base.h"

using namespace std::string_literals;
using moq::fabric::FullName;
using moq::fabric::NameSpace;

std::vector<FullName>
GenerateFullTrackNames(int count)
{
    std::srand(std::time({}));
    std::vector<FullName> full_names;

    for (int i = 0; i < count; i++) {
        const int rvalue = std::rand();
        const auto name = std::to_string(rvalue);
        full_names.push_back({ NameSpace{ "first"s, "second"s, "third"s, "final namespace tuple"s, "r=" + name },
                               { name.begin(), name.end() } });
    }

    return full_names;
}

TEST_CASE("Add/Remove Announces")
{
    using namespace moq::fabric;

    const auto full_names = GenerateFullTrackNames(30);
    std::shared_ptr<ForwardingBase> ib = std::make_shared<ForwardingBase>();

    // Add to info base
    for (const auto& fn : full_names) {
        const auto fn_hash = TrackHash(fn);
        AnnounceInfo ai;
        ai.track.fullname_hash = fn_hash.track_fullname_hash;
        ai.track.name_space = fn.name_space, ai.track.name = fn.name;
        ai.track.source_node_id = 0x12345678;

        ib->AddAnnounce(ai);
    }

    CHECK_EQ(ib->announces_.size(), 30);

    // Remove first and last 5
    for (int i = 0; i < 5; i++) {
        AnnounceInfo ai;
        ai.track.source_node_id = 0x12345678;

        auto fn = full_names.at(i);
        auto fn_hash = TrackHash(fn);

        ai.track.fullname_hash = fn_hash.track_fullname_hash;
        ai.track.name_space = fn.name_space, ai.track.name = fn.name;

        ib->RemoveAnnounce(ai);

        fn = full_names.at(full_names.size() - (i + 1));
        fn_hash = TrackHash(fn);

        ai.track.fullname_hash = fn_hash.track_fullname_hash;
        ai.track.name_space = fn.name_space, ai.track.name = fn.name;

        ib->RemoveAnnounce(ai);
    }

    CHECK_EQ(ib->announces_.size(), 20);

    // Remove from info base
    for (const auto& fn : full_names) {
        const auto fn_hash = TrackHash(fn);
        AnnounceInfo ai;
        ai.track.fullname_hash = fn_hash.track_fullname_hash;
        ai.track.name_space = fn.name_space, ai.track.name = fn.name;
        ai.track.source_node_id = 0x12345678;

        ib->RemoveAnnounce(ai);
    }

    CHECK(ib->announces_.empty());
}

TEST_CASE("Announce withdraw is per session")
{
    using namespace moq::fabric;

    const auto full = FullName{ NameSpace{ "live"s }, { 't' } };
    const auto hash = TrackHash(full);

    AnnounceInfo track;
    track.track.fullname_hash = hash.track_fullname_hash;
    track.track.name_space = full.name_space;
    track.track.name = full.name;
    track.track.source_node_id = 7;
    track.details.flags = 0;

    AnnounceInfo name_space = track;
    name_space.details.flags = 1;

    ForwardingBase base;
    CHECK(base.AddAnnounce(track, 1));
    CHECK_FALSE(base.AddAnnounce(track, 2));
    CHECK_FALSE(base.RemoveAnnounce(track, 1));
    CHECK_EQ(base.announces_.size(), 1);

    CHECK_FALSE(base.RemoveAnnounce(track, 9));
    CHECK(base.RemoveAnnounce(track, 2));
    CHECK(base.announces_.empty());

    CHECK(base.AddAnnounce(track, 1));
    CHECK_FALSE(base.AddAnnounce(track, 2));
    base.DetachAnnounceSession(1);
    CHECK_FALSE(base.announces_.empty());
    CHECK_FALSE(base.RemoveAnnounce(track, 9));
    base.DetachAnnounceSession(2);
    CHECK_FALSE(base.announces_.empty());
    CHECK(base.RemoveAnnounce(track, 3));
    CHECK(base.announces_.empty());

    CHECK(base.AddAnnounce(track, 1));
    CHECK_FALSE(base.AddAnnounce(track, 2));
    base.DetachAnnounceSession(1);
    CHECK(base.RemoveAnnounce(track, 2));
    CHECK(base.announces_.empty());

    CHECK(base.AddAnnounce(track, 1));
    CHECK(base.AddAnnounce(name_space, 2));
    CHECK_FALSE(base.RemoveAnnounce(track, 2));
    CHECK(base.RemoveAnnounce(name_space, 2));
    CHECK_FALSE(base.announces_.empty());
    CHECK(base.RemoveAnnounce(track, 1));
    CHECK(base.announces_.empty());

    CHECK(base.AddAnnounce(track));
    CHECK_FALSE(base.RemoveAnnounce(track, 1));
    CHECK_FALSE(base.announces_.empty());
    CHECK(base.RemoveAnnounce(track));
    CHECK(base.announces_.empty());
}

TEST_CASE("Announces with the same name in two scopes are separate")
{
    using namespace moq::fabric;

    const auto full = FullName{ NameSpace{ "a"s, "b"s, "c"s }, { 't' } };
    const auto hash = TrackHash(full);
    const ScopeId scope_1{ 1 };
    const ScopeId scope_2{ 2 };

    AnnounceInfo scope_a;
    scope_a.track.fullname_hash = hash.track_fullname_hash;
    scope_a.track.name_space = full.name_space;
    scope_a.track.name = full.name;
    scope_a.track.source_node_id = 7;
    scope_a.track.scope_id = scope_1;

    AnnounceInfo scope_b = scope_a;
    scope_b.track.source_node_id = 8;
    scope_b.track.scope_id = scope_2;

    ForwardingBase base;
    CHECK(base.AddAnnounce(scope_a, 1));
    CHECK(base.AddAnnounce(scope_b, 1));
    CHECK_EQ(base.announces_.size(), 2);

    const TrackKey key_1{ scope_1, hash.track_fullname_hash };
    const TrackKey key_2{ scope_2, hash.track_fullname_hash };
    CHECK(base.announces_.at(key_1).contains(7));
    CHECK(base.announces_.at(key_2).contains(8));

    CHECK(base.RemoveAnnounce(scope_a, 1));
    CHECK_FALSE(base.announces_.contains(key_1));
    CHECK(base.announces_.at(key_2).contains(8));

    CHECK(base.RemoveAnnounce(scope_b, 1));
    CHECK(base.announces_.empty());
}

TEST_CASE("Subscribes with the same name in two scopes are separate")
{
    using namespace moq::fabric;

    auto make = [](std::uint64_t scope_id, std::uint16_t seq) {
        SubscribeInfo info;
        info.track.fullname_hash = 0xabc;
        info.track.scope_id = ScopeId{ scope_id };
        info.track.source_node_id = 42;
        info.details.seq = seq;
        return info;
    };
    const TrackKey track_1{ ScopeId{ 1 }, 0xabc };
    const TrackKey track_2{ ScopeId{ 2 }, 0xabc };

    ForwardingBase base;
    CHECK(base.AddSubscribe(make(1, 5)));
    CHECK(base.AddSubscribe(make(2, 1)));
    CHECK_EQ(base.subscribes_.size(), 2);
    CHECK(base.StoredSequence(track_1, 42) == std::optional<std::uint16_t>(5));
    CHECK(base.StoredSequence(track_2, 42) == std::optional<std::uint16_t>(1));
    CHECK_FALSE(base.GetSubscribe(TrackKey{ ScopeId{}, 0xabc }, 42).has_value());

    CHECK(base.RemoveSubscribe(make(1, 6)));
    CHECK_FALSE(base.GetSubscribe(track_1, 42).has_value());
    CHECK(base.GetSubscribe(track_2, 42).has_value());

    const auto rows = base.SequencesFor(42);
    REQUIRE_EQ(rows.size(), 2);
    const auto directory =
      std::filesystem::temp_directory_path() / ("moq-fabric-seq-scope-" + std::to_string(std::rand()));
    std::filesystem::create_directories(directory);
    const auto path = directory / "subscribe-seq";
    REQUIRE(SaveSubscribeSequenceFile(path, rows));
    const auto loaded = LoadSubscribeSequenceFile(path);
    REQUIRE_EQ(loaded.size(), 2);
    CHECK(loaded[0].track == track_1);
    CHECK_EQ(loaded[0].seq, 6);
    CHECK(loaded[1].track == track_2);
    CHECK_EQ(loaded[1].seq, 1);
    std::filesystem::remove_all(directory);
}

TEST_CASE("Purged session reports streams delivered locally")
{
    using namespace moq::fabric;

    ForwardingBase base;
    base.peer_fib_.try_emplace({ 1, 7 });
    base.peer_fib_.try_emplace({ 2, 7 });

    const TrackKey first{ ScopeId{}, 100 };
    const TrackKey second{ ScopeId{ 4 }, 200 };
    CHECK(base.NoteLocalStream(1, 91, first));
    CHECK(base.NoteLocalStream(1, 91, first));
    CHECK(base.NoteLocalStream(1, 92, first));
    CHECK(base.NoteLocalStream(2, 91, second));
    CHECK_FALSE(base.NoteLocalStream(3, 5, TrackKey{ ScopeId{}, 300 }));

    base.ForgetLocalStream(1, 92);

    const auto purged = base.PurgePeerSessionInfo(1);
    REQUIRE(purged.streams.size() == 1);
    CHECK(purged.streams[0].stream_id == 91);
    CHECK(purged.streams[0].track == first);
    CHECK(base.peer_fib_.find({ 1, 7 }) == base.peer_fib_.end());
    CHECK(base.PurgePeerSessionInfo(1).streams.empty());

    const auto other = base.PurgePeerSessionInfo(2);
    REQUIRE(other.streams.size() == 1);
    CHECK(other.streams[0].stream_id == 91);
    CHECK(other.streams[0].track == second);
}

namespace {
    moq::fabric::SubscribeInfo Subscribe(std::uint64_t hash, moq::fabric::NodeIdValueType source, std::uint16_t seq)
    {
        moq::fabric::SubscribeInfo info;
        info.track.fullname_hash = hash;
        info.track.source_node_id = source;
        info.details.seq = seq;
        return info;
    }
}

TEST_CASE("Subscribe sequence retention")
{
    using namespace moq::fabric;
    using clock = std::chrono::steady_clock;

    ForwardingBase base;
    const std::uint64_t hash = 0xabc;
    const TrackKey key{ ScopeId{}, hash };
    const NodeIdValueType source = 42;
    const auto now = clock::now();

    CHECK(base.AddSubscribe(Subscribe(hash, source, 5)));
    CHECK_FALSE(base.AddSubscribe(Subscribe(hash, source, 5)));
    CHECK_FALSE(base.AddSubscribe(Subscribe(hash, source, 4)));
    CHECK(base.GetSubscribe(key, source).has_value());

    CHECK_FALSE(base.RemoveSubscribe(Subscribe(hash, source, 4)));
    CHECK_FALSE(base.RemoveSubscribe(Subscribe(hash, source, 5)));
    CHECK(base.GetSubscribe(key, source).has_value());

    CHECK(base.RemoveSubscribe(Subscribe(hash, source, 6)));
    CHECK_FALSE(base.GetSubscribe(key, source).has_value());
    CHECK(base.StoredSequence(key, source) == std::optional<std::uint16_t>(6));
    CHECK_FALSE(base.AddSubscribe(Subscribe(hash, source, 6)));
    CHECK(base.AddSubscribe(Subscribe(hash, source, 7)));

    CHECK(base.AddSubscribe(Subscribe(0xdef, source, 65535)));
    CHECK(base.AddSubscribe(Subscribe(0xdef, source, 0)));
    CHECK_FALSE(base.AddSubscribe(Subscribe(0xdef, source, 65535)));

    base.NoteSourceUnreachable(source, now);
    CHECK_FALSE(base.AddSubscribe(Subscribe(hash, source, 1)));
    CHECK(base.StoredSequence(key, source) == std::optional<std::uint16_t>(7));
    CHECK(base.AddSubscribe(Subscribe(hash, source, 8)));
    base.NoteSourceReachable(source);
    base.ExpireSubscribeSequences(now + std::chrono::seconds(60));
    CHECK(base.StoredSequence(key, source) == std::optional<std::uint16_t>(8));

    base.NoteSourceUnreachable(source, now);
    base.NoteSourceReachable(source);
    base.ExpireSubscribeSequences(now + std::chrono::seconds(60));
    CHECK_FALSE(base.StoredSequence(key, source).has_value());
    CHECK(base.AddSubscribe(Subscribe(hash, source, 1)));
    CHECK(base.StoredSequence(key, source) == std::optional<std::uint16_t>(1));

    CHECK(base.RemoveSubscribe(Subscribe(hash, source, 1), true));
    CHECK_FALSE(base.GetSubscribe(key, source).has_value());
    CHECK(base.StoredSequence(key, source) == std::optional<std::uint16_t>(1));
    CHECK(base.AddSubscribe(Subscribe(hash, source, 1)));
    CHECK(base.GetSubscribe(key, source).has_value());
    CHECK(base.AddSubscribe(Subscribe(hash, source, 2)));

    {
        // A reset to epoch 1 sequence 0 is greater than retained epoch 0 sequence 65535 by the
        // sequence ring alone. The epoch keeps it from being accepted or cancelling retention.
        const NodeIdValueType other = 99;
        const std::uint64_t wrap = 0xe01;
        const TrackKey wrap_key{ ScopeId{}, wrap };
        CHECK(base.AddSubscribe(Subscribe(wrap, other, 65535)));
        auto reset = Subscribe(wrap, other, 0);
        reset.details.epoch = 1;
        base.NoteSourceUnreachable(other, now);
        CHECK_FALSE(base.AddSubscribe(reset));
        CHECK(base.StoredSequence(wrap_key, other) == std::optional<std::uint16_t>(65535));
        CHECK(base.StoredEpoch(wrap_key, other) == std::optional<std::uint16_t>(0));
        base.ExpireSubscribeSequences(now + std::chrono::seconds(60));
        CHECK_FALSE(base.StoredSequence(wrap_key, other).has_value());
        CHECK(base.AddSubscribe(reset));
        CHECK(base.StoredEpoch(wrap_key, other) == std::optional<std::uint16_t>(1));
        CHECK(base.StoredSequence(wrap_key, other) == std::optional<std::uint16_t>(0));

        auto old_epoch = Subscribe(0xe02, other, 1);
        old_epoch.details.epoch = 65535;
        CHECK(base.AddSubscribe(old_epoch));
        auto wrapped_epoch = Subscribe(0xe02, other, 0);
        wrapped_epoch.details.epoch = 0;
        CHECK_FALSE(base.AddSubscribe(wrapped_epoch));
        CHECK(base.StoredEpoch(TrackKey{ ScopeId{}, 0xe02 }, other) == std::optional<std::uint16_t>(65535));
    }

    base.SeedSequence(TrackKey{ ScopeId{}, 0x111 }, source, 9);
    CHECK_FALSE(base.GetSubscribe(TrackKey{ ScopeId{}, 0x111 }, source).has_value());
    CHECK(base.AddSubscribe(Subscribe(0x111, source, 9)));
    CHECK_FALSE(base.AddSubscribe(Subscribe(0x111, source, 9)));
    CHECK_FALSE(base.AddSubscribe(Subscribe(0x111, source, 8)));

    const auto rows = base.SequencesFor(source);
    const auto directory =
      std::filesystem::temp_directory_path() / ("moq-fabric-seq-test-" + std::to_string(std::rand()));
    std::filesystem::create_directories(directory);
    const auto path = directory / "subscribe-seq";
    CHECK(SaveSubscribeSequenceFile(path, rows));
    const auto loaded = LoadSubscribeSequenceFile(path);
    CHECK_EQ(loaded.size(), rows.size());

    {
        std::ofstream stale(path, std::ios::trunc);
        stale << "1 1\n" << hash << " 4\n";
    }
    const auto continued = LoadSubscribeSequenceFile(path);
    CHECK_EQ(continued.size(), 1);
    CHECK_EQ(continued[0].epoch, 0);
    CHECK_EQ(continued[0].seq, 4);
    {
        std::ofstream current(path, std::ios::trunc);
        current << "2 1\n" << hash << " 7 4\n";
    }
    const auto with_epoch = LoadSubscribeSequenceFile(path);
    CHECK_EQ(with_epoch.size(), 1);
    CHECK(with_epoch[0].track == key);
    CHECK_EQ(with_epoch[0].epoch, 7);
    CHECK_EQ(with_epoch[0].seq, 4);
    std::filesystem::remove_all(directory);
}
