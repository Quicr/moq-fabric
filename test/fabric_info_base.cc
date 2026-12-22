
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
    std::vector<FullName> full_names;

    // Names must be distinct. The tests count one prefix entry per name.
    for (int i = 0; i < count; i++) {
        const auto name = std::to_string(i);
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

    // With 30 announces each with a unique full namespace path, we expect 30*5=150 prefix hash keys
    // (each announce has 5 namespace levels, so 5 prefix paths)
    // But after removing duplicates through the set, we get 34 unique prefix hashes
    CHECK_EQ(ib->prefix_lookup_announces_.size(), 34);
    // Verify entries exist
    int total_hashes = 0;
    for (const auto& [_, v] : ib->prefix_lookup_announces_) {
        total_hashes += v.size();
    }
    CHECK_GT(total_hashes, 0);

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

    // After removing 10 announces (first 5 and last 5), we should have 20 left
    // Prefix lookup should still have entries for those 20
    CHECK_GT(ib->prefix_lookup_announces_.size(), 0);
    int total_remaining = 0;
    for (const auto& [_, v] : ib->prefix_lookup_announces_) {
        total_remaining += v.size();
    }
    // Should have at most 20 announces referenced
    CHECK_LE(total_remaining, 20 * 5); // Each announce creates up to 5 prefix hashes

    // Remove from info base
    for (const auto& fn : full_names) {
        const auto fn_hash = TrackHash(fn);
        AnnounceInfo ai;
        ai.track.fullname_hash = fn_hash.track_fullname_hash;
        ai.track.name_space = fn.name_space, ai.track.name = fn.name;
        ai.track.source_node_id = 0x12345678;

        ib->RemoveAnnounce(ai);
    }

    CHECK(ib->prefix_lookup_announces_.empty());
}

TEST_CASE("Prefix match announces")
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

    const auto ns1 = NameSpace{ "first"s, "second"s, "third"s, "final namespace tuple"s, "invalid"s };
    const auto ns2 = NameSpace{ "first"s, "second"s, "third"s };
    const auto ns3 = NameSpace{ "first"s, "second"s };
    const auto ns4 = NameSpace{ "first"s };

    auto result = ib->GetAnnounceIds(ScopeId{}, ns1, {}, false);
    CHECK_EQ(result.size(), 0);

    result = ib->GetAnnounceIds(ScopeId{}, ns2, {}, false);
    CHECK_EQ(result.size(), 1);

    result = ib->GetAnnounceIds(ScopeId{}, ns3, {}, false);
    CHECK_EQ(result.size(), 1);

    result = ib->GetAnnounceIds(ScopeId{}, ns4, {}, false);
    CHECK_EQ(result.size(), 1);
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
    CHECK_EQ(base.GetAnnounceIds(ScopeId{}, full.name_space, full.name, true).size(), 1);
    CHECK_FALSE(base.prefix_lookup_announces_.empty());

    CHECK_FALSE(base.RemoveAnnounce(track, 9));
    CHECK(base.RemoveAnnounce(track, 2));
    CHECK(base.announces_.empty());
    CHECK(base.prefix_lookup_announces_.empty());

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
    CHECK(base.prefix_lookup_announces_.empty());
}

namespace {
    moq::fabric::AnnounceInfo Announce(const moq::fabric::FullName& full, std::uint8_t flags = 0)
    {
        moq::fabric::AnnounceInfo info;
        info.track.fullname_hash = moq::fabric::TrackHash(full).track_fullname_hash;
        info.track.name_space = full.name_space;
        info.track.name = full.name;
        info.track.source_node_id = 7;
        info.details.flags = flags;
        return info;
    }

    moq::fabric::AnnounceInfo At(moq::fabric::AnnounceInfo info, std::uint16_t seq)
    {
        info.details.seq = seq;
        return info;
    }
}

TEST_CASE("An origin withdraw ends every session's copy")
{
    using namespace moq::fabric;

    // An empty track name has the same hash as its namespace, so both kinds share one record.
    const auto full = FullName{ NameSpace{ "live"s }, {} };
    const auto track = Announce(full);
    const auto name_space = Announce(full, 1);

    ForwardingBase base;
    CHECK(base.AddAnnounce(At(track, 1), 1));
    CHECK_FALSE(base.AddAnnounce(At(track, 1), 2));
    // The withdrawal carries the next sequence. It ends the track whichever session brings it first.
    CHECK(base.RemoveAnnounce(At(track, 2), 3));
    CHECK(base.announces_.empty());
    CHECK(base.prefix_lookup_announces_.empty());
    CHECK_FALSE(base.RemoveAnnounce(At(track, 2), 1));
    CHECK_FALSE(base.AddAnnounce(At(track, 1), 2));
    CHECK(base.announces_.empty());

    // Ending the namespace leaves the track, and no session still holds the namespace.
    CHECK(base.AddAnnounce(At(track, 3), 1));
    CHECK(base.AddAnnounce(At(name_space, 1), 1));
    CHECK_FALSE(base.AddAnnounce(At(name_space, 1), 2));
    CHECK_FALSE(base.AddAnnounce(At(track, 3), 2));
    CHECK(base.RemoveAnnounce(At(name_space, 2), 2));
    CHECK(base.GetNamespaceAnnounceIds(ScopeId{}, full.name_space).empty());
    CHECK_FALSE(base.announces_.empty());
    CHECK_FALSE(base.RemoveAnnounce(At(name_space, 2), 1));
    CHECK_FALSE(base.RemoveAnnounce(At(track, 3), 1));
    CHECK(base.RemoveAnnounce(At(track, 3), 2));
    CHECK(base.announces_.empty());

    // Every carrier dropped. The withdrawal reaches this node on a new session.
    CHECK(base.AddAnnounce(At(track, 5), 1));
    base.DetachAnnounceSession(1);
    CHECK(base.RemoveAnnounce(At(track, 6), 4));
    CHECK(base.announces_.empty());
}

TEST_CASE("An older advertisement or withdrawal does not undo a newer one")
{
    using namespace moq::fabric;

    const auto track = Announce(FullName{ NameSpace{ "live"s }, { 't' } });
    const auto other = Announce(FullName{ NameSpace{ "live"s }, { 'u' } });

    ForwardingBase base;
    // The publisher withdraws and announces again. Session 1 brings both before session 2 relays the
    // withdrawal and its copy of the first advertisement arrives.
    CHECK(base.AddAnnounce(At(track, 1), 1));
    CHECK(base.RemoveAnnounce(At(track, 2), 1));
    CHECK(base.AddAnnounce(At(track, 3), 1));
    CHECK_FALSE(base.RemoveAnnounce(At(track, 2), 2));
    CHECK_FALSE(base.AddAnnounce(At(track, 1), 2));
    CHECK_FALSE(base.announces_.empty());

    // A withdrawal can arrive before the advertisement it follows.
    CHECK(base.RemoveAnnounce(At(track, 5), 2));
    CHECK_FALSE(base.AddAnnounce(At(track, 4), 1));
    CHECK(base.announces_.empty());

    // A different epoch is ignored while this one is kept.
    auto reset = At(track, 6);
    reset.details.epoch = 1;
    CHECK_FALSE(base.AddAnnounce(reset, 1));
    CHECK(base.AddAnnounce(At(track, 6), 1));

    // A newer advertisement replaces the sessions that carried the older one.
    CHECK(base.AddAnnounce(At(other, 1), 1));
    CHECK_FALSE(base.AddAnnounce(At(other, 1), 2));
    CHECK(base.AddAnnounce(At(other, 3), 3));
    CHECK_FALSE(base.RemoveAnnounce(At(other, 1), 1));
    CHECK(base.RemoveAnnounce(At(other, 3), 3));
    CHECK(base.GetAnnounceIds(ScopeId{}, other.track.name_space, other.track.name, true).empty());
}

TEST_CASE("A relay's delayed copies of earlier changes do not bring back a withdrawn announce")
{
    using namespace moq::fabric;

    const auto track = Announce(FullName{ NameSpace{ "live"s }, { 't' } });

    // Relay B in a full mesh of origin O (session 1) and relay A (session 2). O publishes, withdraws,
    // publishes again and withdraws again. B handles all of that from O before A's copies arrive.
    ForwardingBase base;
    CHECK(base.AddAnnounce(At(track, 1), 1));
    CHECK(base.RemoveAnnounce(At(track, 2), 1));
    CHECK(base.AddAnnounce(At(track, 3), 1));
    CHECK(base.RemoveAnnounce(At(track, 4), 1));

    // A's stream, in its own order: its copy of the first publication, of the first withdraw, and
    // of the second publication. A has already removed the track on B's relayed second withdraw,
    // so it never relays O's second withdraw to B.
    base.AddAnnounce(At(track, 1), 2);
    base.RemoveAnnounce(At(track, 2), 2);
    base.AddAnnounce(At(track, 3), 2);

    // O's last word was a withdraw, so B must not hold the track.
    CHECK(base.announces_.empty());
}

TEST_CASE("An announce that arrives on a new path after a withdraw is taken")
{
    using namespace moq::fabric;

    const auto track = Announce(FullName{ NameSpace{ "live"s }, { 't' } });

    // Relay B at the end of the chain O - A - B, where A is session 2.
    ForwardingBase base;
    CHECK(base.AddAnnounce(At(track, 1), 2));
    CHECK(base.RemoveAnnounce(At(track, 2), 2));

    // The O - A link drops; A - B stays up. O connects straight to B (session 3) and announces again.
    // A no longer reaches O, so this is the only copy B will ever be sent.
    base.AddAnnounce(At(track, 3), 3);

    // O is publishing, so B must hold the track.
    CHECK_FALSE(base.announces_.empty());
}

TEST_CASE("A publisher's announce sequence moves on with each change")
{
    using namespace moq::fabric;

    const auto full = FullName{ NameSpace{ "live"s }, {} };
    const auto next = [](ForwardingBase& base, AnnounceInfo info, bool withdraw) {
        base.NextAnnounceSequence(info, withdraw);
        if (withdraw) {
            base.RemoveAnnounce(info);
        } else {
            base.AddAnnounce(info);
        }
        return info.details.seq;
    };

    ForwardingBase base;
    base.SetLocalNode(7);
    CHECK_EQ(next(base, Announce(full), false), 1);
    CHECK_EQ(next(base, Announce(full), false), 1);
    CHECK_EQ(next(base, Announce(full, 1), false), 1);
    CHECK_EQ(next(base, Announce(full), true), 2);
    CHECK_EQ(next(base, Announce(full), true), 2);
    CHECK_EQ(next(base, Announce(full), false), 3);

    // The counters are written with the subscribe counters and restored by kind.
    const auto rows = base.SequencesFor(7);
    REQUIRE_EQ(rows.size(), 2);
    const auto directory =
      std::filesystem::temp_directory_path() / ("moq-fabric-seq-announce-" + std::to_string(std::rand()));
    std::filesystem::create_directories(directory);
    const auto path = directory / "subscribe-seq";
    REQUIRE(SaveSubscribeSequenceFile(path, rows));
    const auto loaded = LoadSubscribeSequenceFile(path);
    std::filesystem::remove_all(directory);
    REQUIRE_EQ(loaded.size(), 2);

    ForwardingBase restarted;
    restarted.SetLocalNode(7);
    for (const auto& row : loaded) {
        CHECK_NE(row.announce, 0);
        restarted.SeedAnnounceSequence(row.track, 7, row.announce, row.seq, row.epoch);
    }
    CHECK_EQ(next(restarted, Announce(full), false), 4);
    CHECK_EQ(next(restarted, Announce(full, 1), true), 1);
}

TEST_CASE("An announce sequence is kept until its source has been gone for the retention interval")
{
    using namespace moq::fabric;
    using clock = std::chrono::steady_clock;

    const auto track = Announce(FullName{ NameSpace{ "live"s }, { 't' } });
    const auto other = Announce(FullName{ NameSpace{ "live"s }, { 'u' } });
    const auto now = clock::now();

    ForwardingBase base;
    CHECK(base.AddAnnounce(At(track, 1), 1));
    CHECK(base.RemoveAnnounce(At(track, 2), 1));
    CHECK(base.AddAnnounce(At(other, 5), 1));
    base.NoteSourceUnreachable(7, now);

    base.ExpireSubscribeSequences(now + std::chrono::seconds(10));
    CHECK_FALSE(base.AddAnnounce(At(track, 1), 2));

    // The withdrawal is forgotten. The announce still stored keeps its sequence.
    base.ExpireSubscribeSequences(now + ForwardingBase::kSubscribeSeqRetention);
    CHECK(base.AddAnnounce(At(track, 1), 2));
    CHECK_FALSE(base.AddAnnounce(At(other, 4), 2));
}

TEST_CASE("Announces with the same name in two scopes are separate")
{
    using namespace moq::fabric;

    const auto full = FullName{ NameSpace{ "a"s, "b"s, "c"s }, { 't' } };
    const auto hash = TrackHash(full);
    const ScopeId scope_1{ 1 };
    const ScopeId scope_2{ 2 };
    const ScopeId scope_3{ 3 };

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

    CHECK_EQ(base.GetAnnounceIds(scope_1, full.name_space, full.name, true), std::set<NodeIdValueType>{ 7 });
    CHECK_EQ(base.GetAnnounceIds(scope_2, full.name_space, full.name, true), std::set<NodeIdValueType>{ 8 });
    CHECK(base.GetAnnounceIds(scope_3, full.name_space, full.name, true).empty());

    const auto prefix = NameSpace{ "a"s, "b"s };
    CHECK_EQ(base.GetAnnounceIds(scope_1, prefix, {}, false), std::set<NodeIdValueType>{ 7 });
    CHECK_EQ(base.GetAnnounceIds(scope_2, prefix, {}, false), std::set<NodeIdValueType>{ 8 });
    CHECK(base.GetAnnounceIds(scope_3, prefix, {}, false).empty());

    CHECK(base.RemoveAnnounce(scope_a, 1));
    CHECK(base.GetAnnounceIds(scope_1, prefix, {}, false).empty());
    CHECK_EQ(base.GetAnnounceIds(scope_2, prefix, {}, false), std::set<NodeIdValueType>{ 8 });
    CHECK_EQ(base.GetAnnounceIds(scope_2, full.name_space, full.name, true), std::set<NodeIdValueType>{ 8 });

    CHECK(base.RemoveAnnounce(scope_b, 1));
    CHECK(base.announces_.empty());
    CHECK(base.prefix_lookup_announces_.empty());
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
    const auto s1_91 = base.NextLocalStreamId();
    const auto s1_92 = base.NextLocalStreamId();
    const auto s2_91 = base.NextLocalStreamId();
    CHECK(s1_91 != s1_92);
    CHECK(s1_91 != s2_91);
    CHECK(s1_92 != s2_91);

    CHECK(base.NoteLocalStream(1, 91, first, s1_91));
    CHECK(base.NoteLocalStream(1, 92, first, s1_92));
    CHECK(base.NoteLocalStream(2, 91, second, s2_91));
    CHECK_FALSE(base.NoteLocalStream(3, 5, TrackKey{ ScopeId{}, 300 }, base.NextLocalStreamId()));
    CHECK_FALSE(base.LocalStreamId(3, 5).has_value());

    // The same QUIC stream id on two sessions maps to two local ids.
    CHECK(base.LocalStreamId(1, 91) == s1_91);
    CHECK(base.LocalStreamId(2, 91) == s2_91);

    const auto forgotten = base.ForgetLocalStream(1, 92);
    REQUIRE(forgotten.has_value());
    CHECK(forgotten->local_stream_id == s1_92);
    CHECK(forgotten->track == first);
    CHECK_FALSE(base.ForgetLocalStream(1, 92).has_value());
    CHECK_FALSE(base.LocalStreamId(1, 92).has_value());

    const auto purged = base.PurgePeerSessionInfo(1);
    REQUIRE(purged.streams.size() == 1);
    CHECK(purged.streams[0].local_stream_id == s1_91);
    CHECK(purged.streams[0].track == first);
    CHECK(base.peer_fib_.find({ 1, 7 }) == base.peer_fib_.end());
    CHECK(base.PurgePeerSessionInfo(1).streams.empty());

    const auto other = base.PurgePeerSessionInfo(2);
    REQUIRE(other.streams.size() == 1);
    CHECK(other.streams[0].local_stream_id == s2_91);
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
