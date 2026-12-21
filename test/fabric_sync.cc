// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause

#include <doctest/doctest.h>

#include "fabric/synchronized.h"
#include "fabric/thread_confined.h"

#include <chrono>
#include <future>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

using namespace moq::fabric;

TEST_CASE("Synchronized gives write access under WLock and read access under RLock")
{
    Synchronized<std::map<int, std::string>> table;

    table.WLock()->emplace(1, "one");
    (*table.WLock())[2] = "two";

    const auto locked = table.RLock();
    static_assert(std::is_const_v<std::remove_reference_t<decltype(*locked)>>);
    CHECK(locked->size() == 2);
    CHECK(locked->at(2) == "two");
}

TEST_CASE("Synchronized returns the result of a function run under its lock")
{
    Synchronized<std::vector<int>> values(std::in_place, 3, 7);

    const auto size = values.WithWLock([](auto& v) {
        v.push_back(8);
        return v.size();
    });
    CHECK(size == 4);
    CHECK(values.WithRLock([](const auto& v) { return v.back(); }) == 8);
    CHECK(values.Copy() == std::vector<int>{ 7, 7, 7, 8 });
}

TEST_CASE("Synchronized serializes writers on several threads")
{
    constexpr int kThreads = 8;
    constexpr int kIncrements = 10000;
    Synchronized<int> counter(0);

    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&] {
            for (int i = 0; i < kIncrements; ++i) {
                ++*counter.WLock();
            }
        });
    }
    for (auto& thread : threads) {
        thread.join();
    }

    CHECK(counter.Copy() == kThreads * kIncrements);
}

TEST_CASE("Synchronized with a shared mutex lets readers hold the lock together")
{
    Synchronized<int, std::shared_mutex> value(5);

    const auto first = value.RLock();
    auto second = std::async(std::launch::async, [&] { return *value.RLock(); });
    REQUIRE(second.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
    CHECK(second.get() == 5);
    CHECK(*first == 5);
}

TEST_CASE("A thread-confined value is usable only on the thread bound to it")
{
    ThreadConfined<std::vector<int>> confined;
    CHECK_FALSE(confined.OnOwnerThread());

    confined.BindToCurrentThread();
    CHECK(confined.OnOwnerThread());
    confined->push_back(1);
    CHECK(confined.Get().size() == 1);

    bool other_is_owner = true;
    std::thread([&] { other_is_owner = confined.OnOwnerThread(); }).join();
    CHECK_FALSE(other_is_owner);
}

TEST_CASE("Binding a thread-confined value moves it to the new owner")
{
    ThreadConfined<int> confined(std::in_place, 4);
    confined.BindToCurrentThread();

    bool owner_after_bind = false;
    int seen = 0;
    std::thread([&] {
        confined.BindToCurrentThread();
        owner_after_bind = confined.OnOwnerThread();
        seen = confined.Get();
    }).join();

    CHECK(owner_after_bind);
    CHECK(seen == 4);
    CHECK_FALSE(confined.OnOwnerThread());

    confined.Unbind();
    CHECK_FALSE(confined.OnOwnerThread());
    CHECK(confined.Unchecked() == 4);
}

namespace {
    // Logs the order in which instances are locked. Ids follow construction order.
    struct RecordingMutex
    {
        static inline std::vector<int> log;
        static inline int next_id = 0;

        int id{ next_id++ };
        std::mutex mutex;

        void lock()
        {
            mutex.lock();
            log.push_back(id);
        }
        void unlock() { mutex.unlock(); }
    };
}

TEST_CASE("AcquireLocked locks its arguments in argument order")
{
    Synchronized<int, RecordingMutex> first(1);
    Synchronized<int, RecordingMutex> second(2);
    Synchronized<int, RecordingMutex> third(3);
    const int first_id = RecordingMutex::next_id - 3;
    RecordingMutex::log.clear();

    {
        auto [c, a, b] = AcquireLocked(third, first, second);
        CHECK(*a + *b + *c == 6);
    }
    CHECK(RecordingMutex::log == std::vector<int>{ first_id + 2, first_id, first_id + 1 });
}

TEST_CASE("AcquireLocked takes a read lock for a const argument")
{
    Synchronized<std::vector<int>> writable;
    Synchronized<int, std::shared_mutex> readable(9);

    auto [vec, nine] = AcquireLocked(writable, std::as_const(readable));
    static_assert(!std::is_const_v<std::remove_reference_t<decltype(*vec)>>);
    static_assert(std::is_const_v<std::remove_reference_t<decltype(*nine)>>);
    vec->push_back(*nine);
    CHECK(vec->front() == 9);

    // A shared lock lets another reader in while this one is held.
    auto other = std::async(std::launch::async, [&] { return *readable.RLock(); });
    REQUIRE(other.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
    CHECK(other.get() == 9);
}

TEST_CASE("AcquireLocked gives a consistent view of two values that change together")
{
    constexpr int kTotal = 1000;
    constexpr int kMoves = 20000;
    Synchronized<int> left(kTotal);
    Synchronized<int> right(0);

    auto mover = [&](int step) {
        for (int i = 0; i < kMoves; ++i) {
            auto [l, r] = AcquireLocked(left, right);
            *l -= step;
            *r += step;
        }
    };
    std::thread forward(mover, 1);
    std::thread back(mover, -1);

    int bad_sums = 0;
    for (int i = 0; i < kMoves; ++i) {
        auto [l, r] = AcquireLocked(std::as_const(left), std::as_const(right));
        if (*l + *r != kTotal) {
            ++bad_sums;
        }
    }
    forward.join();
    back.join();

    CHECK(bad_sums == 0);
    CHECK(left.Copy() + right.Copy() == kTotal);
}
