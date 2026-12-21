// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause

#pragma once

#include <mutex>
#include <shared_mutex>
#include <type_traits>
#include <utility>

namespace moq::fabric {

    /**
     * @brief A value that is reachable only while its mutex is held.
     *
     * @details WLock() and RLock() return a guard that holds the lock and points at the value.
     *      The lock is released when the guard goes out of scope. RLock() takes a shared lock when
     *      `Mutex` has one, and otherwise locks exclusively and gives const access.
     *
     *      Keep the guard's scope short. Do not call the delegate or wait on another thread while
     *      holding it: collect what to do under the lock and do it after the guard is gone.
     */
    template<typename T, typename Mutex = std::mutex>
    class Synchronized
    {
        static constexpr bool kShared = requires(Mutex& m) { m.lock_shared(); };
        using WriteLock = std::unique_lock<Mutex>;
        using ReadLock = std::conditional_t<kShared, std::shared_lock<Mutex>, std::unique_lock<Mutex>>;

      public:
        template<typename V, typename Lock>
        class Locked
        {
          public:
            Locked(V& value, Lock lock)
              : lock_(std::move(lock))
              , value_(&value)
            {
            }

            V* operator->() const { return value_; }
            V& operator*() const { return *value_; }

          private:
            Lock lock_;
            V* value_;
        };

        Synchronized() = default;

        explicit Synchronized(T value)
          : value_(std::move(value))
        {
        }

        template<typename... Args>
        explicit Synchronized(std::in_place_t, Args&&... args)
          : value_(std::forward<Args>(args)...)
        {
        }

        Synchronized(const Synchronized&) = delete;
        Synchronized& operator=(const Synchronized&) = delete;

        Locked<T, WriteLock> WLock() { return { value_, WriteLock(mutex_) }; }

        Locked<const T, ReadLock> RLock() const { return { value_, ReadLock(mutex_) }; }

        /// Calls `fn(T&)` with the lock held and returns its result.
        template<typename Fn>
        decltype(auto) WithWLock(Fn&& fn)
        {
            WriteLock lock(mutex_);
            return std::forward<Fn>(fn)(value_);
        }

        /// Calls `fn(const T&)` with the lock held and returns its result.
        template<typename Fn>
        decltype(auto) WithRLock(Fn&& fn) const
        {
            ReadLock lock(mutex_);
            return std::forward<Fn>(fn)(value_);
        }

        T Copy() const
        {
            ReadLock lock(mutex_);
            return value_;
        }

      private:
        mutable Mutex mutex_;
        T value_{};
    };

} // namespace moq::fabric
