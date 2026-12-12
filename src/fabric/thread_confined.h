// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause

#pragma once

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <thread>
#include <utility>

namespace moq::fabric {

    /**
     * @brief A value that only its owning thread may use.
     *
     * @details Every access through Get() or operator-> checks the calling thread and aborts on any
     *      other thread. Other threads post work to the owner. Bind the owner once it is known,
     *      and bind it again when the owner changes, for example when a session reconnects on a
     *      new network thread. An unbound value aborts on every checked access.
     *
     *      The check runs in every build type. Define MOQ_FABRIC_DISABLE_THREAD_CHECKS to remove it.
     */
    template<typename T>
    class ThreadConfined
    {
      public:
        ThreadConfined() = default;

        template<typename... Args>
        explicit ThreadConfined(std::in_place_t, Args&&... args)
          : value_(std::forward<Args>(args)...)
        {
        }

        ThreadConfined(const ThreadConfined&) = delete;
        ThreadConfined& operator=(const ThreadConfined&) = delete;

        void Bind(std::thread::id owner) { owner_.store(owner, std::memory_order_release); }
        void BindToCurrentThread() { Bind(std::this_thread::get_id()); }
        void Unbind() { Bind(std::thread::id{}); }

        bool OnOwnerThread() const
        {
            const auto owner = owner_.load(std::memory_order_acquire);
            return owner != std::thread::id{} && owner == std::this_thread::get_id();
        }

        T& Get()
        {
            Check();
            return value_;
        }

        const T& Get() const
        {
            Check();
            return value_;
        }

        T* operator->() { return &Get(); }
        const T* operator->() const { return &Get(); }

        /// Skips the check. Use it only while no other thread can reach the value, such as after the owner
        /// thread has been joined.
        T& Unchecked() { return value_; }

      private:
        void Check() const
        {
#ifndef MOQ_FABRIC_DISABLE_THREAD_CHECKS
            if (!OnOwnerThread()) {
                std::fputs("moq-fabric: thread-confined value used off its owner thread\n", stderr);
                std::abort();
            }
#endif
        }

        std::atomic<std::thread::id> owner_{};
        T value_{};
    };

} // namespace moq::fabric
