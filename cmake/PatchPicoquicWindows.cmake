# A shared UDP socket serves every connection on an endpoint. On Windows,
# closing one of them completes the pending overlapped receive with ICMP
# or ERROR_OPERATION_ABORTED. picoquic treats every such error except
# WSAECONNRESET as fatal and leaves the packet loop, so the remaining
# connections stop until they idle out.
if(NOT DEFINED SOURCE)
    message(FATAL_ERROR "SOURCE is required")
endif()
if(NOT EXISTS "${SOURCE}")
    message(FATAL_ERROR "picoquic sockloop.c not found at ${SOURCE}")
endif()

file(READ "${SOURCE}" text)
if(text MATCHES "moq-fabric: transient UDP receive")
    return()
endif()

set(start_old [=[            else if (last_error == WSAECONNRESET) {
                /* Ignore the ICMP errors */
                should_retry = 1;
                ret = 0;
            }]=])
set(start_new [=[            else if (last_error == WSAECONNRESET || last_error == WSAENETRESET ||
                last_error == WSAECONNABORTED || last_error == WSAEHOSTUNREACH ||
                last_error == WSAENETUNREACH || last_error == WSAECONNREFUSED ||
                last_error == WSAETIMEDOUT || last_error == WSAEINTR ||
                last_error == ERROR_OPERATION_ABORTED) {
                /* moq-fabric: transient UDP receive. ICMP and a cancelled overlapped
                 * read happen when one connection on a shared socket goes away.
                 * Retry a few times, then let the loop wait again instead of exiting. */
                if (++transient_retries > 8) {
                    ctx->bytes_recv = 0;
                    ret = 0;
                }
                else {
                    should_retry = 1;
                    ret = 0;
                }
            }]=])
set(retry_old [=[    int should_retry;

    do {]=])
set(retry_new [=[    int should_retry;
    int transient_retries = 0;

    do {]=])
set(finish_old [=[        if (ret == WSAECONNRESET) {
            s_ctx->bytes_recv = 0;
            ret = picoquic_win_recvmsg_async_start(s_ctx);
        }]=])
set(finish_new [=[        if (ret == WSAECONNRESET || ret == WSAENETRESET || ret == WSAECONNABORTED ||
            ret == WSAEHOSTUNREACH || ret == WSAENETUNREACH || ret == WSAECONNREFUSED ||
            ret == WSAETIMEDOUT || ret == WSAEINTR || ret == ERROR_OPERATION_ABORTED) {
            /* moq-fabric: transient UDP receive */
            s_ctx->bytes_recv = 0;
            ret = picoquic_win_recvmsg_async_start(s_ctx);
            if (ret != 0) {
                s_ctx->bytes_recv = 0;
                ret = 0;
            }
        }]=])

string(FIND "${text}" "${start_old}" start_at)
string(FIND "${text}" "${retry_old}" retry_at)
string(FIND "${text}" "${finish_old}" finish_at)
if(start_at LESS 0 OR retry_at LESS 0 OR finish_at LESS 0)
    message(FATAL_ERROR "picoquic sockloop.c no longer matches the Windows receive patch")
endif()

string(REPLACE "${retry_old}" "${retry_new}" text "${text}")
string(REPLACE "${start_old}" "${start_new}" text "${text}")
string(REPLACE "${finish_old}" "${finish_new}" text "${text}")
file(WRITE "${SOURCE}" "${text}")
message(STATUS "Patched Windows UDP receive handling in ${SOURCE}")
