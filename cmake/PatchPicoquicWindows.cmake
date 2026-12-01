# A shared UDP socket serves every connection on an endpoint. On Windows,
# ICMP port-unreachable from one closed peer completes the pending overlapped
# receive. picoquic rearms inside the completion handler and then clears the
# socket event, so that new receive is never observed and every remaining
# connection on the socket stops being read.
if(NOT DEFINED SOURCE)
    message(FATAL_ERROR "SOURCE is required")
endif()
if(NOT EXISTS "${SOURCE}")
    message(FATAL_ERROR "picoquic sockloop.c not found at ${SOURCE}")
endif()

file(READ "${SOURCE}" text)
set(changed FALSE)

if(NOT text MATCHES "moq-fabric: transient UDP receive")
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
    set(changed TRUE)
endif()

if(NOT text MATCHES "moq-fabric: ignore ICMP unreachable")
    set(include_old [=[#include <ws2tcpip.h>]=])
    set(include_new [=[#include <ws2tcpip.h>
#include <mstcpip.h>]=])
    set(ioctl_old [=[    if (ret == 0) {
        s_ctx->supports_udp_send_coalesced = send_coalesced;]=])
    set(ioctl_new [=[    if (ret == 0) {
        /* moq-fabric: ignore ICMP unreachable. One closed peer must not
         * complete the overlapped receive that the other connections share. */
        BOOL report_unreachable = FALSE;
        DWORD unused = 0;
        (void)WSAIoctl(s_ctx->fd, SIO_UDP_CONNRESET, &report_unreachable, sizeof(report_unreachable),
            NULL, 0, &unused, NULL, NULL);
    }

    if (ret == 0) {
        s_ctx->supports_udp_send_coalesced = send_coalesced;]=])
    string(FIND "${text}" "${include_old}" include_at)
    string(FIND "${text}" "${ioctl_old}" ioctl_at)
    if(include_at LESS 0 OR ioctl_at LESS 0)
        message(FATAL_ERROR "picoquic sockloop.c no longer matches the ICMP unreachable patch")
    endif()
    string(REPLACE "${include_old}" "${include_new}" text "${text}")
    string(REPLACE "${ioctl_old}" "${ioctl_new}" text "${text}")
    set(changed TRUE)
endif()

if(NOT text MATCHES "moq-fabric: reset the event before rearming")
    set(reset_old [=[                int ret = picoquic_win_recvmsg_async_finish(&s_ctx[*socket_rank]);
                ResetEvent(s_ctx[*socket_rank].overlap.hEvent);]=])
    set(reset_new [=[                int ret;
                /* moq-fabric: reset the event before rearming. finish() posts the next
                 * receive when the completion is transient, and clearing the event
                 * afterwards drops that completion. */
                ResetEvent(s_ctx[*socket_rank].overlap.hEvent);
                ret = picoquic_win_recvmsg_async_finish(&s_ctx[*socket_rank]);]=])
    string(FIND "${text}" "${reset_old}" reset_at)
    if(reset_at LESS 0)
        message(FATAL_ERROR "picoquic sockloop.c no longer matches the receive rearm patch")
    endif()
    string(REPLACE "${reset_old}" "${reset_new}" text "${text}")
    set(changed TRUE)
endif()

if(changed)
    file(WRITE "${SOURCE}" "${text}")
    message(STATUS "Patched Windows UDP receive handling in ${SOURCE}")
endif()
