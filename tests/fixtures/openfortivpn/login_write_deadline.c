/*
 * VPT-37 fixture: the bounded login write (scripts/linux/check-openfortivpn-pinentry.sh,
 * cases 7 and 8).
 *
 * An LD_PRELOAD interposer over the client's bounded-write loop:
 * cases 7 and 8 make the client reach SSL_write of the login with the socket
 * non-blocking — the same state http_send_login_deadline puts it in — and record
 * what they saw, so the gate can prove the wait-control (the client waits for
 * readiness on loopback, the timer fires, the client exits on its own with the
 * deadline category, and the peer receives nothing) and the recovery control
 * (the peer receives the login, the marker proves a retry followed by
 * completion).
 *
 * Restricted to this fixture and enabled only with the fixture variable in the
 * two new cases:
 *
 *   VPNT_LOGIN_WRITE_FIXTURE=stall|retry
 *   VPNT_LOGIN_WRITE_MARK=<path to the marker file>
 *
 *   stall  the first SSL_write returns 0 with SSL_ERROR_WANT_WRITE, and the
 *          poll in the wait loop is intercepted: the fd of the observed SSL
 *          (POLLOUT) is replaced by a synthetic non-blocking eventfd filled to
 *          its maximum storable value, which gives no POLLOUT — so the wait
 *          ends only when the timerfd fires. Timeout, return value, errno,
 *          flags and every other descriptor (the timerfd) are preserved; the
 *          real call never
 *          touches the TLS socket.
 *   retry  the first SSL_write returns 0 with SSL_ERROR_WANT_WRITE once, then
 *          the same real call runs (normal poll, no interposer).
 *
 * The marker is written atomically (tmp + rename) on every transition and
 * carries only flags and clocks — never the buffer, its length or the secret.
 * With the variable unset the fixture is a pass-through. No network, no writes
 * outside the marker path, no threads.
 */
/* clock_gettime, timerfd_gettime and eventfd are POSIX; the default strict
   macros of -std=c11 hide them. Declare the feature test before any system
   header. */
#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <openssl/ssl.h>

#ifndef O_NONBLOCK
#define O_NONBLOCK 0004000
#endif

typedef int (*write_fn)(SSL *ssl, const void *buf, int num);
typedef int (*get_error_fn)(const SSL *ssl, int ret);
typedef int (*poll_fn)(struct pollfd *fds, nfds_t nfds, int timeout);

static write_fn real_write;
static get_error_fn real_get_error;
static poll_fn real_poll;

static int cached_mode = -1; /* -1 unread, 0 off, 1 stall, 2 retry */
static int observed_ssl_fd = -1;
static int nonblock_seen = -1;
static int64_t timer_left_ns = -1;
static int64_t first_write_ns = 0;
static int retry_injected = 0;
static int completed = 0;
static int issued_zero = 0;
static int wait_armed = 0;
static int synthetic_fd = -1;
static int synthetic_failed = 0;

/* The real functions are resolved lazily: the library loads with no
   dependency beyond the OpenSSL already linked into the client. */
static void resolve_real(void) {
    if (real_write == NULL) {
        real_write = (write_fn)dlsym(RTLD_NEXT, "SSL_write");
        real_get_error = (get_error_fn)dlsym(RTLD_NEXT, "SSL_get_error");
        real_poll = (poll_fn)dlsym(RTLD_NEXT, "poll");
    }
}

static int current_mode(void) {
    if (cached_mode >= 0)
        return cached_mode;
    const char *value = getenv("VPNT_LOGIN_WRITE_FIXTURE");
    cached_mode = 0;
    if (value != NULL) {
        if (strcmp(value, "stall") == 0)
            cached_mode = 1;
        else if (strcmp(value, "retry") == 0)
            cached_mode = 2;
    }
    return cached_mode;
}

static int64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (int64_t)ts.tv_sec * INT64_C(1000000000) + ts.tv_nsec;
}

/* The writer's deadline timerfd is inherited on descriptor 4 by the driver
   (the same channel the patch reads). Best effort: an unreadable timer leaves
   the receipt with timer_left_ns=-1 rather than a silent false pass. */
static int64_t timer_balance_ns(void) {
    struct itimerspec left;
    if (timerfd_gettime(4, &left) != 0)
        return -1;
    if (left.it_value.tv_sec == 0 && left.it_value.tv_nsec == 0)
        return -1;
    return (int64_t)left.it_value.tv_sec * INT64_C(1000000000)
           + left.it_value.tv_nsec;
}

/* The synthetic descriptor of the stall wait: a non-blocking eventfd filled
   to its maximum storable value, so POLLOUT is absent and the real socket is
   never touched by I/O. One per process, lazy, never closed (the client
   process owns it). */
static int get_synthetic_fd(void) {
    if (synthetic_fd >= 0)
        return synthetic_fd;
    if (synthetic_failed)
        return -1;
    synthetic_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (synthetic_fd < 0) {
        synthetic_failed = 1;
        return -1;
    }
    /* UINT64_MAX is reserved and the write fails silently: the largest value
       an eventfd may hold is UINT64_MAX - 1. */
    uint64_t value = UINT64_MAX - 1;
    if (write(synthetic_fd, &value, sizeof(value)) != (ssize_t)sizeof(value)) {
        close(synthetic_fd);
        synthetic_fd = -1;
        synthetic_failed = 1;
        return -1;
    }
    return synthetic_fd;
}

/* Rewrite the marker with the current facts. The buffer, its length and the
   secret never appear here: only flags and clocks. */
static void write_marker(int mode) {
    const char *path = getenv("VPNT_LOGIN_WRITE_MARK");
    if (path == NULL || path[0] == '\0')
        return;
    size_t len = strlen(path);
    char tmp[4096];
    if (len + 6 > sizeof(tmp))
        return;
    memcpy(tmp, path, len);
    tmp[len] = '.';
    tmp[len + 1] = 't';
    tmp[len + 2] = 'm';
    tmp[len + 3] = 'p';
    tmp[len + 4] = '\0';

    FILE *out = fopen(tmp, "w");
    if (out == NULL)
        return;
    fprintf(out, "first_write_seen=1\n");
    fprintf(out, "mode=%s\n", mode == 1 ? "stall" : "retry");
    fprintf(out, "socket_nonblock=%d\n", nonblock_seen);
    fprintf(out, "timer_left_ns=%" PRId64 "\n", timer_left_ns);
    fprintf(out, "first_write_mono_ns=%" PRId64 "\n", first_write_ns);
    fprintf(out, "retry_injected=%d\n", retry_injected);
    fprintf(out, "completed=%d\n", completed);
    fprintf(out, "wait_armed=%d\n", wait_armed);
    if (fclose(out) != 0) {
        (void)remove(tmp);
        return;
    }
    (void)rename(tmp, path);
}

int SSL_write(SSL *ssl, const void *buf, int num) {
    (void)buf;
    (void)num;
    int mode_ = current_mode();
    if (mode_ == 0) {
        resolve_real();
        return real_write(ssl, buf, num);
    }
    resolve_real();
    if (first_write_ns == 0) {
        first_write_ns = monotonic_ns();
        int fd = SSL_get_fd(ssl);
        observed_ssl_fd = fd;
        nonblock_seen = -1;
        if (fd >= 0) {
            int flags = fcntl(fd, F_GETFL, 0);
            if (flags >= 0)
                nonblock_seen = (flags & O_NONBLOCK) ? 1 : 0;
        }
        timer_left_ns = timer_balance_ns();
        write_marker(mode_);
    }

    if (mode_ == 1) {
        /* stall: the write never leaves; only the timer can end the send. */
        issued_zero = 1;
        return 0;
    }
    /* retry: inject exactly once, then allow the same real call. */
    if (retry_injected == 0) {
        retry_injected = 1;
        issued_zero = 1;
        write_marker(mode_);
        return 0;
    }
    issued_zero = 0;
    int n = real_write(ssl, buf, num);
    if (n > 0) {
        completed = 1;
        write_marker(mode_);
    }
    return n;
}

int SSL_get_error(const SSL *ssl, int ret) {
    (void)ssl;
    if (current_mode() != 0 && issued_zero && ret == 0) {
        /* The shim itself returned 0: report the WANT_WRITE the loop
           handles, not an SSL state the real write never reached. */
        issued_zero = 0;
        return SSL_ERROR_WANT_WRITE;
    }
    resolve_real();
    return real_get_error(ssl, ret);
}

/* Interpose the bounded-write loop's wait: in stall mode, the fd of the SSL
   observed at the first write (POLLOUT) is replaced by the synthetic
   descriptor, so the wait ends only when the timerfd fires. The real call
   still sees the original timerfd and performs no I/O on the TLS socket.
   Timeout, return value, errno, flags and every other descriptor are
   preserved; the descriptor is restored before the call returns. The retry
   mode keeps the normal poll. */
int poll(struct pollfd *fds, nfds_t nfds, int timeout) {
    int mode_ = current_mode();
    if (mode_ == 1 && observed_ssl_fd >= 0) {
        resolve_real();
        for (nfds_t i = 0; i < nfds; i++) {
            if (fds[i].fd == observed_ssl_fd && (fds[i].events & POLLOUT)) {
                int saved = fds[i].fd;
                int synthetic = get_synthetic_fd();
                /* get_synthetic_fd returns a valid descriptor only after the
                   eventfd value was written successfully: the wait is armed
                   after that write, never before it (and never on a failure,
                   where the real call runs unmodified). */
                if (synthetic < 0)
                    return real_poll(fds, nfds, timeout);
                fds[i].fd = synthetic;
                if (!wait_armed) {
                    /* The armed wait is recorded before the poll: it is
                       provable even if the timer fd is later removed from
                       the poll. */
                    wait_armed = 1;
                    write_marker(mode_);
                }
                int n = real_poll(fds, nfds, timeout);
                fds[i].fd = saved;
                return n;
            }
        }
    }
    resolve_real();
    return real_poll(fds, nfds, timeout);
}
