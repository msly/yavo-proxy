#ifdef __linux__
/* Explicit Linux process-owner control. No async handler or global registry.
 * This native.Resource must remain on the thread that enables the mask.
 * The product enables it before starting any service worker. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/signalfd.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    pthread_t owner;
    sigset_t old_mask;
    int fd;
    int masked;
} Shutdown;

static int64_t now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int on_owner(const Shutdown *s) {
    return pthread_equal(s->owner, pthread_self());
}

/* Drain bounded pending standard signals while masked, then close and
 * restore after all product workers joined. A new signal after restoring
 * has the original OS disposition; no claim of atomic drain+restore. */
static int32_t finish(Shutdown *s) {
    if (!on_owner(s)) return -61;
    int32_t failure = 0;
    if (s->fd >= 0) {
        struct signalfd_siginfo messages[4];
        for (int i = 0; i < 16; ++i) {
            ssize_t n = read(s->fd, messages, sizeof messages);
            if (n < 0 && errno == EAGAIN) break;
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0 || (size_t)n % sizeof messages[0]) {
                failure = -62;
                break;
            }
        }
        int fd = s->fd;
        s->fd = -1;
        // On Linux never retry close on EINTR: the fd has been released.
        if (close(fd) && !failure) failure = -62;
    }
    if (s->masked) {
        if (pthread_sigmask(SIG_SETMASK, &s->old_mask, NULL)) return -63;
        s->masked = 0;
    }
    return failure;
}

int32_t yavo_native_proxy_shutdown_open(const uint8_t *in, uint64_t n, void **out) {
    (void)in;
    if (n != 0 || !out) return -61;
    // Explicit ownership: do not override inherited blocked/handled signals.
    struct sigaction action;
    if (sigaction(SIGINT, NULL, &action) || action.sa_handler != SIG_DFL ||
        sigaction(SIGTERM, NULL, &action) || action.sa_handler != SIG_DFL)
        return -61;
    for (int fd = 0; fd < 3; ++fd)
        if (fcntl(fd, F_GETFD) < 0) return -61;
    Shutdown *s = calloc(1, sizeof *s);
    if (!s) return -62;
    s->owner = pthread_self();
    s->fd = -1;
    *out = s;  // runtime drops a destroyable partial owner on failure
    if (pthread_sigmask(SIG_SETMASK, NULL, &s->old_mask) ||
        sigismember(&s->old_mask, SIGINT) != 0 ||
        sigismember(&s->old_mask, SIGTERM) != 0)
        return -61;
    sigset_t mask;
    if (sigemptyset(&mask) || sigaddset(&mask, SIGINT) || sigaddset(&mask, SIGTERM))
        return -61;
    if (pthread_sigmask(SIG_BLOCK, &mask, NULL)) return -63;
    s->masked = 1;
    s->fd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
    if (s->fd < 0) return -62;
    return 0;
}

// op0 = bounded poll (milliseconds, 0..100): output 0/no event,
// 1/SIGINT, 2/SIGTERM. op1 = explicit finish, zero output.
int32_t yavo_native_proxy_shutdown_apply(void *state, const uint8_t *in,
    uint64_t n, uint8_t *out, uint64_t cap, uint64_t *written) {
    Shutdown *s = state;
    if (!s || !in || !n || !written || !on_owner(s)) return -61;
    if (in[0] == 1) {
        if (n != 1 || cap != 0) return -61;
        int32_t rc = finish(s);
        if (!rc) *written = 0;
        return rc;
    }
    if (in[0] != 0 || n != 2 || in[1] > 100 || cap != 1 || !out ||
        s->fd < 0 || !s->masked)
        return -61;
    int64_t start = now_ms();
    if (start < 0) return -62;
    int64_t end = start + in[1];
    int left = in[1];
    struct pollfd event = { .fd = s->fd, .events = POLLIN, .revents = 0 };
    int status;
    for (;;) {
        status = poll(&event, 1, left);
        if (status >= 0) break;
        if (errno != EINTR) return -62;
        int64_t now = now_ms();
        if (now < 0) return -62;
        if (now >= end) { status = 0; break; }
        left = (int)(end - now);
    }
    uint8_t result = 0;
    if (status) {
        if (!(event.revents & POLLIN) || (event.revents & (POLLERR | POLLHUP | POLLNVAL)))
            return -62;
        struct signalfd_siginfo message;
        ssize_t got = read(s->fd, &message, sizeof message);
        if (got == sizeof message) {
            if (message.ssi_signo == SIGINT) result = 1;
            else if (message.ssi_signo == SIGTERM) result = 2;
            else return -62;
        } else if (got >= 0 || (errno != EAGAIN && errno != EINTR)) return -62;
    }
    out[0] = result;
    *written = 1;
    return 0;
}

void yavo_native_proxy_shutdown_drop(void *state) {
    Shutdown *s = state;
    if (!s) return;
    (void)finish(s);
    free(s);
}

#else
/* No signal ownership on unsupported platforms. Explicit controlled mode
 * fails at native.openResource before config/listen; ordinary mode unchanged. */
#include <stdint.h>
int32_t yavo_native_proxy_shutdown_open(const uint8_t *in, uint64_t n, void **out) { (void)in; (void)n; (void)out; return -61; }
int32_t yavo_native_proxy_shutdown_apply(void *state, const uint8_t *in, uint64_t n, uint8_t *out, uint64_t cap, uint64_t *written) { (void)state; (void)in; (void)n; (void)out; (void)cap; (void)written; return -61; }
void yavo_native_proxy_shutdown_drop(void *state) { (void)state; }
#endif
