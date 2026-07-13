#include "benchmark.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

// Measures socket() + connect() latency.
// LSM hooks: security_socket_create(), security_socket_connect()
//
// ALLOW: policy permits the call. socket() returns a valid fd. connect()
//        will return ECONNREFUSED (no server) — this is expected and means
//        the LSM check completed successfully.
//
// DENY:  policy blocks the call. socket() OR connect() must return -1
//        with errno EACCES, EPERM, or ENETUNREACH (depending on which LSM
//        and at which hook the policy blocks).
//
// IMPORTANT: For DENY measurements to be valid, the calling process must
// run under a MAC profile/domain that explicitly blocks network access.
// See policies/apparmor/mac_benchmark and policies/selinux/mac_benchmark.te.
// Without those policies loaded, DENY runs will produce ALLOW-like results.

// Returns 1 if observed outcome matched expected policy decision
static int validate_outcome(policy_decision_t expected, int fd, int connect_ret, int err) {
    if (expected == POLICY_ALLOW) {
        // ALLOW: socket() should succeed (fd >= 0).
        // connect() should fail with ECONNREFUSED (no server) — not EACCES.
        if (fd < 0) return 0;
        if (connect_ret == 0) return 1;
        // Acceptable connect() errors that indicate MAC permitted the call
        if (err == ECONNREFUSED || err == ETIMEDOUT || err == ECONNRESET)
            return 1;
        // Any access-denied error means MAC blocked when it should have allowed
        if (err == EACCES || err == EPERM) return 0;
        return 1;  // other errors (e.g. EAGAIN) are not MAC-related
    } else {
        // DENY: either socket() returns -1, or connect() returns -1 with EACCES/EPERM
        if (fd < 0 && (err == EACCES || err == EPERM)) return 1;
        if (fd >= 0 && connect_ret < 0 &&
            (err == EACCES || err == EPERM || err == ENETUNREACH)) return 1;
        return 0;  // expected denial but call succeeded
    }
}

int bench_network(bench_run_t *run) {
    if (!run) return -1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(65000);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    bench_run_warmup(BENCH_NETWORK, WARMUP_ITERATIONS);

    for (uint32_t i = 0; i < run->iterations; i++) {
        if (run->mode == MODE_DELAYED) sleep(DELAYED_SLEEP_SEC);

        uint64_t t0 = get_time_ns();

        int fd  = socket(AF_INET, SOCK_STREAM, 0);
        int ret = (fd >= 0)
                  ? connect(fd, (struct sockaddr *)&addr, sizeof(addr))
                  : -1;
        int saved_errno = errno;

        uint64_t t1 = get_time_ns();

        if (fd >= 0) close(fd);

        run->samples[i].latency_ns  = t1 - t0;
        run->samples[i].syscall_ret = ret;
        run->samples[i].errno_val   = saved_errno;
        run->samples[i].outcome_ok  = validate_outcome(run->policy, fd, ret, saved_errno);
    }

    bench_compute_stats(run);
    return 0;
}
