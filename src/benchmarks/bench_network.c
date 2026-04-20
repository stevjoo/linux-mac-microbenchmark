#include "benchmark.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

// Measures socket() + connect() latency.
// LSM hooks exercised: security_socket_create(), security_socket_connect()
//
// ALLOW: policy permits the call; connect() may return ECONNREFUSED
//        (no server) but the LSM check has already completed.
// DENY:  policy blocks the call; socket() or connect() returns EACCES/EPERM.
//
// Both syscalls are measured together as one unit because they form
// a single atomic network initiation sequence from the LSM perspective.

int bench_network(bench_run_t *run) {
    if (!run) return -1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(65000); // port with no listening server
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    bench_run_warmup(BENCH_NETWORK, WARMUP_ITERATIONS);

    for (uint32_t i = 0; i < run->iterations; i++) {
        // MODE_DELAYED: force AVC cache expiry so each iteration
        // performs a full policy lookup (worst-case / cold-cache path).
        if (run->mode == MODE_DELAYED) sleep(DELAYED_SLEEP_SEC);

        uint64_t t0 = get_time_ns();

        int fd  = socket(AF_INET, SOCK_STREAM, 0);
        int ret = (fd >= 0) ? connect(fd, (struct sockaddr *)&addr, sizeof(addr)) : fd;

        uint64_t t1 = get_time_ns();

        if (fd >= 0) close(fd);

        run->samples[i].latency_ns  = t1 - t0;
        run->samples[i].syscall_ret = ret;
        run->samples[i].errno_val   = errno;
    }

    bench_compute_stats(run);
    return 0;
}