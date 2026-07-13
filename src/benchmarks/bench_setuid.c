#include "benchmark.h"
#include <sys/types.h>
#include <sys/wait.h>
#include <pwd.h>
#include <signal.h>

// Measures seteuid() privilege-transition latency.
// LSM hook: security_task_fix_setuid()
//
// Measuring this meaningfully requires a REAL security transition, because
// calling setuid() to the current UID is a no-op the kernel short-circuits.
//
// To get a real transition while staying reproducible, the benchmark forks a
// child whose saved-set-UID is root (0) and whose effective UID is 'nobody'.
// From that state, seteuid() can legitimately move between nobody and 0 in
// BOTH directions (allowed because the saved-UID is 0). Each seteuid()
// therefore fires the LSM hook with a genuine context change.
//
// ALLOW: the MAC permits the transition  -> seteuid() returns 0.
// DENY : the MAC blocks the transition   -> seteuid() returns -1 (EPERM/EACCES).
//
// All iterations run inside one child process (privilege state is process-wide
// and mostly one-way once the saved-UID is lost); results stream back to the
// parent through a pipe.
//
// Requires root (sudo): the parent must be root to set up the child's UID
// state. Without root, setup fails and the run is marked invalid.
//
// Distinguishing kernel-origin EPERM from MAC-origin EPERM is done in
// post-analysis by correlating with audit.log (SELinux) or kern.log
// (AppArmor); the benchmark records only raw latency + errno + outcome.

static int validate_outcome(policy_decision_t expected, int ret, int err) {
    if (expected == POLICY_ALLOW)
        return (ret == 0) ? 1 : 0;
    return (ret < 0 && (err == EPERM || err == EACCES)) ? 1 : 0;
}

// Runs in the child. EUID is 'nobody', saved-UID is 0.
static void child_run(int write_fd, const bench_run_t *run, uid_t nobody_uid) {
    sample_t s;
    for (uint32_t i = 0; i < run->iterations; i++) {
        if (run->mode == MODE_DELAYED) sleep(DELAYED_SLEEP_SEC);

        // Alternate the target each iteration so every call is a real
        // transition: nobody -> 0 -> nobody -> 0 ...
        uid_t cur    = geteuid();
        uid_t target = (cur == 0) ? nobody_uid : 0;

        uint64_t t0 = get_time_ns();
        int ret = seteuid(target);
        int saved_errno = errno;
        uint64_t t1 = get_time_ns();

        s.latency_ns  = t1 - t0;
        s.syscall_ret = ret;
        s.errno_val   = saved_errno;
        s.outcome_ok  = validate_outcome(run->policy, ret, saved_errno);

        // If DENY occurred, the transition didn't happen, EUID is unchanged,
        // and the next iteration still alternates correctly.

        if (write(write_fd, &s, sizeof(s)) != (ssize_t)sizeof(s)) break;
    }
    close(write_fd);
    _exit(0);
}

int bench_setuid(bench_run_t *run) {
    if (!run) return -1;

    struct passwd *nobody = getpwnam("nobody");
    uid_t nobody_uid = nobody ? nobody->pw_uid : 65534;

    if (getuid() != 0) {
        fprintf(stderr,
            "[setuid] ERROR: must run as root (sudo). Cannot set up the child\n"
            "         privilege state without it. Marking all samples invalid.\n");
        for (uint32_t i = 0; i < run->iterations; i++) {
            run->samples[i].latency_ns  = 0;
            run->samples[i].syscall_ret = -1;
            run->samples[i].errno_val   = EPERM;
            run->samples[i].outcome_ok  = 0;
        }
        bench_compute_stats(run);
        return 0;
    }

    bench_run_warmup(BENCH_SETUID, WARMUP_ITERATIONS);

    int pipefd[2];
    if (pipe(pipefd) < 0) {
        fprintf(stderr, "[setuid] pipe failed: %s\n", strerror(errno));
        return -1;
    }

    pid_t child = fork();
    if (child < 0) {
        fprintf(stderr, "[setuid] fork failed: %s\n", strerror(errno));
        close(pipefd[0]); close(pipefd[1]);
        return -1;
    }

    if (child == 0) {
        close(pipefd[0]);
        // real=nobody, effective=nobody, saved=0
        // saved-UID 0 lets seteuid() move both ways and fire the LSM hook.
        if (setresuid(nobody_uid, nobody_uid, 0) != 0) {
            fprintf(stderr, "[setuid child] setresuid failed: %s\n", strerror(errno));
            close(pipefd[1]);
            _exit(1);
        }
        child_run(pipefd[1], run, nobody_uid);
        _exit(0);
    }

    close(pipefd[1]);
    uint32_t got = 0;
    for (; got < run->iterations; got++) {
        sample_t s;
        ssize_t r = read(pipefd[0], &s, sizeof(s));
        if (r != (ssize_t)sizeof(s)) break;
        run->samples[got] = s;
    }
    for (uint32_t j = got; j < run->iterations; j++) {
        run->samples[j].latency_ns  = 0;
        run->samples[j].syscall_ret = -1;
        run->samples[j].errno_val   = ECHILD;
        run->samples[j].outcome_ok  = 0;
    }
    close(pipefd[0]);

    int status;
    waitpid(child, &status, 0);

    bench_compute_stats(run);
    return 0;
}
