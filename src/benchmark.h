#ifndef BENCHMARK_H
#define BENCHMARK_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <math.h>

#define FRAMEWORK_VERSION    "3.0.0"
#define DEFAULT_ITERATIONS   10000
#define WARMUP_ITERATIONS    500
#define DELAYED_SLEEP_SEC    10
#define MAX_LABEL_LEN        128
#define MAX_MAC_NAME_LEN     64
#define MAX_RUNS             128

typedef enum { MODE_CONTINUOUS = 0, MODE_DELAYED = 1 } exec_mode_t;
typedef enum { POLICY_ALLOW = 0,    POLICY_DENY  = 1 } policy_decision_t;
typedef enum { BENCH_NETWORK = 0,   BENCH_PTRACE = 1, BENCH_SETUID = 2 } bench_category_t;

typedef struct {
    uint64_t latency_ns;
    int      syscall_ret;
    int      errno_val;
    int      outcome_ok;   // 1 if syscall outcome matched expected policy, 0 otherwise
} sample_t;

typedef struct {
    double   mean_ns;
    double   median_ns;
    double   stddev_ns;
    double   min_ns;
    double   max_ns;
    double   p95_ns;
    double   p99_ns;
    uint64_t valid_samples;
    uint64_t outliers_removed;
    uint64_t expected_outcomes;
    uint64_t unexpected_outcomes;
} bench_stats_t;

typedef struct {
    char               label[MAX_LABEL_LEN];
    bench_category_t   category;
    exec_mode_t        mode;
    policy_decision_t  policy;
    uint32_t           iterations;
    sample_t          *samples;
    bench_stats_t      stats;
    char               mac_type[MAX_MAC_NAME_LEN];
    char               kernel_ver[64];
    char               distro[64];
    char               timestamp[32];
} bench_run_t;

// CLOCK_MONOTONIC_RAW: not affected by NTP or adjtime() slew — provides
// direct hardware clock access for accurate nanosecond delta measurements.
static inline uint64_t get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

// core/stats.c
void bench_compute_stats(bench_run_t *run);
int  compare_uint64(const void *a, const void *b);

// core/runner.c
bench_run_t *bench_run_create(const char *label, bench_category_t cat,
                               exec_mode_t mode, policy_decision_t pol,
                               uint32_t iters);
void         bench_run_destroy(bench_run_t *run);
void         bench_run_warmup(bench_category_t cat, uint32_t warmup_iters);

// benchmarks/
int bench_network(bench_run_t *run);
int bench_ptrace(bench_run_t *run);
int bench_setuid(bench_run_t *run);

// output/
int  csv_write_run(const bench_run_t *run, const char *outdir);
int  csv_write_summary(bench_run_t **runs, int n_runs, const char *outdir);
void report_print_run(const bench_run_t *run);
void report_print_summary(bench_run_t **runs, int n_runs);

// utils/
void sysinfo_get_kernel_version(char *buf, size_t len);
void sysinfo_get_mac_type(char *buf, size_t len);
void sysinfo_get_distro(char *buf, size_t len);
void sysinfo_get_timestamp(char *buf, size_t len);

#endif // BENCHMARK_H
