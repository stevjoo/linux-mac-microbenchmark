#include "benchmark.h"

static const char *MODE_STR[]   = { "continuous", "delayed" };
static const char *POLICY_STR[] = { "allow", "deny" };
static const char *BENCH_STR[]  = { "network", "ptrace", "setuid" };

// Write raw per-sample data for one run
int csv_write_run(const bench_run_t *run, const char *outdir) {
    if (!run || !outdir) return -1;

    char path[512];
    snprintf(path, sizeof(path), "%s/raw_%s_%s_%s_%s.csv",
             outdir, BENCH_STR[run->category], MODE_STR[run->mode],
             POLICY_STR[run->policy], run->mac_type);

    FILE *fp = fopen(path, "w");
    if (!fp) { fprintf(stderr, "[csv] cannot open %s: %s\n", path, strerror(errno)); return -1; }

    fprintf(fp, "iteration,latency_ns,syscall_ret,errno_val,"
                "mac_type,category,mode,policy,kernel_ver,timestamp\n");

    for (uint32_t i = 0; i < run->iterations; i++) {
        fprintf(fp, "%u,%lu,%d,%d,%s,%s,%s,%s,%s,%s\n",
                i + 1,
                (unsigned long)run->samples[i].latency_ns,
                run->samples[i].syscall_ret,
                run->samples[i].errno_val,
                run->mac_type, BENCH_STR[run->category],
                MODE_STR[run->mode], POLICY_STR[run->policy],
                run->kernel_ver, run->timestamp);
    }

    fclose(fp);
    printf("[csv] raw  -> %s\n", path);
    return 0;
}

// Write aggregated statistics for all runs into one summary CSV
int csv_write_summary(bench_run_t **runs, int n_runs, const char *outdir) {
    if (!runs || n_runs <= 0 || !outdir) return -1;

    char path[512];
    snprintf(path, sizeof(path), "%s/summary.csv", outdir);

    FILE *fp = fopen(path, "w");
    if (!fp) { fprintf(stderr, "[csv] cannot open %s: %s\n", path, strerror(errno)); return -1; }

    fprintf(fp, "label,mac_type,category,mode,policy,iterations,"
                "valid_samples,outliers_removed,"
                "mean_ns,median_ns,stddev_ns,min_ns,max_ns,p95_ns,p99_ns,"
                "kernel_ver,timestamp\n");

    for (int r = 0; r < n_runs; r++) {
        bench_run_t *run = runs[r];
        if (!run) continue;
        fprintf(fp, "%s,%s,%s,%s,%s,%u,%lu,%lu,"
                    "%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%s,%s\n",
                run->label, run->mac_type,
                BENCH_STR[run->category], MODE_STR[run->mode], POLICY_STR[run->policy],
                run->iterations,
                (unsigned long)run->stats.valid_samples,
                (unsigned long)run->stats.outliers_removed,
                run->stats.mean_ns,   run->stats.median_ns, run->stats.stddev_ns,
                run->stats.min_ns,    run->stats.max_ns,
                run->stats.p95_ns,    run->stats.p99_ns,
                run->kernel_ver,      run->timestamp);
    }

    fclose(fp);
    printf("[csv] summary -> %s\n", path);
    return 0;
}