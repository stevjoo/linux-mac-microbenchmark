#ifndef BENCH_UTILS_H
#define BENCH_UTILS_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <math.h>
#include <unistd.h>
#include <errno.h>

/* ─── Configuration ─────────────────────────────────────── */
#define ITERATIONS        10000   /* number of iterations per benchmark  */
#define WARMUP_ITERATIONS   500   /* warm-up runs before measurement     */
#define DELAY_SECONDS        10   /* inter-iteration delay (delayed mode)*/
#define OUTLIER_SIGMA       3.0   /* remove samples outside mean ± 3σ   */

/* ─── Timing helpers ─────────────────────────────────────── */

static inline uint64_t get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* ─── Statistics ─────────────────────────────────────────── */

typedef struct {
    double mean;
    double median;
    double stddev;
    double min;
    double max;
    double overhead_pct;   /* filled in by the analysis script vs. baseline */
    long   count;
} bench_stats_t;

/* Comparator for qsort */
static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static bench_stats_t compute_stats(double *samples, long n) {
    bench_stats_t s = {0};
    if (n <= 0) return s;

    /* Compute initial mean */
    double sum = 0.0;
    for (long i = 0; i < n; i++) sum += samples[i];
    double mean = sum / n;

    /* Compute initial stddev */
    double sq_sum = 0.0;
    for (long i = 0; i < n; i++) {
        double d = samples[i] - mean;
        sq_sum += d * d;
    }
    double stddev = sqrt(sq_sum / n);

    /* Remove outliers outside mean ± OUTLIER_SIGMA * stddev */
    double *clean = malloc(n * sizeof(double));
    if (!clean) { perror("malloc"); exit(EXIT_FAILURE); }
    long clean_n = 0;
    double lo = mean - OUTLIER_SIGMA * stddev;
    double hi = mean + OUTLIER_SIGMA * stddev;
    for (long i = 0; i < n; i++) {
        if (samples[i] >= lo && samples[i] <= hi)
            clean[clean_n++] = samples[i];
    }

    /* Recompute stats on the clean dataset */
    sum = 0.0;
    for (long i = 0; i < clean_n; i++) sum += clean[i];
    s.mean   = sum / clean_n;
    s.count  = clean_n;

    sq_sum = 0.0;
    for (long i = 0; i < clean_n; i++) {
        double d = clean[i] - s.mean;
        sq_sum += d * d;
    }
    s.stddev = sqrt(sq_sum / clean_n);

    qsort(clean, clean_n, sizeof(double), cmp_double);
    s.min    = clean[0];
    s.max    = clean[clean_n - 1];
    if (clean_n % 2 == 0)
        s.median = (clean[clean_n/2 - 1] + clean[clean_n/2]) / 2.0;
    else
        s.median = clean[clean_n / 2];

    free(clean);
    return s;
}

/* ─── CSV output ─────────────────────────────────────────── */

static void print_csv_header(FILE *f) {
    fprintf(f, "benchmark,mode,execution_mode,mean_ns,median_ns,"
               "stddev_ns,min_ns,max_ns,overhead_pct,iterations\n");
}

static void print_csv_row(FILE *f,
                           const char *benchmark,
                           const char *mac_mode,
                           const char *exec_mode,
                           bench_stats_t *s) {
    fprintf(f, "%s,%s,%s,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%ld\n",
            benchmark, mac_mode, exec_mode,
            s->mean, s->median, s->stddev,
            s->min, s->max, s->overhead_pct, s->count);
}

static void print_human(const char *benchmark,
                         const char *mac_mode,
                         const char *exec_mode,
                         bench_stats_t *s) {
    printf("  [%-25s | %-10s | %-12s] "
           "mean=%8.2f ns  median=%8.2f ns  stddev=%7.2f ns  "
           "overhead=%+.1f%%\n",
           benchmark, mac_mode, exec_mode,
           s->mean, s->median, s->stddev, s->overhead_pct);
}

#endif 