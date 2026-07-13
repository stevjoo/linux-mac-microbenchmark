#include "benchmark.h"
#include <sys/stat.h>
#include <getopt.h>

static void ensure_outdir(const char *dir) {
    struct stat st;
    if (stat(dir, &st) != 0) mkdir(dir, 0755);
}

static void print_sysinfo(void) {
    char kver[64], mac[256], distro[64], ts[32];
    sysinfo_get_kernel_version(kver, sizeof(kver));
    sysinfo_get_mac_type(mac, sizeof(mac));
    sysinfo_get_distro(distro, sizeof(distro));
    sysinfo_get_timestamp(ts, sizeof(ts));

    printf("\nmac-overhead-benchmark v%s\n", FRAMEWORK_VERSION);
    printf("  Distro     : %s\n", distro);
    printf("  Kernel     : %s\n", kver);
    printf("  Active MAC : %s\n", mac);
    printf("  Time       : %s\n\n", ts);

    if (getuid() != 0) {
        printf("WARNING: not running as root. setuid ALLOW results will be invalid\n");
        printf("         (non-root cannot legitimately succeed at setuid).\n\n");
    }
}

static void print_help(const char *prog) {
    printf("Usage: sudo %s [OPTIONS]\n\n", prog);
    printf("Options:\n");
    printf("  --iters  N          number of measurement iterations (default: %d)\n", DEFAULT_ITERATIONS);
    printf("  --outdir DIR        output directory for CSV files   (default: ./results)\n");
    printf("  --bench  TYPE       benchmark category: all | network | ptrace | setuid\n");
    printf("  --mode   MODE       execution mode:    all | continuous | delayed\n");
    printf("  --policy POLICY     policy decision:   all | allow | deny\n");
    printf("  --help              show this help\n\n");
    printf("MAC detection:\n");
    printf("  The active MAC is auto-detected from /sys/kernel/security/lsm.\n");
    printf("  No --mac flag is needed. Switch the MAC on your system and re-run.\n\n");
    printf("Outcome validation:\n");
    printf("  Each iteration is validated against the expected policy decision.\n");
    printf("  If many iterations fail validation, the per-run report will warn\n");
    printf("  you that the MAC policy is not behaving as expected (e.g. a DENY\n");
    printf("  run that doesn't actually deny means your policy isn't loaded).\n\n");
    printf("Examples:\n");
    printf("  sudo %s\n", prog);
    printf("  sudo %s --bench network --mode continuous --iters 5000\n", prog);
    printf("  sudo %s --bench all --policy allow --outdir /tmp/results\n\n", prog);
    printf("Notes:\n");
    printf("  'delayed' mode sleeps %ds between iterations.\n", DELAYED_SLEEP_SEC);
    printf("  Use --iters 50 or --iters 100 when testing delayed mode.\n\n");
}

static bench_run_t *run_one(bench_category_t cat, exec_mode_t mode,
                             policy_decision_t pol, uint32_t iters,
                             const char *outdir) {
    const char *cn[] = { "net", "ptrace", "setuid" };
    const char *mn[] = { "cont", "delay" };
    const char *pn[] = { "allow", "deny" };

    char label[MAX_LABEL_LEN], mac[MAX_MAC_NAME_LEN];
    sysinfo_get_mac_type(mac, sizeof(mac));

    // Sanitize MAC name for label (replace '+' with '_')
    char mac_safe[MAX_MAC_NAME_LEN];
    snprintf(mac_safe, sizeof(mac_safe), "%s", mac);
    for (char *p = mac_safe; *p; p++) if (*p == '+') *p = '_';

    snprintf(label, sizeof(label), "%s_%s_%s_%s", cn[cat], mn[mode], pn[pol], mac_safe);

    printf("-> %s  (iters=%u)\n", label, iters);

    bench_run_t *run = bench_run_create(label, cat, mode, pol, iters);
    if (!run) return NULL;

    int ret = -1;
    switch (cat) {
        case BENCH_NETWORK: ret = bench_network(run); break;
        case BENCH_PTRACE:  ret = bench_ptrace(run);  break;
        case BENCH_SETUID:  ret = bench_setuid(run);  break;
    }

    if (ret != 0) { bench_run_destroy(run); return NULL; }

    report_print_run(run);
    csv_write_run(run, outdir);
    return run;
}

int main(int argc, char *argv[]) {
    uint32_t    iters      = DEFAULT_ITERATIONS;
    const char *outdir     = "results";
    int do_network = 1, do_ptrace = 1, do_setuid = 1;
    int do_cont    = 1, do_delay  = 1;
    int do_allow   = 1, do_deny   = 1;

    static struct option long_opts[] = {
        { "iters",  required_argument, 0, 'i' },
        { "outdir", required_argument, 0, 'o' },
        { "bench",  required_argument, 0, 'b' },
        { "mode",   required_argument, 0, 'm' },
        { "policy", required_argument, 0, 'p' },
        { "help",   no_argument,       0, 'h' },
        { 0, 0, 0, 0 }
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "i:o:b:m:p:h", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'i': iters = (uint32_t)atoi(optarg); if (iters < 10) iters = 10; break;
            case 'o': outdir = optarg; break;
            case 'b':
                do_network = do_ptrace = do_setuid = 0;
                if (!strcmp(optarg, "all"))           { do_network = do_ptrace = do_setuid = 1; }
                else if (!strcmp(optarg, "network"))  do_network = 1;
                else if (!strcmp(optarg, "ptrace"))   do_ptrace  = 1;
                else if (!strcmp(optarg, "setuid"))   do_setuid  = 1;
                break;
            case 'm':
                do_cont = do_delay = 0;
                if (!strcmp(optarg, "all"))             { do_cont = do_delay = 1; }
                else if (!strcmp(optarg, "continuous")) do_cont  = 1;
                else if (!strcmp(optarg, "delayed"))    do_delay = 1;
                break;
            case 'p':
                do_allow = do_deny = 0;
                if (!strcmp(optarg, "all"))        { do_allow = do_deny = 1; }
                else if (!strcmp(optarg, "allow")) do_allow = 1;
                else if (!strcmp(optarg, "deny"))  do_deny  = 1;
                break;
            case 'h': default: print_help(argv[0]); return 0;
        }
    }

    print_sysinfo();
    ensure_outdir(outdir);

    bench_run_t *all_runs[MAX_RUNS];
    int n_runs = 0;

    bench_category_t  cats[]     = { BENCH_NETWORK, BENCH_PTRACE, BENCH_SETUID };
    int               do_cats[]  = { do_network, do_ptrace, do_setuid };
    exec_mode_t       modes[]    = { MODE_CONTINUOUS, MODE_DELAYED };
    int               do_modes[] = { do_cont, do_delay };
    policy_decision_t pols[]     = { POLICY_ALLOW, POLICY_DENY };
    int               do_pols[]  = { do_allow, do_deny };

    for (int ci = 0; ci < 3; ci++) {
        if (!do_cats[ci]) continue;
        for (int mi = 0; mi < 2; mi++) {
            if (!do_modes[mi]) continue;
            for (int pi = 0; pi < 2; pi++) {
                if (!do_pols[pi] || n_runs >= MAX_RUNS) continue;
                bench_run_t *r = run_one(cats[ci], modes[mi], pols[pi], iters, outdir);
                if (r) all_runs[n_runs++] = r;
            }
        }
    }

    if (n_runs > 0) {
        report_print_summary(all_runs, n_runs);
        csv_write_summary(all_runs, n_runs, outdir);
    }

    for (int r = 0; r < n_runs; r++) bench_run_destroy(all_runs[r]);

    printf("\nDone. Output saved to: %s/\n\n", outdir);
    return 0;
}
