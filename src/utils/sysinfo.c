#include "benchmark.h"
#include <sys/utsname.h>
#include <time.h>

void sysinfo_get_kernel_version(char *buf, size_t len) {
    struct utsname uts;
    if (uname(&uts) == 0) snprintf(buf, len, "%s", uts.release);
    else                   snprintf(buf, len, "unknown");
}

// Auto-detect the active MAC type by probing sysfs/securityfs.
// Returns "apparmor", "selinux", "selinux-permissive", or "baseline".
void sysinfo_get_mac_type(char *buf, size_t len) {
    if (access("/sys/kernel/security/apparmor/profiles", F_OK) == 0) {
        snprintf(buf, len, "apparmor");
        return;
    }
    if (access("/sys/fs/selinux/enforce", F_OK) == 0) {
        FILE *fp = fopen("/sys/fs/selinux/enforce", "r");
        if (fp) {
            int e = 0;
            int ok = fscanf(fp, "%d", &e);
            fclose(fp);
            if (ok == 1 && e == 1) { snprintf(buf, len, "selinux"); return; }
        }
        snprintf(buf, len, "selinux-permissive");
        return;
    }
    snprintf(buf, len, "baseline");
}

void sysinfo_get_timestamp(char *buf, size_t len) {
    time_t now = time(NULL);
    strftime(buf, len, "%Y-%m-%dT%H:%M:%S", localtime(&now));
}