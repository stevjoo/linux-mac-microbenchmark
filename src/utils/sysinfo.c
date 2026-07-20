#include "benchmark.h"
#include <sys/utsname.h>
#include <time.h>

void sysinfo_get_kernel_version(char *buf, size_t len) {
    struct utsname uts;
    if (uname(&uts) == 0) snprintf(buf, len, "%s", uts.release);
    else                   snprintf(buf, len, "unknown");
}

// Auto-detect active MAC from /sys/kernel/security/lsm (kernel >= 5.1).
// Filters out non-MAC modules: capability, lockdown, yama, integrity.
// Returns the remaining MAC names joined with '+'.
// Returns "baseline" when no MAC modules are loaded.
void sysinfo_get_mac_type(char *buf, size_t len) {
    FILE *fp = fopen("/sys/kernel/security/lsm", "r");
    if (fp) {
        char raw[512] = {0};
        if (fgets(raw, sizeof(raw), fp)) {
            // Trim trailing whitespace
            size_t rlen = strlen(raw);
            while (rlen > 0 && (raw[rlen-1] == '\n' || raw[rlen-1] == '\r' || raw[rlen-1] == ' '))
                raw[--rlen] = '\0';

            const char *noise[] = { "capability", "lockdown", "yama", "integrity",
                                    "bpf", "ima", "evm", "landlock", NULL };
            char filtered[512] = {0};
            char tmp[512];
            snprintf(tmp, sizeof(tmp), "%s", raw);

            char *saveptr = NULL;
            char *tok = strtok_r(tmp, ",", &saveptr);
            while (tok) {
                int skip = 0;
                for (int i = 0; noise[i]; i++) {
                    if (strcmp(tok, noise[i]) == 0) { skip = 1; break; }
                }
                if (!skip) {
                    if (filtered[0]) strncat(filtered, "+", sizeof(filtered) - strlen(filtered) - 1);
                    strncat(filtered, tok, sizeof(filtered) - strlen(filtered) - 1);
                }
                tok = strtok_r(NULL, ",", &saveptr);
            }
            fclose(fp);

            // Check SELinux enforcing mode and refine name
            if (strstr(filtered, "selinux")) {
                FILE *ef = fopen("/sys/fs/selinux/enforce", "r");
                if (ef) {
                    int e = 0;
                    int ok = fscanf(ef, "%d", &e);
                    fclose(ef);
                    if (ok == 1 && e == 0) {
                        snprintf(buf, len, "selinux-permissive");
                        return;
                    }
                }
            }

            // Check AppArmor status
            if (strstr(filtered, "apparmor")) {
                FILE *ap = fopen("/sys/kernel/security/apparmor/profiles", "r");
                if (!ap) ap = fopen("/sys/kernel/security/apparmor/policy/profiles", "r");
                if (ap) {
                    char line[256];
                    int has_enforce = 0;
                    while (fgets(line, sizeof(line), ap)) {
                        if (strstr(line, "enforce")) { has_enforce = 1; break; }
                    }
                    fclose(ap);
                    if (!has_enforce) {
                        snprintf(buf, len, "apparmor-complain");
                        return;
                    }
                }
            }

            if (filtered[0]) {
                snprintf(buf, len, "%s", filtered);
                return;
            }
        } else {
            fclose(fp);
        }
    }

    snprintf(buf, len, "baseline");
}

// Read distro name from /etc/os-release PRETTY_NAME field
void sysinfo_get_distro(char *buf, size_t len) {
    FILE *fp = fopen("/etc/os-release", "r");
    if (!fp) { snprintf(buf, len, "unknown"); return; }

    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "PRETTY_NAME=", 12) == 0) {
            char *val = line + 12;
            // Strip quotes and newline
            if (*val == '"') val++;
            size_t vlen = strlen(val);
            while (vlen > 0 && (val[vlen-1] == '\n' || val[vlen-1] == '"' || val[vlen-1] == '\r'))
                val[--vlen] = '\0';
            snprintf(buf, len, "%s", val);
            fclose(fp);
            return;
        }
    }
    fclose(fp);
    snprintf(buf, len, "unknown");
}

void sysinfo_get_timestamp(char *buf, size_t len) {
    time_t now = time(NULL);
    strftime(buf, len, "%Y-%m-%dT%H:%M:%S", localtime(&now));
}
