# Build the SELinux policy module on openSUSE Leap 16.
#
# Requires: selinux-policy-devel  (provides /usr/share/selinux/devel/Makefile)
#
# Usage:
#   make            # build mac_benchmark.pp
#   make install    # install the compiled module
#   make remove     # uninstall
#   make reload     # rebuild + reinstall
#   make clean

POLICY_NAME   = mac_benchmark
SELINUX_DEVEL = /usr/share/selinux/devel

all: $(POLICY_NAME).pp

$(POLICY_NAME).pp: $(POLICY_NAME).te $(POLICY_NAME).fc
	@if [ ! -f $(SELINUX_DEVEL)/Makefile ]; then \
		echo "ERROR: $(SELINUX_DEVEL)/Makefile not found."; \
		echo "Install it with: sudo zypper in selinux-policy-devel"; \
		exit 1; \
	fi
	make -f $(SELINUX_DEVEL)/Makefile $(POLICY_NAME).pp

install: $(POLICY_NAME).pp
	sudo semodule -i $(POLICY_NAME).pp
	@echo "Installing file context for /usr/local/bin/mac_benchmark"
	sudo semanage fcontext -a -t mac_benchmark_exec_t '/usr/local/bin/mac_benchmark' 2>/dev/null || true
	sudo restorecon -v /usr/local/bin/mac_benchmark || true
	@echo "Module installed. Toggle with: sudo setsebool mac_benchmark_deny_mode on|off"

remove:
	sudo semodule -r $(POLICY_NAME) || true
	sudo semanage fcontext -d '/usr/local/bin/mac_benchmark' 2>/dev/null || true

reload: remove all install

clean:
	rm -f *.pp *.if tmp/* 2>/dev/null || true
	rm -rf tmp

.PHONY: all install remove reload clean
