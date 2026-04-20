CC      = gcc
TARGET  = mac_benchmark
CFLAGS  = -O2 -Wall -Wextra -g -D_GNU_SOURCE -I./src
LDFLAGS = -lm

SRCS = src/main.c \
       src/core/stats.c \
       src/core/runner.c \
       src/benchmarks/bench_network.c \
       src/benchmarks/bench_ptrace.c \
       src/benchmarks/bench_setuid.c \
       src/output/csv_writer.c \
       src/output/report.c \
       src/utils/sysinfo.c

OBJS = $(SRCS:.c=.o)

all: $(TARGET)
	@echo "Build OK -> ./$(TARGET)  |  run: sudo ./$(TARGET) --help"

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

run: $(TARGET)
	sudo ./$(TARGET) --iters 10000 --outdir results

quick: $(TARGET)
	sudo ./$(TARGET) --iters 100 --mode continuous --policy allow --outdir results_quick

clean:
	find src -name "*.o" -delete && rm -f $(TARGET)

distclean: clean
	rm -rf results/ results_quick/

.PHONY: all run quick clean distclean