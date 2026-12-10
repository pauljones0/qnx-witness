QCC ?= qcc
OUT ?= ../../build/robot-safe-stop
VARIANT ?= gcc_ntox86_64
CFLAGS = -V$(VARIANT) -std=c11 -D_QNX_SOURCE -Wall -Wextra -Werror -g -O0 -fdebug-prefix-map=$(CURDIR)=.
ARMFLAGS = -Vgcc_ntoaarch64le -std=c11 -D_QNX_SOURCE -Wall -Wextra -Werror -fdebug-prefix-map=$(CURDIR)=. -c -o /dev/null
BINS = $(OUT)/planner_srv $(OUT)/watchdog_probe $(OUT)/actuator_ctl $(OUT)/pulse_gen

.PHONY: all armcheck
all: $(BINS)

$(OUT)/planner_srv: planner_srv.c | $(OUT)
	$(QCC) $(CFLAGS) -o "$@" "$<"
$(OUT)/watchdog_probe: watchdog_probe.c | $(OUT)
	$(QCC) $(CFLAGS) -o "$@" "$<"
$(OUT)/actuator_ctl: actuator_ctl.c | $(OUT)
	$(QCC) $(CFLAGS) -o "$@" "$<"
$(OUT)/pulse_gen: pulse_gen.c | $(OUT)
	$(QCC) $(CFLAGS) -o "$@" "$<"

armcheck:
	$(QCC) $(ARMFLAGS) planner_srv.c
	$(QCC) $(ARMFLAGS) watchdog_probe.c
	$(QCC) $(ARMFLAGS) actuator_ctl.c
	$(QCC) $(ARMFLAGS) pulse_gen.c
	@echo ARM_COMPILE_CHECK_OK

$(OUT):
	mkdir -p "$@"
