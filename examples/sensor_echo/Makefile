QCC ?= qcc
OUT ?= ../../build/sensor_echo
VARIANT ?= gcc_ntox86_64
CFLAGS = -V$(VARIANT) -std=c11 -D_QNX_SOURCE -Wall -Wextra -Werror -g -O0 -fdebug-prefix-map=$(CURDIR)=.
ARMFLAGS = -Vgcc_ntoaarch64le -std=c11 -D_QNX_SOURCE -Wall -Wextra -Werror -fdebug-prefix-map=$(CURDIR)=. -c -o /dev/null

.PHONY: all armcheck
all: $(OUT)/sensor_echo $(OUT)/sensor_client
$(OUT)/sensor_echo: sensor_echo.c | $(OUT)
	$(QCC) $(CFLAGS) -o "$@" "$<"
$(OUT)/sensor_client: sensor_client.c | $(OUT)
	$(QCC) $(CFLAGS) -o "$@" "$<"
armcheck:
	$(QCC) $(ARMFLAGS) sensor_echo.c
	$(QCC) $(ARMFLAGS) sensor_client.c
	@echo ARM_COMPILE_CHECK_OK
$(OUT):
	mkdir -p "$@"
