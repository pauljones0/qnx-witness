QCC ?= qcc
OUT ?= ../../build/vault-resmgr
VARIANT ?= gcc_ntox86_64
CFLAGS = -V$(VARIANT) -std=c11 -D_QNX_SOURCE -Wall -Wextra -Werror -g -O0 -fdebug-prefix-map=$(CURDIR)=.
ARMFLAGS = -Vgcc_ntoaarch64le -std=c11 -D_QNX_SOURCE -Wall -Wextra -Werror -fdebug-prefix-map=$(CURDIR)=. -c -o /dev/null

.PHONY: all armcheck
all: $(OUT)/vault_service $(OUT)/vault_client

$(OUT)/vault_service: vault_service.c | $(OUT)
	$(QCC) $(CFLAGS) -o "$@" "$<" -lsecpol
$(OUT)/vault_client: vault_client.c | $(OUT)
	$(QCC) $(CFLAGS) -o "$@" "$<"

armcheck:
	$(QCC) $(ARMFLAGS) vault_service.c
	$(QCC) $(ARMFLAGS) vault_client.c
	@echo ARM_COMPILE_CHECK_OK

$(OUT):
	mkdir -p "$@"
