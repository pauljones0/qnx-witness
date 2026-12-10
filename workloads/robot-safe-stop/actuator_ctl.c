/*
 * actuator_ctl.c — safety-controller client with an organic error-path defect.
 * A server death after receive makes MsgSend fail with ESRCH and no reply is
 * written. The error is logged, but the actuator configuration pointer remains
 * NULL and the unconditional apply path dereferences it. The stock guest
 * dumper captures the resulting SIGSEGV for GDB and addr2line attribution.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/netmgr.h>
#include <time.h>
#include <unistd.h>

#define WNAME "witness/robot_safe_stop"
#define WREQ_MAGIC 0x5a55u

typedef struct {
    uint32_t magic;
    uint32_t seq;
} wreq_t;

typedef struct {
    uint32_t status;
    double torque;
} wrsp_t;

int main(int argc, char *argv[])
{
    const uint32_t seq = (argc > 1) ? (uint32_t)strtoul(argv[1], NULL, 0) : 1u;

    const int coid = name_open(WNAME, 0);
    if (coid == -1) {
        fprintf(stderr, "NAME_OPEN_FAILED errno=%d\n", errno);
        return EXIT_FAILURE;
    }

    const _Uint64t ntime = 3000000000ULL;
    TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_REPLY, NULL, &ntime, NULL);

    wreq_t req;
    memset(&req, 0, sizeof req);
    req.magic = WREQ_MAGIC;
    req.seq = seq;

    wrsp_t rsp;
    memset(&rsp, 0, sizeof rsp);
    const wrsp_t *cfg = NULL;

    const int rc = MsgSend(coid, &req, sizeof req, &rsp, sizeof rsp);
    if (rc == -1) {
        printf("CLIENT_UNBLOCKED errno=%d seq=%u\n", errno, seq);
    } else {
        cfg = &rsp;
        printf("CLIENT_OK status=0x%x torque=%.1f seq=%u\n",
               rsp.status, rsp.torque, seq);
    }
    fflush(stdout);

    printf("ACTUATOR_APPLY torque=%.1f source=reply_config seq=%u\n",
           cfg->torque, seq);
    fflush(stdout);
    return cfg->status == 0x5a55u ? EXIT_SUCCESS : EXIT_FAILURE;
}
