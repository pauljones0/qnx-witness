/*
 * watchdog_probe.c — deterministic application oracle for the receive-boundary
 * experiment. Sends one request to the witness server with a 3 s reply
 * watchdog (TimerTimeout, _NTO_TIMEOUT_REPLY) and prints a machine-checkable
 * verdict line:
 *
 *   success    -> CLIENT_OK status=0x5a55 torque=42.0
 *   unblocked  -> CLIENT_UNBLOCKED errno=<n> (errno 3 = ESRCH when the server
 *                 generation dies after receiving; errno 260 = ETIMEDOUT when
 *                 the server stalls before replying past the watchdog)
 *
 * Exit code 0 only for CLIENT_OK or CLIENT_UNBLOCKED errno=3 (ESRCH), i.e.
 * the two semantically expected outcomes of the whitelisted experiments.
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

    /* 3 s watchdog covering BOTH blocking phases: the send phase (server not
     * receiving -> MsgSend force-unblocks with ETIMEDOUT at the kernel) and
     * the reply phase (server holding the message -> the kernel notifies the
     * server via _PULSE_CODE_UNBLOCK; the server gates the unblock). */
    const _Uint64t ntime = 3000000000ULL; /* ns */
    TimerTimeout(CLOCK_MONOTONIC,
                 _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &ntime, NULL);

    wreq_t req;
    memset(&req, 0, sizeof req);
    req.magic = WREQ_MAGIC;
    req.seq = seq;

    wrsp_t rsp;
    memset(&rsp, 0, sizeof rsp);

    const int rc = MsgSend(coid, &req, sizeof req, &rsp, sizeof rsp);
    if (rc == -1) {
        const int err = errno;
        printf("CLIENT_UNBLOCKED errno=%d seq=%u\n", err, seq);
        fflush(stdout);
        return err == ESRCH ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    printf("CLIENT_OK status=0x%x torque=%.1f seq=%u\n", rsp.status, rsp.torque,
           seq);
    fflush(stdout);
    return rsp.status == 0x5a55u ? EXIT_SUCCESS : EXIT_FAILURE;
}
