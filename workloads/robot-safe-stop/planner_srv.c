/*
 * planner_srv.c — raw MsgReceive() loop used as the receive-boundary experiment
 * target. C11, built with: qcc -Vgcc_ntox86_64 -std=c11 -D_QNX_SOURCE -g -O0
 *
 * Protocol: one request struct in, one reply struct out. Pulses are received
 * on the same channel and reported, never replied to ("Don't reply to a
 * pulse."). A "torque" field models an actuator command so the downstream
 * safe-state delta is observable.
 */
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <unistd.h>

#define WNAME "witness/robot_safe_stop"
#define WREQ_MAGIC 0x5a55u

_Static_assert(sizeof(struct _pulse) == 24,
               "QNX 8.0 struct _pulse must be 24 bytes");

typedef struct {
    uint32_t magic;
    uint32_t seq;
} wreq_t;

/* QNX 8.0 struct _pulse is 24 bytes on both verified target architectures.
 * An 8-byte receive buffer fails the pulse copy with EFAULT (errno 14). */
typedef union {
    wreq_t req;
    struct _pulse pulse;
    char pad[32];
} wbuf_t;

typedef struct {
    uint32_t status;
    double torque;
} wrsp_t;

int main(void)
{
    struct sched_param param;
    memset(&param, 0, sizeof param);
    param.sched_priority = 20;
    param.sched_ss_low_priority = 10;
    param.sched_ss_max_repl = 8;
    param.sched_ss_repl_period.tv_sec = 1;
    param.sched_ss_repl_period.tv_nsec = 0;
    param.sched_ss_init_budget.tv_sec = 0;
    param.sched_ss_init_budget.tv_nsec = 100000000;
    if (sched_setscheduler(0, SCHED_SPORADIC, &param) == -1) {
        perror("sched_setscheduler(SCHED_SPORADIC)");
        return EXIT_FAILURE;
    }
    const int scheduler = sched_getscheduler(0);
    if (scheduler != SCHED_SPORADIC) {
        if (scheduler == -1) {
            perror("sched_getscheduler");
        } else {
            fprintf(stderr, "PLANNER_SCHED_REFUSED policy=%d expected=%d\n",
                    scheduler, SCHED_SPORADIC);
        }
        return EXIT_FAILURE;
    }

    name_attach_t *att = name_attach(NULL, WNAME, 0);
    if (att == NULL) {
        perror("name_attach");
        return EXIT_FAILURE;
    }

    printf("WREADY name=%s pid=%d chid=%d\n", WNAME, getpid(), att->chid);
    printf("PLANNER_SCHED policy=%d sporadic=1\n", scheduler);
    fflush(stdout);

    for (;;) {
        wbuf_t buf;
        memset(&buf, 0, sizeof buf);
        const rcvid_t rcvid = MsgReceive(att->chid, &buf, sizeof buf, NULL);
        if (rcvid == 0) {
            printf("WPULSE code=%d value=%ld scoid=%ld\n", (int)buf.pulse.code,
                   (long)buf.pulse.value.sival_int, (long)buf.pulse.scoid);
            fflush(stdout);
            continue;
        }
        if (rcvid < 0) {
            printf("WRECV_ERR errno=%d\n", errno);
            fflush(stdout);
            continue;
        }

        printf("WMSG magic=0x%x seq=%u rcvid=%lld\n", buf.req.magic,
               buf.req.seq, (long long)rcvid);
        fflush(stdout);

        wrsp_t rsp;
        memset(&rsp, 0, sizeof rsp);
        rsp.status = buf.req.magic == WREQ_MAGIC ? 0x5a55u : 0x0u;
        rsp.torque = 42.0;
        const int rc = MsgReply(rcvid, rsp.status ? EOK : EINVAL, &rsp, sizeof rsp);
        if (rc == -1) {
            printf("WREPLY_ERR seq=%u errno=%d\n", buf.req.seq, errno);
        } else {
            printf("WREPLY seq=%u status=0x%x torque=%.1f\n", buf.req.seq,
                   rsp.status, rsp.torque);
        }
        fflush(stdout);
    }
}
