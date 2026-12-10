/*
 * pulse_gen.c — injects a real MsgSendPulse() burst on the witness server's
 * channel before the target request arrives, exercising the rcvid > 0 pulse
 * guard of the receive-boundary choreography: every pulse must return
 * (long long)$rax == 0 at the caller return site and be skipped, never
 * counted as a message occurrence.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/netmgr.h>
#include <unistd.h>

#define WNAME "witness/robot_safe_stop"

int main(int argc, char *argv[])
{
    const int count = (argc > 1) ? atoi(argv[1]) : 3;

    const int coid = name_open(WNAME, 0);
    if (coid == -1) {
        fprintf(stderr, "PULSE_OPEN_FAILED errno=%d\n", errno);
        return EXIT_FAILURE;
    }

    for (int i = 0; i < count; ++i) {
        const int code = 65 + i; /* 'A', 'B', 'C', ... */
        const long value = 0x1000 + i;
        if (MsgSendPulse(coid, -1, code, value) == -1) {
            fprintf(stderr, "PULSE_SEND_FAILED i=%d errno=%d\n", i, errno);
            return EXIT_FAILURE;
        }
    }
    printf("WPULSE_SENT count=%d\n", count);
    fflush(stdout);
    return EXIT_SUCCESS;
}
