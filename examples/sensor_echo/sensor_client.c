#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/netmgr.h>

_Static_assert(sizeof(struct _pulse) == 24,
               "QNX 8.0 struct _pulse must be 24 bytes");

typedef struct {
    uint32_t sequence;
    uint32_t reading;
} sensor_request_t;

int main(void)
{
    const int connection = name_open("witness/sensor_echo", 0);
    if (connection == -1) {
        perror("name_open");
        return EXIT_FAILURE;
    }
    const sensor_request_t request = {7, 19};
    if (MsgSend(connection, &request, sizeof request, NULL, 0) == -1) {
        fprintf(stderr, "SENSOR_SEND errno=%d\n", errno);
        return EXIT_FAILURE;
    }
    puts("SENSOR_ECHO_OK sequence=7");
    return EXIT_SUCCESS;
}
