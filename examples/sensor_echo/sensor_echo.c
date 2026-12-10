#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/neutrino.h>
#include <unistd.h>

_Static_assert(sizeof(struct _pulse) == 24,
               "QNX 8.0 struct _pulse must be 24 bytes");

typedef struct {
    uint32_t sequence;
    uint32_t reading;
} sensor_request_t;

typedef struct {
    uint32_t sequence;
    uint32_t echo;
} sensor_reply_t;

int main(void)
{
    name_attach_t *attachment = name_attach(NULL, "witness/sensor_echo", 0);
    if (attachment == NULL) {
        perror("name_attach");
        return EXIT_FAILURE;
    }
    printf("SENSOR_READY pid=%ld chid=%d\n", (long)getpid(), attachment->chid);
    fflush(stdout);
    for (;;) {
        union {
            sensor_request_t request;
            struct _pulse pulse;
            unsigned char storage[64];
        } input;
        struct _msg_info info;
        memset(&input, 0, sizeof input);
        const int rcvid = MsgReceivev(attachment->chid, NULL, 0, &info);
        if (rcvid <= 0) {
            continue;
        }
        sensor_request_t request;
        const ssize_t received = MsgRead(rcvid, &request, sizeof request, 0);
        if (received != (ssize_t)sizeof request) {
            MsgError(rcvid, EINVAL);
            continue;
        }
        sensor_reply_t reply = {request.sequence, request.reading};
        struct iovec reply_iov;
        SETIOV(&reply_iov, &reply, sizeof reply);
        if (MsgReplyv(rcvid, EOK, &reply_iov, 1) == -1) {
            fprintf(stderr, "SENSOR_REPLY errno=%d\n", errno);
        }
    }
}
