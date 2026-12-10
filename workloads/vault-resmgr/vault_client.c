#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <time.h>
#include <unistd.h>

static const char vault_path[] = "/dev/vault_demo";
static const char expected_payload[] = "vault-demo\n";

int main(int argc, char *argv[])
{
    const int identity_only = argc == 2 && strcmp(argv[1], "--identity-only") == 0;
    const int reply_timeout = argc == 2 && strcmp(argv[1], "--reply-timeout") == 0;
    if (argc != 1 && !identity_only && !reply_timeout) {
        fprintf(stderr, "Usage: %s [--identity-only|--reply-timeout]\n", argv[0]);
        return EXIT_FAILURE;
    }

    printf("CLIENT pid=%ld uid=%lu gid=%lu\n",
           (long)getpid(), (unsigned long)geteuid(), (unsigned long)getegid());
    fflush(stdout);
    /* Give the lab observer time to record this PID's live security type. */
    sleep(2);
    if (identity_only) {
        return EXIT_SUCCESS;
    }

    const int fd = open(vault_path, O_RDONLY);
    if (fd == -1) {
        const int error = errno;
        fprintf(stderr, "OPEN_FAILED path=%s errno=%d message=%s\n",
                vault_path, error, strerror(error));
        return error == EACCES || error == EPERM ? 2 : EXIT_FAILURE;
    }

    char payload[sizeof(expected_payload)];
    if (reply_timeout) {
        printf("VAULT_TIMEOUT_ARMED ms=3000 phase=read\n");
        fflush(stdout);
        const _Uint64t timeout_ns = 3000000000ULL;
        if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
                         NULL, &timeout_ns, NULL) == -1) {
            perror("TimerTimeout");
            close(fd);
            return EXIT_FAILURE;
        }
    }
    const ssize_t length = read(fd, payload, sizeof(payload));
    if (length == -1) {
        const int error = errno;
        close(fd);
        fprintf(stderr, "READ_FAILED path=%s bytes=-1 errno=%d message=%s\n",
                vault_path, error, strerror(error));
        return EXIT_FAILURE;
    }
    close(fd);
    if (length != sizeof(expected_payload) - 1 ||
        memcmp(payload, expected_payload, sizeof(expected_payload) - 1) != 0) {
        fprintf(stderr, "READ_FAILED path=%s bytes=%zd\n", vault_path, length);
        return EXIT_FAILURE;
    }
    printf("READ_OK path=%s bytes=%zd payload=%s", vault_path, length,
           expected_payload);
    return EXIT_SUCCESS;
}
