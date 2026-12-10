#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <secpol/secpol.h>

_Static_assert(sizeof(struct _pulse) == 24,
               "QNX 8.0 struct _pulse must be 24 bytes");

static const char vault_path[] = "/dev/vault_demo";
static const char vault_payload[] = "vault-demo\n";

static int vault_read(resmgr_context_t *context, io_read_t *message,
                      RESMGR_OCB_T *ocb)
{
    const int status = iofunc_read_verify(context, message, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((message->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE || ocb->offset < 0) {
        return EINVAL;
    }
    const size_t payload_size = sizeof(vault_payload) - 1;
    const size_t offset = (size_t)ocb->offset;
    const size_t available = offset < payload_size ? payload_size - offset : 0;
    const uint64_t requested = _IO_READ_GET_NBYTES(message);
    const size_t length = requested < available ? (size_t)requested : available;

    _IO_SET_READ_NBYTES(context, length);
    if (length == 0) {
        return _RESMGR_NPARTS(0);
    }
    SETIOV_CONST(context->iov, vault_payload + offset, length);
    ocb->offset += length;
    return _RESMGR_NPARTS(1);
}

int main(int argc, char *argv[])
{
    const int plain = argc == 2 && strcmp(argv[1], "--plain-attach") == 0;
    if (argc != 1 && !plain) {
        fprintf(stderr, "Usage: %s [--plain-attach]\n", argv[0]);
        return EXIT_FAILURE;
    }

    dispatch_t *dispatch = dispatch_create();
    if (dispatch == NULL) {
        perror("dispatch_create");
        return EXIT_FAILURE;
    }

    resmgr_attr_t resource = {0};
    resource.nparts_max = 1;
    resource.msg_max_size = 2048;
    resmgr_connect_funcs_t connect;
    resmgr_io_funcs_t io;
    iofunc_attr_t device;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect, _RESMGR_IO_NFUNCS, &io);
    iofunc_attr_init(&device, S_IFREG | 0444, NULL, NULL);
    device.nbytes = sizeof(vault_payload) - 1;
    io.read = vault_read;

    const char *attach_api = plain ? "resmgr_attach" : "secpol_resmgr_attach";
    const int attach_id = plain
        ? resmgr_attach(dispatch, &resource, vault_path, _FTYPE_ANY, 0,
                        &connect, &io, &device)
        : secpol_resmgr_attach(NULL, dispatch, &resource, vault_path,
                               _FTYPE_ANY, 0, &connect, &io, &device, NULL);
    if (attach_id == -1) {
        perror(attach_api);
        return EXIT_FAILURE;
    }

    dispatch_context_t *context = dispatch_context_alloc(dispatch);
    if (context == NULL) {
        perror("dispatch_context_alloc");
        return EXIT_FAILURE;
    }
    printf("VAULT_READY path=%s attach=%s\n", vault_path, attach_api);
    fflush(stdout);

    for (;;) {
        context = dispatch_block(context);
        if (context == NULL) {
            perror("dispatch_block");
            return EXIT_FAILURE;
        }
        dispatch_handler(context);
    }
}
