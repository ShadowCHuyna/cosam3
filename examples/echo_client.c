// usage: echo_client <destination pubkey>
#define CO_IMPLEMENTATION
#include "co.h"
#include "cosam3.h"

#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void echo_client(void *arg) {
    const char *destkey = (const char *)arg;
    cosam3_session_t ses = {.fd=-1};

    if (cosam3_create_session(&ses, NULL, 0, NULL, COSAM3_SESSION_STREAM, COSAM3_SIG_EDDSA_SHA512_ED25519, NULL) < 0) {
        fprintf(stderr, "session failed: %s\n", ses.error);
        return;
    }

    cosam3_connection_t *conn = cosam3_stream_connect(&ses, destkey);
    if (conn == NULL) {
        fprintf(stderr, "connect failed: %s\n", ses.error);
        cosam3_close_session(&ses);
        return;
    }

    char buf[4096];
    char echoed[4096];

    while (co_poll(STDIN_FILENO, POLLIN, -1) > 0) {
        int n = co_read(STDIN_FILENO, buf, sizeof(buf));
        if (n <= 0) break;
        cosam3_tcp_send(conn->fd, buf, n);
        if (cosam3_tcp_receive_str(conn->fd, echoed, sizeof(echoed)) < 0)
            break;
        printf("< %s\n", echoed);
    }

    cosam3_close_connection(conn);
    cosam3_close_session(&ses);
}

int main(int argc, char **argv) {
    co_sched_t sched;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <destination pubkey>\n", argv[0]);
        return 1;
    }

    co_sched_init(&sched);
    co_sched_spawn(&sched, echo_client, argv[1]);
    co_sched_run(&sched);

    co_sched_free(&sched);
    return 0;
}