// make example E=echo_server
#define CO_IMPLEMENTATION
#include "co.h"
#include "cosam3.h"

#include <stdio.h>
#include <string.h>

static void echo_conn(void *arg) {
    cosam3_connection_t *conn = (cosam3_connection_t *)arg;
    char line[4096];

    while (cosam3_tcp_receive_str(conn->fd, line, sizeof(line)) == 0) {
        cosam3_tcp_send(conn->fd, line, strlen(line));
        cosam3_tcp_send(conn->fd, "\n", 1);
    }

    cosam3_close_connection(conn);
}

static void echo_server(void *arg) {
    (void)arg;
    cosam3_session_t ses = {0};
    ses.fd = -1;

    if (cosam3_create_session(&ses, NULL, 0, NULL, COSAM3_SESSION_STREAM,COSAM3_SIG_EDDSA_SHA512_ED25519, NULL) < 0) {
        fprintf(stderr, "session failed: %s\n", ses.error);
        return;
    }

    printf("destination: %s\n", ses.pubkey);
    fflush(stdout);

    for (;;) {
        cosam3_connection_t *conn = cosam3_stream_accept(&ses);
        if (conn == NULL) break;

        printf("client connected: %s\n", conn->destkey);
        if (co_sched_spawn(co_self()->sched, echo_conn, conn) == NULL)
            cosam3_close_connection(conn);
    }

    cosam3_close_session(&ses);
}

int main(void) {
    co_sched_t sched;
    co_sched_init(&sched);

    co_sched_spawn(&sched, echo_server, NULL);
    co_sched_run(&sched);

    co_sched_free(&sched);
    return 0;
}