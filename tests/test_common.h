#ifndef COSAM3_TEST_COMMON_H
#define COSAM3_TEST_COMMON_H

#include <check.h>

#include "co.h"
#include "cosam3.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Run one coroutine to completion on a fresh scheduler. */
static inline void test_run(co_fn fn, void *arg) {
  co_sched_t sched;

  ck_assert_int_eq(co_sched_init(&sched), 0);
  ck_assert_ptr_nonnull(co_sched_spawn(&sched, fn, arg));
  co_sched_run(&sched);
  co_sched_free(&sched);
}

/* Run two coroutines on one scheduler (usually a mock server and a client). */
static inline void test_run2(co_fn fn1, void *arg1, co_fn fn2, void *arg2) {
  co_sched_t sched;

  ck_assert_int_eq(co_sched_init(&sched), 0);
  ck_assert_ptr_nonnull(co_sched_spawn(&sched, fn1, arg1));
  ck_assert_ptr_nonnull(co_sched_spawn(&sched, fn2, arg2));
  co_sched_run(&sched);
  co_sched_free(&sched);
}

typedef struct {
  int fd;
  int rc;
} test_close_fd_ctx_t;

static inline void test_close_fd_coro(void *arg) {
  test_close_fd_ctx_t *c = arg;

  c->rc = cosam3_tcp_disconnect(c->fd);
}

static inline int test_close_fd(int fd) {
  test_close_fd_ctx_t c = {.fd = fd};

  test_run(test_close_fd_coro, &c);
  return c.rc;
}

typedef struct {
  cosam3_session_t *ses;
  int rc;
} test_close_session_ctx_t;

static inline void test_close_session_coro(void *arg) {
  test_close_session_ctx_t *c = arg;

  c->rc = cosam3_close_session(c->ses);
}

static inline int test_close_session(cosam3_session_t *ses) {
  test_close_session_ctx_t c = {.ses = ses};

  test_run(test_close_session_coro, &c);
  return c.rc;
}

typedef struct {
  cosam3_connection_t *conn;
  int rc;
} test_close_conn_ctx_t;

static inline void test_close_conn_coro(void *arg) {
  test_close_conn_ctx_t *c = arg;

  c->rc = cosam3_close_connection(c->conn);
}

static inline int test_close_connection(cosam3_connection_t *conn) {
  test_close_conn_ctx_t c = {.conn = conn};

  test_run(test_close_conn_coro, &c);
  return c.rc;
}

/*
 * Create a listening TCP socket on 127.0.0.1 and return its fd.  The chosen
 * port is stored in *port.  Must be called outside a coroutine.
 */
static inline int test_listen_loopback(int *port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  int one = 1;
  struct sockaddr_in addr;
  socklen_t alen = sizeof(addr);

  ck_assert_int_ge(fd, 0);
  (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;

  ck_assert_int_eq(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), 0);
  ck_assert_int_eq(listen(fd, 16), 0);
  ck_assert_int_eq(getsockname(fd, (struct sockaddr *)&addr, &alen), 0);
  ck_assert_int_eq(addr.sin_family, AF_INET);

  *port = ntohs(addr.sin_port);
  return fd;
}

/*
 * Coroutine-only accept with a timeout, so a broken test cannot hang the
 * scheduler forever waiting for a connection that will never come.
 */
static inline int test_accept(int listen_fd, int timeout_ms) {
  int rc = co_poll(listen_fd, POLLIN, timeout_ms);

  if (rc <= 0) {
    errno = (rc == 0 ? ETIMEDOUT : EIO);
    return -1;
  }
  return co_accept(listen_fd, NULL, NULL);
}

/* Coroutine-only: read one line and check that it starts with prefix. */
static inline int test_read_expect(int fd, const char *prefix, char *line,
                                   size_t line_size) {
  if (cosam3_tcp_receive_str(fd, line, line_size) < 0)
    return 0;
  return strncmp(line, prefix, strlen(prefix)) == 0;
}

/* Coroutine-only: send a NUL-terminated string without the NUL. */
static inline int test_send_str(int fd, const char *s) {
  return cosam3_tcp_send(fd, s, strlen(s)) == 0;
}

/* Fill buf with len copies of ch and terminate it. */
static inline void test_make_key(char *buf, size_t len, char ch) {
  memset(buf, ch, len);
  buf[len] = 0;
}

#endif /* COSAM3_TEST_COMMON_H */
