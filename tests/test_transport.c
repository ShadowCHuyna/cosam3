#include <check.h>

#include "test_common.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

typedef struct {
  int wfd;
  int rfd;
  ssize_t wres;
  ssize_t r1;
  ssize_t r2;
  int err;
  char buf[64];
} io_ctx_t;

static void io_writer(void *arg) {
  io_ctx_t *c = arg;

  c->wres = cosam3_tcp_send(c->wfd, "hello world", 11);
}

static void io_reader_partial(void *arg) {
  io_ctx_t *c = arg;

  c->r1 = cosam3_tcp_receive_ex(c->rfd, c->buf, 5, 1);
  if (c->r1 == 5)
    c->r2 = cosam3_tcp_receive(c->rfd, c->buf + 5, 6);
  else
    c->err = errno;
}

START_TEST(test_send_receive_partial) {
  int sp[2];
  io_ctx_t c;

  memset(&c, 0, sizeof(c));
  ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sp), 0);

  c.wfd = sp[0];
  c.rfd = sp[1];
  test_run2(io_reader_partial, &c, io_writer, &c);

  ck_assert_int_eq(c.wres, 0);
  ck_assert_int_eq(c.r1, 5);
  ck_assert_int_eq(c.r2, 6);
  ck_assert_int_eq(memcmp(c.buf, "hello world", 11), 0);

  close(sp[0]);
  close(sp[1]);
}
END_TEST

static void exact_writer(void *arg) {
  io_ctx_t *c = arg;

  c->wres = cosam3_tcp_send(c->wfd, "abc", 3);
  co_sleep_ms(20);
  if (c->wres == 0)
    c->wres = cosam3_tcp_send(c->wfd, "def", 3);
}

static void exact_reader(void *arg) {
  io_ctx_t *c = arg;

  c->r1 = cosam3_tcp_receive(c->rfd, c->buf, 6);
  c->err = errno;
}

START_TEST(test_receive_exact_multiple_writes) {
  int sp[2];
  io_ctx_t c;

  memset(&c, 0, sizeof(c));
  ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sp), 0);

  c.wfd = sp[0];
  c.rfd = sp[1];
  test_run2(exact_reader, &c, exact_writer, &c);

  ck_assert_int_eq(c.r1, 6);
  ck_assert_int_eq(memcmp(c.buf, "abcdef", 6), 0);

  close(sp[0]);
  close(sp[1]);
}
END_TEST

typedef struct {
  int wfd;
  int rfd;
  char line1[32];
  char line2[32];
  int r1;
  int r2;
  int wr;
} str_ctx_t;

static void str_reader(void *arg) {
  str_ctx_t *c = arg;

  c->r1 = cosam3_tcp_receive_str(c->rfd, c->line1, sizeof(c->line1));
  if (c->r1 == 0)
    c->r2 = cosam3_tcp_receive_str(c->rfd, c->line2, sizeof(c->line2));
}

static void str_writer(void *arg) {
  str_ctx_t *c = arg;

  c->wr = cosam3_tcp_send(c->wfd, "hel", 3);
  co_sleep_ms(20);
  if (c->wr == 0)
    c->wr = cosam3_tcp_send(c->wfd, "lo\nsecond\n", 10);
}

START_TEST(test_receive_str_multiple_writes) {
  int sp[2];
  str_ctx_t c;

  memset(&c, 0, sizeof(c));
  ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sp), 0);

  c.wfd = sp[0];
  c.rfd = sp[1];
  test_run2(str_reader, &c, str_writer, &c);

  ck_assert_int_eq(c.r1, 0);
  ck_assert_int_eq(c.r2, 0);
  ck_assert_int_eq(c.wr, 0);
  ck_assert_str_eq(c.line1, "hello");
  ck_assert_str_eq(c.line2, "second");

  close(sp[0]);
  close(sp[1]);
}
END_TEST

typedef struct {
  int wfd;
  int rfd;
  int r;
  int wr;
  int err;
  char line[8];
} line_ctx_t;

static void long_line_reader(void *arg) {
  line_ctx_t *c = arg;

  c->r = cosam3_tcp_receive_str(c->rfd, c->line, sizeof(c->line));
  c->err = errno;
}

static void long_line_writer(void *arg) {
  line_ctx_t *c = arg;

  c->wr = cosam3_tcp_send(c->wfd, "0123456789\n", 11);
}

START_TEST(test_receive_str_too_long) {
  int sp[2];
  line_ctx_t c;

  memset(&c, 0, sizeof(c));
  ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sp), 0);

  c.wfd = sp[0];
  c.rfd = sp[1];
  test_run2(long_line_reader, &c, long_line_writer, &c);

  ck_assert_int_eq(c.r, -1);
  ck_assert_int_eq(c.wr, 0);
  ck_assert_int_eq(c.err, EMSGSIZE);

  close(sp[0]);
  close(sp[1]);
}
END_TEST

START_TEST(test_receive_str_eof) {
  int sp[2];
  line_ctx_t c;

  memset(&c, 0, sizeof(c));
  ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sp), 0);

  ck_assert_int_eq((int)write(sp[0], "abc", 3), 3);
  close(sp[0]);

  c.rfd = sp[1];
  test_run(long_line_reader, &c);

  ck_assert_int_eq(c.r, -1);
  ck_assert_int_eq(c.err, ECONNRESET);

  close(sp[1]);
}
END_TEST

static void eof_reader(void *arg) {
  line_ctx_t *c = arg;

  c->r = (int)cosam3_tcp_receive(c->rfd, c->line, sizeof(c->line));
  c->err = errno;
}

START_TEST(test_receive_eof) {
  int sp[2];
  line_ctx_t c;

  memset(&c, 0, sizeof(c));
  ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sp), 0);
  close(sp[0]);

  c.rfd = sp[1];
  test_run(eof_reader, &c);

  ck_assert_int_eq(c.r, 0);

  close(sp[1]);
}
END_TEST

typedef struct {
  int fd;
  ssize_t n;
  int err;
} timeout_ctx_t;

static void timeout_reader(void *arg) {
  timeout_ctx_t *c = arg;
  char ch;

  c->n = cosam3_tcp_receive(c->fd, &ch, 1);
  c->err = errno;
}

START_TEST(test_receive_timeout) {
  int sp[2];
  timeout_ctx_t c;

  memset(&c, 0, sizeof(c));
  ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sp), 0);
  ck_assert_int_eq(cosam3_tcp_set_timeout_receive(sp[0], 50), 0);

  c.fd = sp[0];
  test_run(timeout_reader, &c);

  ck_assert_int_eq(c.n, -1);
  ck_assert_int_eq(c.err, ETIMEDOUT);

  /* disconnect outside a coroutine must fail */
  ck_assert_int_eq(cosam3_tcp_disconnect(sp[0]), -1);
  ck_assert_int_eq(test_close_fd(sp[0]), 0);
  close(sp[1]);
}
END_TEST

static void printf_writer(void *arg) {
  io_ctx_t *c = arg;

  c->wres = cosam3_tcp_printf(c->wfd, "X%d\n", 42);
}

static void printf_reader(void *arg) {
  io_ctx_t *c = arg;

  c->r1 = cosam3_tcp_receive(c->rfd, c->buf, 4);
  c->err = errno;
}

START_TEST(test_tcp_printf) {
  int sp[2];
  io_ctx_t c;

  memset(&c, 0, sizeof(c));
  ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sp), 0);

  c.wfd = sp[0];
  c.rfd = sp[1];
  test_run2(printf_reader, &c, printf_writer, &c);

  ck_assert_int_eq(c.wres, 0);
  ck_assert_int_eq(c.r1, 4);
  ck_assert_int_eq(memcmp(c.buf, "X42\n", 4), 0);

  close(sp[0]);
  close(sp[1]);
}
END_TEST

START_TEST(test_timeout_argument_validation) {
  ck_assert_int_eq(cosam3_tcp_set_timeout_receive(-1, 100), -1);
  ck_assert_int_eq(cosam3_tcp_set_timeout_send(-1, 100), -1);
  ck_assert_int_eq(cosam3_tcp_set_timeout_receive(0, -1), -1);
  ck_assert_int_eq(cosam3_tcp_set_timeout_send(0, -1), -1);
}
END_TEST

typedef struct {
  int port;
  int rc1;
  int rc2;
  uint32_t ip;
} udp_ctx_t;

static void udp_sender(void *arg) {
  udp_ctx_t *c = arg;

  c->rc1 = cosam3_udp_send_to("127.0.0.1", c->port, "one", 3, &c->ip);
  c->rc2 =
      cosam3_udp_send_to_ip(htonl(INADDR_LOOPBACK), c->port, "two", 3);
}

START_TEST(test_udp_send) {
  struct sockaddr_in addr;
  struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
  socklen_t alen = sizeof(addr);
  char buf[16];
  int got_one = 0;
  int got_two = 0;
  int fd;
  int one = 1;
  udp_ctx_t c;

  fd = socket(AF_INET, SOCK_DGRAM, 0);
  ck_assert_int_ge(fd, 0);
  (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  ck_assert_int_eq(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), 0);
  ck_assert_int_eq(getsockname(fd, (struct sockaddr *)&addr, &alen), 0);

  memset(&c, 0, sizeof(c));
  c.port = ntohs(addr.sin_port);
  test_run(udp_sender, &c);

  ck_assert_int_eq(c.rc1, 0);
  ck_assert_int_eq(c.rc2, 0);
  ck_assert_uint_eq(c.ip, htonl(INADDR_LOOPBACK));

  for (int i = 0; i < 2; ++i) {
    ssize_t n = recv(fd, buf, sizeof(buf), 0);

    ck_assert_int_eq(n, 3);
    if (memcmp(buf, "one", 3) == 0)
      got_one = 1;
    else if (memcmp(buf, "two", 3) == 0)
      got_two = 1;
  }

  ck_assert_int_eq(got_one, 1);
  ck_assert_int_eq(got_two, 1);
  close(fd);
}
END_TEST

Suite *test_transport_suite(void) {
  Suite *s = suite_create("transport");
  TCase *tc = tcase_create("transport");
  tcase_set_timeout(tc, 30);

  tcase_add_test(tc, test_send_receive_partial);
  tcase_add_test(tc, test_receive_exact_multiple_writes);
  tcase_add_test(tc, test_receive_str_multiple_writes);
  tcase_add_test(tc, test_receive_str_too_long);
  tcase_add_test(tc, test_receive_str_eof);
  tcase_add_test(tc, test_receive_eof);
  tcase_add_test(tc, test_receive_timeout);
  tcase_add_test(tc, test_tcp_printf);
  tcase_add_test(tc, test_timeout_argument_validation);
  tcase_add_test(tc, test_udp_send);

  suite_add_tcase(s, tc);
  return s;
}
