/*
 * Standalone leak-check harness for cosam3.
 *
 * This intentionally does not use Check: Check keeps allocations reachable
 * until it exits, which makes heaptrack output noisy.  Every library I/O call
 * is made from a coroutine, as required by the public API.
 *
 * Build/run:
 *   make leak-check
 *   make leak-check-heaptrack
 */

#define CO_IMPLEMENTATION
#include "co.h"

#include "cosam3.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define PUB_LEN 550
#define PRIV_LEN 900

static char g_pub[PUB_LEN + 1];
static char g_priv[PRIV_LEN + 1];

static int fail_at(const char *expr, int line) {
  fprintf(stderr, "leak_check: %s:%d: check failed: %s\n", __FILE__, line,
          expr);
  return 1;
}

#define REQUIRE(expr)                                                          \
  do {                                                                         \
    if (!(expr))                                                               \
      return fail_at(#expr, __LINE__);                                         \
  } while (0)

static int run_one(co_fn fn, void *arg) {
  co_sched_t sched;

  if (co_sched_init(&sched) != 0) {
    fprintf(stderr, "leak_check: co_sched_init failed\n");
    return -1;
  }
  if (co_sched_spawn(&sched, fn, arg) == NULL) {
    fprintf(stderr, "leak_check: co_sched_spawn failed\n");
    co_sched_free(&sched);
    return -1;
  }
  co_sched_run(&sched);
  co_sched_free(&sched);
  return 0;
}

static int run_two(co_fn fn1, void *arg1, co_fn fn2, void *arg2) {
  co_sched_t sched;

  if (co_sched_init(&sched) != 0) {
    fprintf(stderr, "leak_check: co_sched_init failed\n");
    return -1;
  }
  if (co_sched_spawn(&sched, fn1, arg1) == NULL ||
      co_sched_spawn(&sched, fn2, arg2) == NULL) {
    fprintf(stderr, "leak_check: co_sched_spawn failed\n");
    co_sched_free(&sched);
    return -1;
  }
  co_sched_run(&sched);
  co_sched_free(&sched);
  return 0;
}

static int listen_loopback(int type, int *port) {
  struct sockaddr_in addr = {.sin_family = AF_INET,
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  socklen_t alen = sizeof(addr);
  int fd = socket(AF_INET, type, 0);
  int one = 1;

  if (fd < 0)
    return -1;
  (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
      (type == SOCK_STREAM && listen(fd, 16) != 0) ||
      getsockname(fd, (struct sockaddr *)&addr, &alen) != 0) {
    close(fd);
    return -1;
  }
  *port = ntohs(addr.sin_port);
  return fd;
}

static int accept_timeout(int lfd) {
  int rc = co_poll(lfd, POLLIN, 5000);

  if (rc <= 0)
    return -1;
  return co_accept(lfd, NULL, NULL);
}

static int read_prefix(int fd, const char *prefix, char *line, size_t size) {
  if (cosam3_tcp_receive_str(fd, line, size) < 0)
    return 0;
  return strncmp(line, prefix, strlen(prefix)) == 0;
}

////////////////////////////////////////////////////////////////////////////////
// mock SAM server

typedef enum {
  MOCK_SESSION,
  MOCK_GENERATE,
  MOCK_LOOKUP,
  MOCK_STREAM_CONNECT,
  MOCK_STREAM_ACCEPT,
  MOCK_STREAM_FORWARD
} mock_mode_t;

typedef struct {
  int lfd;
  mock_mode_t mode;
  int ok;
} mock_ctx_t;

static int mock_hello(int fd) {
  char line[1024];

  if (!read_prefix(fd, "HELLO VERSION MIN=", line, sizeof(line)))
    return 0;
  return cosam3_tcp_printf(fd, "HELLO REPLY RESULT=OK VERSION=3.1\n") == 0;
}

static int mock_session(int fd) {
  char line[1024];

  if (!mock_hello(fd))
    return 0;
  if (!read_prefix(fd, "SESSION CREATE STYLE=STREAM", line, sizeof(line)))
    return 0;
  if (cosam3_tcp_printf(fd, "SESSION STATUS RESULT=OK DESTINATION=%s\n",
                        g_priv) < 0)
    return 0;
  if (!read_prefix(fd, "NAMING LOOKUP NAME=ME", line, sizeof(line)))
    return 0;
  return cosam3_tcp_printf(fd, "NAMING REPLY RESULT=OK NAME=ME VALUE=%s\n",
                           g_pub) == 0;
}

static int mock_generate(int fd) {
  char line[1024];

  if (!mock_hello(fd))
    return 0;
  if (!read_prefix(fd, "DEST GENERATE", line, sizeof(line)))
    return 0;
  return cosam3_tcp_printf(fd, "DEST REPLY PUB=%s PRIV=%s\n", g_pub, g_priv) ==
         0;
}

static int mock_lookup(int fd) {
  char line[1024];

  if (!mock_hello(fd))
    return 0;
  if (!read_prefix(fd, "NAMING LOOKUP NAME=", line, sizeof(line)))
    return 0;
  return cosam3_tcp_printf(fd, "NAMING REPLY RESULT=OK NAME=me VALUE=%s\n",
                           g_pub) == 0;
}

static int mock_stream_connect(int fd) {
  char line[1024];
  char data[4];

  if (!mock_hello(fd))
    return 0;
  if (!read_prefix(fd, "STREAM CONNECT ID=", line, sizeof(line)))
    return 0;
  if (cosam3_tcp_printf(fd, "STREAM STATUS RESULT=OK\n") < 0)
    return 0;
  if (cosam3_tcp_receive(fd, data, sizeof(data)) != (ssize_t)sizeof(data))
    return 0;
  if (memcmp(data, "ping", sizeof(data)) != 0)
    return 0;
  return cosam3_tcp_send(fd, "pong", 4) == 0;
}

static int mock_stream_accept(int fd) {
  char line[1024];

  if (!mock_hello(fd))
    return 0;
  if (!read_prefix(fd, "STREAM ACCEPT ID=", line, sizeof(line)))
    return 0;
  if (cosam3_tcp_printf(fd, "STREAM STATUS RESULT=OK\n") < 0)
    return 0;
  return cosam3_tcp_printf(fd, "%s\n", g_pub) == 0;
}

static int mock_stream_forward(int fd) {
  char line[1024];

  if (!mock_hello(fd))
    return 0;
  if (!read_prefix(fd, "STREAM FORWARD ID=", line, sizeof(line)))
    return 0;
  return cosam3_tcp_printf(fd, "STREAM STATUS RESULT=OK\n") == 0;
}

static void mock_server(void *arg) {
  mock_ctx_t *m = arg;
  int sfd = -1, cfd = -1;

  sfd = accept_timeout(m->lfd);
  if (sfd < 0)
    return;
  (void)cosam3_tcp_set_timeout_receive(sfd, 5000);

  switch (m->mode) {
  case MOCK_SESSION:
    m->ok = mock_session(sfd);
    break;
  case MOCK_GENERATE:
    m->ok = mock_generate(sfd);
    break;
  case MOCK_LOOKUP:
    m->ok = mock_lookup(sfd);
    break;
  case MOCK_STREAM_CONNECT:
  case MOCK_STREAM_ACCEPT:
  case MOCK_STREAM_FORWARD:
    if (!mock_session(sfd))
      break;
    cfd = accept_timeout(m->lfd);
    if (cfd < 0)
      break;
    (void)cosam3_tcp_set_timeout_receive(cfd, 5000);
    if (m->mode == MOCK_STREAM_CONNECT)
      m->ok = mock_stream_connect(cfd);
    else if (m->mode == MOCK_STREAM_ACCEPT)
      m->ok = mock_stream_accept(cfd);
    else
      m->ok = mock_stream_forward(cfd);
    break;
  }

  if (cfd >= 0)
    (void)cosam3_tcp_disconnect(cfd);
  (void)cosam3_tcp_disconnect(sfd);
}

////////////////////////////////////////////////////////////////////////////////
// protocol clients

typedef struct {
  int lfd;
  int port;
  cosam3_session_t ses;
  cosam3_connection_t *conn;
  int rc;
  int conn_ok;
  int pong_ok;
  int type;
  int pub_len;
  int priv_len;
  int channel_len;
  int destkey_len;
} proto_ctx_t;

static void proto_init(proto_ctx_t *c, int lfd, int port) {
  memset(c, 0, sizeof(*c));
  c->lfd = lfd;
  c->port = port;
  c->ses.fd = -1;
  c->ses.fwd_fd = -1;
  c->rc = -1;
}

static int client_create(proto_ctx_t *c) {
  int rc = cosam3_create_session(
      &c->ses, "127.0.0.1", c->port, NULL, COSAM3_SESSION_STREAM,
      COSAM3_SIG_EDDSA_SHA512_ED25519, NULL);

  if (rc == 0) {
    c->rc = 0;
    c->type = (int)c->ses.type;
    c->pub_len = (int)strlen(c->ses.pubkey);
    c->priv_len = (int)strlen(c->ses.privkey);
    c->channel_len = (int)strlen(c->ses.channel);
  }
  return rc;
}

static void cli_session(void *arg) {
  proto_ctx_t *c = arg;

  if (client_create(c) == 0)
    (void)cosam3_close_session(&c->ses);
}

static void cli_generate(void *arg) {
  proto_ctx_t *c = arg;

  c->rc = cosam3_generate_keys(&c->ses, "127.0.0.1", c->port,
                               COSAM3_SIG_EDDSA_SHA512_ED25519);
  if (c->rc == 0) {
    c->pub_len = (int)strlen(c->ses.pubkey);
    c->priv_len = (int)strlen(c->ses.privkey);
  }
}

static void cli_lookup(void *arg) {
  proto_ctx_t *c = arg;

  c->rc = cosam3_name_lookup(&c->ses, "127.0.0.1", c->port, "me");
  if (c->rc == 0)
    c->destkey_len = (int)strlen(c->ses.destkey);
}

static void cli_stream_connect(void *arg) {
  proto_ctx_t *c = arg;
  char buf[4];

  if (client_create(c) != 0)
    return;
  if ((c->conn = cosam3_stream_connect(&c->ses, g_pub)) == NULL) {
    c->rc = -1;
  } else {
    c->conn_ok = 1;
    c->rc = 0;
    if (cosam3_tcp_send(c->conn->fd, "ping", 4) < 0 ||
        cosam3_tcp_receive(c->conn->fd, buf, sizeof(buf)) !=
            (ssize_t)sizeof(buf) ||
        memcmp(buf, "pong", sizeof(buf)) != 0)
      c->rc = -1;
    else
      c->pong_ok = 1;
  }
  (void)cosam3_close_session(&c->ses);
}

static void cli_stream_accept(void *arg) {
  proto_ctx_t *c = arg;

  if (client_create(c) != 0)
    return;
  if ((c->conn = cosam3_stream_accept(&c->ses)) != NULL) {
    c->conn_ok = 1;
    c->destkey_len = (int)strlen(c->conn->destkey);
    c->rc = 0;
  } else {
    c->rc = -1;
  }
  (void)cosam3_close_session(&c->ses);
}

static void cli_stream_forward(void *arg) {
  proto_ctx_t *c = arg;

  if (client_create(c) != 0)
    return;
  c->rc = cosam3_stream_forward(&c->ses, "127.0.0.1", 8080);
  (void)cosam3_close_session(&c->ses);
}

static int protocol_case(mock_mode_t mode, co_fn cli, proto_ctx_t *c) {
  int lfd, port, rc;
  mock_ctx_t m = {.mode = mode};

  lfd = listen_loopback(SOCK_STREAM, &port);
  REQUIRE(lfd >= 0);
  m.lfd = lfd;
  proto_init(c, lfd, port);
  rc = run_two(mock_server, &m, cli, c);
  close(lfd);
  REQUIRE(rc == 0);
  REQUIRE(m.ok == 1);
  return 0;
}

static int test_protocol_session(void) {
  proto_ctx_t c;

  REQUIRE(protocol_case(MOCK_SESSION, cli_session, &c) == 0);
  REQUIRE(c.rc == 0);
  REQUIRE(c.type == COSAM3_SESSION_STREAM);
  REQUIRE(c.pub_len >= COSAM3_PUBKEY_SIZE);
  REQUIRE(c.pub_len <= COSAM3_PUBKEY_SIZE + COSAM3_CERT_SIZE);
  REQUIRE(c.priv_len >= COSAM3_PRIVKEY_MIN_SIZE);
  REQUIRE(c.channel_len >= 32);
  REQUIRE(c.channel_len <= 64);
  return 0;
}

static int test_protocol_generate(void) {
  proto_ctx_t c;

  REQUIRE(protocol_case(MOCK_GENERATE, cli_generate, &c) == 0);
  REQUIRE(c.rc == 0);
  REQUIRE(c.pub_len >= COSAM3_PUBKEY_SIZE);
  REQUIRE(c.pub_len <= COSAM3_PUBKEY_SIZE + COSAM3_CERT_SIZE);
  REQUIRE(c.priv_len >= COSAM3_PRIVKEY_MIN_SIZE);
  return 0;
}

static int test_protocol_lookup(void) {
  proto_ctx_t c;

  REQUIRE(protocol_case(MOCK_LOOKUP, cli_lookup, &c) == 0);
  REQUIRE(c.rc == 0);
  REQUIRE(c.destkey_len >= COSAM3_PUBKEY_SIZE);
  REQUIRE(c.destkey_len <= COSAM3_PUBKEY_SIZE + COSAM3_CERT_SIZE);
  return 0;
}

static int test_protocol_stream_connect(void) {
  proto_ctx_t c;

  REQUIRE(protocol_case(MOCK_STREAM_CONNECT, cli_stream_connect, &c) == 0);
  REQUIRE(c.rc == 0);
  REQUIRE(c.conn_ok == 1);
  REQUIRE(c.pong_ok == 1);
  return 0;
}

static int test_protocol_stream_accept(void) {
  proto_ctx_t c;

  REQUIRE(protocol_case(MOCK_STREAM_ACCEPT, cli_stream_accept, &c) == 0);
  REQUIRE(c.rc == 0);
  REQUIRE(c.conn_ok == 1);
  REQUIRE(c.destkey_len >= COSAM3_PUBKEY_SIZE);
  REQUIRE(c.destkey_len <= COSAM3_PUBKEY_SIZE + COSAM3_CERT_SIZE);
  return 0;
}

static int test_protocol_stream_forward(void) {
  proto_ctx_t c;

  REQUIRE(protocol_case(MOCK_STREAM_FORWARD, cli_stream_forward, &c) == 0);
  REQUIRE(c.rc == 0);
  return 0;
}

////////////////////////////////////////////////////////////////////////////////
// transport

typedef struct {
  int a;
  int b;
  int failed;
  int printf_rc;
  int recv_rc;
  int send_rc;
  int recv2_rc;
  int timeout_rc;
  char line[64];
  char first_line[64];
  char buf[8];
} io_ctx_t;

static void io_coro(void *arg) {
  io_ctx_t *c = arg;

  if (cosam3_tcp_set_timeout_send(c->a, 1000) != 0 ||
      cosam3_tcp_set_timeout_receive(c->b, 1000) != 0)
    c->failed = 1;

  c->printf_rc = cosam3_tcp_printf(c->a, "leak %d\n", 42);
  c->recv_rc = cosam3_tcp_receive_str(c->b, c->line, sizeof(c->line));
  snprintf(c->first_line, sizeof(c->first_line), "%s", c->line);
  c->send_rc = cosam3_tcp_send(c->b, "abcdef", 6);
  c->recv2_rc = (int)cosam3_tcp_receive(c->a, c->buf, 6);

  if (cosam3_tcp_set_timeout_receive(c->b, 10) != 0)
    c->failed = 1;
  c->timeout_rc = cosam3_tcp_receive_str(c->b, c->line, sizeof(c->line));

  if (cosam3_tcp_disconnect(c->a) != 0)
    c->failed = 1;
  c->a = -1;
  if (cosam3_tcp_disconnect(c->b) != 0)
    c->failed = 1;
  c->b = -1;
}

static int test_transport(void) {
  int sv[2];
  io_ctx_t c = {.a = -1, .b = -1};
  int rc;

  REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  c.a = sv[0];
  c.b = sv[1];
  rc = run_one(io_coro, &c);
  if (c.a >= 0)
    close(c.a);
  if (c.b >= 0)
    close(c.b);
  REQUIRE(rc == 0);
  REQUIRE(c.failed == 0);
  REQUIRE(c.printf_rc == 0);
  REQUIRE(c.recv_rc == 0);
  REQUIRE(strcmp(c.first_line, "leak 42") == 0);
  REQUIRE(c.send_rc == 0);
  REQUIRE(c.recv2_rc == 6);
  REQUIRE(memcmp(c.buf, "abcdef", 6) == 0);
  REQUIRE(c.timeout_rc < 0);
  REQUIRE(c.a == -1);
  REQUIRE(c.b == -1);
  return 0;
}

typedef struct {
  int port;
  int rc1;
  int rc2;
} udp_ctx_t;

static void udp_coro(void *arg) {
  udp_ctx_t *c = arg;

  c->rc1 =
      cosam3_udp_send_to_ip(htonl(INADDR_LOOPBACK), c->port, "ping", 4);
  c->rc2 = cosam3_udp_send_to("127.0.0.1", c->port, "pong", 4, NULL);
}

static int test_udp(void) {
  int ufd, port, rc;
  udp_ctx_t c = {0};
  char buf[8];

  ufd = listen_loopback(SOCK_DGRAM, &port);
  REQUIRE(ufd >= 0);
  c.port = port;
  rc = run_one(udp_coro, &c);
  REQUIRE(rc == 0);
  REQUIRE(c.rc1 == 0);
  REQUIRE(c.rc2 == 0);

  for (int i = 0; i < 2; ++i) {
    struct pollfd pfd = {.fd = ufd, .events = POLLIN};
    ssize_t n;

    REQUIRE(poll(&pfd, 1, 2000) > 0);
    n = recv(ufd, buf, sizeof(buf), 0);
    REQUIRE(n == 4);
    REQUIRE(memcmp(buf, i == 0 ? "ping" : "pong", 4) == 0);
  }

  close(ufd);
  return 0;
}

typedef struct {
  int fd;
  int port;
  int rc;
} dgram_send_ctx_t;

static void dgram_send_coro(void *arg) {
  dgram_send_ctx_t *c = arg;
  cosam3_session_t ses = {.type = COSAM3_SESSION_DGRAM,
                          .ip = htonl(INADDR_LOOPBACK),
                          .port = c->port};

  ses.fd = c->fd;
  (void)snprintf(ses.channel, sizeof(ses.channel), "chan");
  c->rc = cosam3_datagram_send(&ses, g_pub, "data", 4);
  c->fd = -1;
}

static int test_datagram_send(void) {
  int ufd, port, sv[2], rc;
  dgram_send_ctx_t c = {0};
  char buf[PUB_LEN + 64];
  char expected[PUB_LEN + 64];
  ssize_t n;

  ufd = listen_loopback(SOCK_DGRAM, &port);
  REQUIRE(ufd >= 0);
  REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  c.fd = sv[0];
  c.port = port;
  rc = run_one(dgram_send_coro, &c);
  close(sv[0]);
  close(sv[1]);
  REQUIRE(rc == 0);
  REQUIRE(c.rc == 0);
  REQUIRE(c.fd == -1);

  n = recv(ufd, buf, sizeof(buf), 0);
  REQUIRE(n > 0);
  snprintf(expected, sizeof(expected), "3.0 chan %s\ndata", g_pub);
  REQUIRE(n == (ssize_t)strlen(expected));
  REQUIRE(memcmp(buf, expected, (size_t)n) == 0);

  close(ufd);
  return 0;
}

typedef struct {
  int fd;
  int rc;
  int close_rc;
  size_t bufsize;
  char buf[8];
  char error[256];
} dgram_recv_ctx_t;

static void dgram_recv_coro(void *arg) {
  dgram_recv_ctx_t *c = arg;
  cosam3_session_t ses = {.type = COSAM3_SESSION_DGRAM};

  ses.fd = c->fd;
  c->rc = (int)cosam3_datagram_receive(&ses, c->buf, c->bufsize);
  snprintf(c->error, sizeof(c->error), "%s", ses.error);
  c->close_rc = cosam3_tcp_disconnect(c->fd);
  c->fd = -1;
}

static int dgram_recv_case(const char *reply, const char *payload, int bufsize,
                           int expected_rc, const char *expected_error) {
  int sv[2], rc;
  dgram_recv_ctx_t c = {0};

  REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  c.fd = sv[1];
  c.bufsize = (size_t)bufsize;
  REQUIRE(write(sv[0], reply, strlen(reply)) == (ssize_t)strlen(reply));
  if (payload != NULL)
    REQUIRE(write(sv[0], payload, strlen(payload)) == (ssize_t)strlen(payload));

  rc = run_one(dgram_recv_coro, &c);
  close(sv[0]);
  if (c.fd >= 0)
    close(c.fd);
  REQUIRE(rc == 0);
  REQUIRE(c.fd == -1);
  REQUIRE(c.close_rc == 0);
  REQUIRE(c.rc == expected_rc);
  if (expected_error != NULL)
    REQUIRE(strcmp(c.error, expected_error) == 0);
  if (expected_rc > 0)
    REQUIRE(strncmp(c.buf, payload, (size_t)expected_rc) == 0);
  return 0;
}

static int test_datagram_receive(void) {
  char reply[1024];

  snprintf(reply, sizeof(reply),
           "DATAGRAM RECEIVED SIZE=4 DESTINATION=%s\n", g_pub);
  REQUIRE(dgram_recv_case(reply, "data", 8, 4, NULL) == 0);
  REQUIRE(dgram_recv_case("DATAGRAM RECEIVED SIZE=4\n", "data", 2, -1,
                          "I2P_ERROR_BUFFER_TOO_SMALL") == 0);
  REQUIRE(dgram_recv_case("DATAGRAM RECEIVED DESTINATION=x\n", "data", 8, -1,
                          "I2P_ERROR") == 0);
  return 0;
}

////////////////////////////////////////////////////////////////////////////////
// pure helpers

static int test_pure(void) {
  static const char *const plain[] = {"f",    "fo",    "foo",
                                      "foob", "fooba", "foobar"};
  static const char *const encoded[] = {"my======", "mzxq====", "mzxw6===",
                                        "mzxw6yq=", "mzxw6ytb",
                                        "mzxw6ytboi======"};
  char out[64], back[64], channel[80];
  char key[COSAM3_PUBKEY_SIZE + COSAM3_CERT_SIZE + 2];
  cosam3_field_list_t *rep;
  cosam3_session_t ses = {0};

  for (int i = 0; i < 8; ++i) {
    rep = cosam3_parse_reply("HELLO REPLY RESULT=OK VERSION=3.1");
    REQUIRE(rep != NULL);
    REQUIRE(strcmp(rep->name, "HELLO") == 0);
    REQUIRE(strcmp(rep->value, "REPLY") == 0);
    REQUIRE(cosam3_find_field(rep, "RESULT") != NULL);
    REQUIRE(strcmp(cosam3_find_field(rep, "RESULT"), "OK") == 0);
    REQUIRE(cosam3_is_good_reply(rep, "HELLO", "REPLY", "RESULT", "OK"));
    REQUIRE(!cosam3_is_good_reply(rep, "HELLO", "REPLY", "MISSING", NULL));
    cosam3_free_field_list(rep);
  }

  rep = cosam3_parse_reply("X Y FLAG");
  REQUIRE(rep != NULL);
  REQUIRE(rep->next != NULL);
  REQUIRE(strcmp(rep->next->name, "FLAG") == 0);
  REQUIRE(strcmp(rep->next->value, "") == 0);
  cosam3_free_field_list(rep);

  REQUIRE(cosam3_parse_reply(NULL) == NULL);
  REQUIRE(cosam3_parse_reply("") == NULL);
  REQUIRE(cosam3_parse_reply("oneword") == NULL);

  for (size_t i = 0; i < sizeof(plain) / sizeof(plain[0]); ++i) {
    size_t len = strlen(plain[i]);
    ssize_t n = cosam3_base32_encode(out, sizeof(out), plain[i], len);

    REQUIRE(n == (ssize_t)cosam3_base32_encoded_length(len));
    REQUIRE(strcmp(out, encoded[i]) == 0);
    REQUIRE(cosam3_base32_decode(back, sizeof(back), encoded[i],
                                 strlen(encoded[i])) == (ssize_t)len);
    REQUIRE(memcmp(back, plain[i], len) == 0);
  }
  REQUIRE(cosam3_base32_encode(NULL, 8, "x", 1) < 0);
  REQUIRE(cosam3_base32_decode(NULL, 8, "x", 1) < 0);
  REQUIRE(cosam3_base32_decode(back, sizeof(back), "!!!!", 4) < 0);

  {
    size_t len = cosam3_gen_channel_name(channel, 32, 64);

    REQUIRE(len != (size_t)-1);
    REQUIRE(len >= 32);
    REQUIRE(len <= 64);
    REQUIRE(strlen(channel) == len);
  }
  REQUIRE(cosam3_gen_channel_name(NULL, 32, 64) == (size_t)-1);
  REQUIRE(cosam3_gen_channel_name(channel, 0, 64) == (size_t)-1);
  REQUIRE(cosam3_gen_channel_name(channel, 64, 32) == (size_t)-1);

  memset(key, 'K', COSAM3_PUBKEY_SIZE - 1);
  key[COSAM3_PUBKEY_SIZE - 1] = 0;
  REQUIRE(cosam3_check_valid_key_length(key) == 0);
  memset(key, 'K', COSAM3_PUBKEY_SIZE);
  key[COSAM3_PUBKEY_SIZE] = 0;
  REQUIRE(cosam3_check_valid_key_length(key) == 1);
  memset(key, 'K', COSAM3_PUBKEY_SIZE + COSAM3_CERT_SIZE);
  key[COSAM3_PUBKEY_SIZE + COSAM3_CERT_SIZE] = 0;
  REQUIRE(cosam3_check_valid_key_length(key) == 1);
  REQUIRE(cosam3_check_valid_key_length(NULL) == 0);

  REQUIRE(strcmp(cosam3_check_is_silent(NULL), "false") == 0);
  ses.silent = true;
  REQUIRE(strcmp(cosam3_check_is_silent(&ses), "true") == 0);
  return 0;
}

int main(void) {
  int failed = 0;

  memset(g_pub, 'Q', PUB_LEN);
  g_pub[PUB_LEN] = 0;
  memset(g_priv, 'P', PRIV_LEN);
  g_priv[PRIV_LEN] = 0;

  failed += test_pure();
  failed += test_transport();
  failed += test_udp();
  failed += test_datagram_send();
  failed += test_datagram_receive();
  failed += test_protocol_session();
  failed += test_protocol_generate();
  failed += test_protocol_lookup();
  failed += test_protocol_stream_connect();
  failed += test_protocol_stream_accept();
  failed += test_protocol_stream_forward();

  if (failed != 0)
    fprintf(stderr, "leak_check: %d group(s) failed\n", failed);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
