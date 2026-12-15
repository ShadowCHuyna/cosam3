/*
 * Integration tests against an external SAM bridge.
 *
 * These tests never start i2pd themselves.  They connect to an already
 * running SAM bridge, 127.0.0.1:7656 by default.  Override the endpoint
 * with COSAM3_SAM_HOST and COSAM3_SAM_PORT.  If no SAM bridge is reachable
 * the whole suite is skipped.
 */

#include <check.h>

#include "test_common.h"

#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *g_host = "127.0.0.1";
static int g_port = -1;

int test_i2pd_start(void);
void test_i2pd_stop(void);

static int port_is_open(const char *host, int port) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  struct addrinfo *p;
  char service[16];
  int ok = 0;

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  snprintf(service, sizeof(service), "%d", port);

  if (getaddrinfo(host, service, &hints, &res) != 0)
    return 0;

  for (p = res; p != NULL; p = p->ai_next) {
    int fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);

    if (fd < 0)
      continue;
    if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) {
      ok = 1;
      close(fd);
      break;
    }
    close(fd);
  }

  freeaddrinfo(res);
  return ok;
}

int test_i2pd_start(void) {
  const char *host = getenv("COSAM3_SAM_HOST");
  const char *portstr = getenv("COSAM3_SAM_PORT");
  int port = 7656;

  if (host != NULL && host[0])
    g_host = host;

  if (portstr != NULL && portstr[0]) {
    char *end = NULL;
    long value = strtol(portstr, &end, 10);

    if (end == NULL || *end != 0 || value < 1 || value > 65535)
      return -1;
    port = (int)value;
  }

  if (!port_is_open(g_host, port))
    return -1;

  g_port = port;
  fprintf(stderr, "using external SAM at %s:%d\n", g_host, port);
  return port;
}

void test_i2pd_stop(void) { g_port = -1; }

////////////////////////////////////////////////////////////////////////////////
// integration tests

typedef struct {
  cosam3_session_t ses;
  int rc;
  int fd;
  uint32_t ip;
} i2p_ctx_t;

static void i2p_handshake(void *arg) {
  i2p_ctx_t *c = arg;

  c->fd = cosam3_handshake(g_host, g_port, &c->ip);
}

START_TEST(test_i2pd_handshake) {
  i2p_ctx_t c;

  memset(&c, 0, sizeof(c));
  c.fd = -1;

  test_run(i2p_handshake, &c);

  ck_assert_int_ge(c.fd, 0);
  ck_assert_int_eq(cosam3_tcp_disconnect(c.fd), 0);
}
END_TEST

static void i2p_create_stream(void *arg) {
  i2p_ctx_t *c = arg;

  c->rc = cosam3_create_session(&c->ses, g_host, g_port, NULL,
                                COSAM3_SESSION_STREAM,
                                COSAM3_SIG_EDDSA_SHA512_ED25519, NULL);
}

START_TEST(test_i2pd_create_session) {
  i2p_ctx_t c;

  memset(&c, 0, sizeof(c));
  c.ses.fd = -1;

  test_run(i2p_create_stream, &c);

  ck_assert_int_eq(c.rc, 0);
  ck_assert_int_ge(c.ses.fd, 0);
  ck_assert_int_eq(c.ses.type, COSAM3_SESSION_STREAM);
  ck_assert_int_ge((int)strlen(c.ses.pubkey), COSAM3_PUBKEY_SIZE);
  ck_assert_int_ge((int)strlen(c.ses.privkey), COSAM3_PRIVKEY_MIN_SIZE);

  size_t channel_len = strlen(c.ses.channel);
  ck_assert_int_ge(channel_len, 32);
  ck_assert_int_le(channel_len, 64);

  ck_assert_int_eq(cosam3_close_session(&c.ses), 0);
}
END_TEST

static void i2p_generate_keys(void *arg) {
  i2p_ctx_t *c = arg;

  c->rc = cosam3_generate_keys(&c->ses, g_host, g_port,
                               COSAM3_SIG_EDDSA_SHA512_ED25519);
}

START_TEST(test_i2pd_generate_keys) {
  i2p_ctx_t c;

  memset(&c, 0, sizeof(c));

  test_run(i2p_generate_keys, &c);

  ck_assert_int_eq(c.rc, 0);
  ck_assert_int_ge((int)strlen(c.ses.pubkey), COSAM3_PUBKEY_SIZE);
  ck_assert_int_ge((int)strlen(c.ses.privkey), COSAM3_PRIVKEY_MIN_SIZE);
}
END_TEST

static void i2p_create_dgram(void *arg) {
  i2p_ctx_t *c = arg;

  c->rc = cosam3_create_session(&c->ses, g_host, g_port, NULL,
                                COSAM3_SESSION_DGRAM,
                                COSAM3_SIG_EDDSA_SHA512_ED25519, NULL);
}

START_TEST(test_i2pd_dgram_session) {
  i2p_ctx_t c;

  memset(&c, 0, sizeof(c));
  c.ses.fd = -1;

  test_run(i2p_create_dgram, &c);

  ck_assert_int_eq(c.rc, 0);
  ck_assert_int_ge(c.ses.fd, 0);
  ck_assert_int_eq(c.ses.type, COSAM3_SESSION_DGRAM);
  ck_assert_int_ge((int)strlen(c.ses.pubkey), COSAM3_PUBKEY_SIZE);
  ck_assert_int_eq(c.ses.port, 7655);

  ck_assert_int_eq(cosam3_close_session(&c.ses), 0);
}
END_TEST

typedef struct {
  cosam3_session_t a;
  cosam3_session_t b;
  cosam3_connection_t *ca;
  cosam3_connection_t *cb;
  int rc;
  int attempts;
  int created_a;
  int created_b;
  int connected;
  int accepted;
  int got_hello;
  int server_sent_world;
  int client_got_world;
} self_ctx_t;

#define SELF_ATTEMPTS 3

static void self_acceptor(void *arg) {
  self_ctx_t *c = arg;
  char data[5];

  c->cb = cosam3_stream_accept(&c->b);
  if (c->cb == NULL)
    return;
  c->accepted = 1;

  if (cosam3_tcp_receive(c->cb->fd, data, sizeof(data)) == 5 &&
      memcmp(data, "hello", 5) == 0) {
    c->got_hello = 1;
    if (cosam3_tcp_send(c->cb->fd, "world", 5) == 0)
      c->server_sent_world = 1;
  }
}

static void self_connector(void *arg) {
  self_ctx_t *c = arg;
  char data[5];

  c->ca = cosam3_stream_connect(&c->a, c->b.pubkey);
  if (c->ca == NULL)
    return;
  c->connected = 1;

  if (cosam3_tcp_send(c->ca->fd, "hello", 5) != 0)
    return;
  if (cosam3_tcp_receive(c->ca->fd, data, sizeof(data)) == 5 &&
      memcmp(data, "world", 5) == 0)
    c->client_got_world = 1;
}

static void self_setup(void *arg) {
  self_ctx_t *c = arg;

  if (cosam3_create_session(&c->a, g_host, g_port, NULL,
                            COSAM3_SESSION_STREAM,
                            COSAM3_SIG_EDDSA_SHA512_ED25519, NULL) != 0) {
    c->rc = -1;
    return;
  }
  c->created_a = 1;

  if (cosam3_create_session(&c->b, g_host, g_port, NULL,
                            COSAM3_SESSION_STREAM,
                            COSAM3_SIG_EDDSA_SHA512_ED25519, NULL) != 0) {
    c->rc = -1;
    return;
  }
  c->created_b = 1;

  for (int attempt = 1; attempt <= SELF_ATTEMPTS; attempt++) {
    co_t *tasks[2];

    c->attempts = attempt;
    c->ca = NULL;
    c->cb = NULL;
    c->connected = 0;
    c->accepted = 0;
    c->got_hello = 0;
    c->server_sent_world = 0;
    c->client_got_world = 0;

    tasks[0] = co_sched_spawn(co_self()->sched, self_acceptor, c);
    tasks[1] = co_sched_spawn(co_self()->sched, self_connector, c);
    if (tasks[0] == NULL || tasks[1] == NULL) {
      c->rc = -1;
      return;
    }
    co_join_all(tasks, 2);

    if (c->connected && c->accepted && c->got_hello && c->server_sent_world &&
        c->client_got_world) {
      c->rc = 0;
      return;
    }

    fprintf(stderr,
            "self-connect attempt %d/%d failed (connected=%d accepted=%d "
            "hello=%d world=%d); retrying\n",
            attempt, SELF_ATTEMPTS, c->connected, c->accepted, c->got_hello,
            c->client_got_world);

    if (c->ca != NULL) {
      cosam3_close_connection(c->ca);
      c->ca = NULL;
    }
    if (c->cb != NULL) {
      cosam3_close_connection(c->cb);
      c->cb = NULL;
    }
    if (attempt < SELF_ATTEMPTS)
      co_sleep_ms(500);
  }

  c->rc = -1;
}

START_TEST(test_i2pd_stream_self) {
  self_ctx_t c;

  memset(&c, 0, sizeof(c));
  c.a.fd = -1;
  c.b.fd = -1;

  test_run(self_setup, &c);

  ck_assert_int_eq(c.rc, 0);
  ck_assert_int_ge(c.attempts, 1);
  ck_assert_int_eq(c.created_a, 1);
  ck_assert_int_eq(c.created_b, 1);
  ck_assert_int_eq(c.connected, 1);
  ck_assert_int_eq(c.accepted, 1);
  ck_assert_int_eq(c.got_hello, 1);
  ck_assert_int_eq(c.server_sent_world, 1);
  ck_assert_int_eq(c.client_got_world, 1);
  ck_assert_ptr_nonnull(c.ca);
  ck_assert_ptr_nonnull(c.cb);
  ck_assert_str_eq(c.ca->destkey, c.b.pubkey);

  if (c.ca != NULL)
    cosam3_close_connection(c.ca);
  if (c.cb != NULL)
    cosam3_close_connection(c.cb);
  cosam3_close_session(&c.a);
  cosam3_close_session(&c.b);
}
END_TEST

Suite *test_i2pd_suite(void) {
  Suite *s;
  TCase *tc;

  if (g_port <= 0)
    return NULL;

  s = suite_create("i2pd");
  tc = tcase_create("i2pd");
  tcase_set_timeout(tc, 600);

  tcase_add_test(tc, test_i2pd_handshake);
  tcase_add_test(tc, test_i2pd_generate_keys);
  tcase_add_test(tc, test_i2pd_create_session);
  tcase_add_test(tc, test_i2pd_dgram_session);
  tcase_add_test(tc, test_i2pd_stream_self);

  suite_add_tcase(s, tc);
  return s;
}
