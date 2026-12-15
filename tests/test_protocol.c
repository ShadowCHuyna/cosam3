#include <check.h>

#include "test_common.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_PRIV_LEN 900
#define TEST_PUB_LEN 550

typedef struct {
  int lfd;
  int port;
  const char *priv;
  const char *pub;
  int server_ok;

  int hs_fd;
  uint32_t hs_ip;

  cosam3_session_t ses;
  int rc;
  cosam3_connection_t *conn;
  int echo_ok;

  char buf[64];
  ssize_t n1;
  ssize_t n2;

  const char *host;
  const char *expect;
  int expect_host;
  int unexpected;
} proto_ctx_t;

static int mock_hello(int fd) {
  char line[1024];

  if (!test_read_expect(fd, "HELLO VERSION MIN=", line, sizeof(line)))
    return 0;
  return test_send_str(fd, "HELLO REPLY RESULT=OK VERSION=3.1\n");
}

/*
 * Drive the client through HELLO, SESSION CREATE and NAMING LOOKUP ME.
 * Replies with `priv` as DESTINATION and `pub` as the ME value.  Does not
 * close the connection on success; the caller decides when to close it.
 */
static int mock_create_session(int fd, const char *style, const char *priv,
                               const char *pub) {
  char line[1024];
  char reply[8192];

  if (!mock_hello(fd))
    return 0;

  snprintf(reply, sizeof(reply), "SESSION CREATE STYLE=%s", style);
  if (!test_read_expect(fd, reply, line, sizeof(line)))
    return 0;

  snprintf(reply, sizeof(reply), "SESSION STATUS RESULT=OK DESTINATION=%s\n",
           priv);
  if (!test_send_str(fd, reply))
    return 0;

  if (!test_read_expect(fd, "NAMING LOOKUP NAME=ME", line, sizeof(line)))
    return 0;

  snprintf(reply, sizeof(reply), "NAMING REPLY RESULT=OK NAME=ME VALUE=%s\n",
           pub);
  return test_send_str(fd, reply);
}

////////////////////////////////////////////////////////////////////////////////
// handshake

static void srv_handshake(void *arg) {
  proto_ctx_t *c = arg;
  int fd = test_accept(c->lfd, 5000);

  if (fd < 0)
    return;
  (void)cosam3_tcp_set_timeout_receive(fd, 5000);
  c->server_ok = mock_hello(fd);
  cosam3_tcp_disconnect(fd);
}

static void cli_handshake(void *arg) {
  proto_ctx_t *c = arg;

  c->hs_fd = cosam3_handshake("127.0.0.1", c->port, &c->hs_ip);
}

START_TEST(test_handshake) {
  proto_ctx_t c;

  memset(&c, 0, sizeof(c));
  c.hs_fd = -1;
  c.lfd = test_listen_loopback(&c.port);

  test_run2(srv_handshake, &c, cli_handshake, &c);

  ck_assert_int_eq(c.server_ok, 1);
  ck_assert_int_ge(c.hs_fd, 0);
  ck_assert_uint_eq(c.hs_ip, htonl(INADDR_LOOPBACK));

  ck_assert_int_eq(test_close_fd(c.hs_fd), 0);
  close(c.lfd);
}
END_TEST

////////////////////////////////////////////////////////////////////////////////
// create session

static void srv_create_session(void *arg) {
  proto_ctx_t *c = arg;
  int fd = test_accept(c->lfd, 5000);

  if (fd < 0)
    return;
  (void)cosam3_tcp_set_timeout_receive(fd, 5000);
  c->server_ok = mock_create_session(fd, "STREAM", c->priv, c->pub);
  cosam3_tcp_disconnect(fd);
}

static void cli_create_session(void *arg) {
  proto_ctx_t *c = arg;

  c->rc = cosam3_create_session(&c->ses, "127.0.0.1", c->port, NULL,
                                COSAM3_SESSION_STREAM,
                                COSAM3_SIG_EDDSA_SHA512_ED25519, NULL);
}

START_TEST(test_create_session) {
  char priv[TEST_PRIV_LEN + 1];
  char pub[TEST_PUB_LEN + 1];
  proto_ctx_t c;

  test_make_key(priv, TEST_PRIV_LEN, 'P');
  test_make_key(pub, TEST_PUB_LEN, 'Q');

  memset(&c, 0, sizeof(c));
  c.ses.fd = -1;
  c.priv = priv;
  c.pub = pub;
  c.lfd = test_listen_loopback(&c.port);

  test_run2(srv_create_session, &c, cli_create_session, &c);

  ck_assert_int_eq(c.server_ok, 1);
  ck_assert_int_eq(c.rc, 0);
  ck_assert_int_ge(c.ses.fd, 0);
  ck_assert_str_eq(c.ses.privkey, priv);
  ck_assert_str_eq(c.ses.pubkey, pub);
  ck_assert_int_eq(c.ses.type, COSAM3_SESSION_STREAM);
  ck_assert_int_eq(c.ses.sig_type, COSAM3_SIG_EDDSA_SHA512_ED25519);

  size_t channel_len = strlen(c.ses.channel);
  ck_assert_int_ge(channel_len, 32);
  ck_assert_int_le(channel_len, 64);

  ck_assert_int_eq(test_close_session(&c.ses), 0);
  close(c.lfd);
}
END_TEST

////////////////////////////////////////////////////////////////////////////////
// stream connect

static int serve_stream_connect(proto_ctx_t *c) {
  char line[1024];
  char data[4];
  int fd = test_accept(c->lfd, 5000);

  if (fd < 0)
    return 0;
  (void)cosam3_tcp_set_timeout_receive(fd, 5000);
  if (!mock_create_session(fd, "STREAM", c->priv, c->pub)) {
    cosam3_tcp_disconnect(fd);
    return 0;
  }
  cosam3_tcp_disconnect(fd);

  fd = test_accept(c->lfd, 5000);
  if (fd < 0)
    return 0;
  (void)cosam3_tcp_set_timeout_receive(fd, 5000);

  if (!mock_hello(fd))
    goto fail;
  if (!test_read_expect(fd, "STREAM CONNECT ID=", line, sizeof(line)))
    goto fail;
  if (!test_send_str(fd, "STREAM STATUS RESULT=OK\n"))
    goto fail;
  if (cosam3_tcp_receive(fd, data, 4) != 4)
    goto fail;
  if (memcmp(data, "ping", 4) != 0)
    goto fail;
  if (!test_send_str(fd, "pong"))
    goto fail;

  cosam3_tcp_disconnect(fd);
  return 1;

fail:
  cosam3_tcp_disconnect(fd);
  return 0;
}

static void srv_stream_connect(void *arg) {
  proto_ctx_t *c = arg;

  c->server_ok = serve_stream_connect(c);
}

static void cli_stream_connect(void *arg) {
  proto_ctx_t *c = arg;
  char data[4];

  if (cosam3_create_session(&c->ses, "127.0.0.1", c->port, NULL,
                            COSAM3_SESSION_STREAM,
                            COSAM3_SIG_EDDSA_SHA512_ED25519, NULL) != 0) {
    c->rc = -1;
    return;
  }
  c->conn = cosam3_stream_connect(&c->ses, c->pub);
  if (c->conn == NULL) {
    c->rc = -1;
    return;
  }
  c->rc = 0;

  if (cosam3_tcp_send(c->conn->fd, "ping", 4) != 0) {
    c->rc = -1;
    return;
  }
  if (cosam3_tcp_receive(c->conn->fd, data, 4) == 4 &&
      memcmp(data, "pong", 4) == 0)
    c->echo_ok = 1;
}

START_TEST(test_stream_connect) {
  char priv[TEST_PRIV_LEN + 1];
  char pub[TEST_PUB_LEN + 1];
  proto_ctx_t c;

  test_make_key(priv, TEST_PRIV_LEN, 'P');
  test_make_key(pub, TEST_PUB_LEN, 'Q');

  memset(&c, 0, sizeof(c));
  c.ses.fd = -1;
  c.priv = priv;
  c.pub = pub;
  c.lfd = test_listen_loopback(&c.port);

  test_run2(srv_stream_connect, &c, cli_stream_connect, &c);

  ck_assert_int_eq(c.server_ok, 1);
  ck_assert_int_eq(c.rc, 0);
  ck_assert_ptr_nonnull(c.conn);
  ck_assert_int_eq(c.echo_ok, 1);
  ck_assert_ptr_eq(c.conn->ses, &c.ses);
  ck_assert_str_eq(c.conn->destkey, pub);
  ck_assert_ptr_eq(c.ses.connlist, c.conn);

  ck_assert_int_eq(test_close_connection(c.conn), 0);
  ck_assert_ptr_null(c.ses.connlist);
  ck_assert_int_eq(test_close_session(&c.ses), 0);
  close(c.lfd);
}
END_TEST

////////////////////////////////////////////////////////////////////////////////
// stream accept

static int serve_stream_accept(proto_ctx_t *c) {
  char line[1024];
  char ch;
  int fd = test_accept(c->lfd, 5000);

  if (fd < 0)
    return 0;
  (void)cosam3_tcp_set_timeout_receive(fd, 5000);
  if (!mock_create_session(fd, "STREAM", c->priv, c->pub)) {
    cosam3_tcp_disconnect(fd);
    return 0;
  }
  cosam3_tcp_disconnect(fd);

  fd = test_accept(c->lfd, 5000);
  if (fd < 0)
    return 0;
  (void)cosam3_tcp_set_timeout_receive(fd, 5000);

  if (!mock_hello(fd))
    goto fail;
  if (!test_read_expect(fd, "STREAM ACCEPT ID=", line, sizeof(line)))
    goto fail;
  if (!test_send_str(fd, "STREAM STATUS RESULT=OK\n"))
    goto fail;
  if (!test_send_str(fd, c->pub))
    goto fail;
  if (!test_send_str(fd, "\n"))
    goto fail;

  if (cosam3_tcp_receive(fd, &ch, 1) == 1 && ch == '!') {
    if (!test_send_str(fd, "?"))
      goto fail;
  }

  cosam3_tcp_disconnect(fd);
  return 1;

fail:
  cosam3_tcp_disconnect(fd);
  return 0;
}

static void srv_stream_accept(void *arg) {
  proto_ctx_t *c = arg;

  c->server_ok = serve_stream_accept(c);
}

static void cli_stream_accept(void *arg) {
  proto_ctx_t *c = arg;
  char ch;

  if (cosam3_create_session(&c->ses, "127.0.0.1", c->port, NULL,
                            COSAM3_SESSION_STREAM,
                            COSAM3_SIG_EDDSA_SHA512_ED25519, NULL) != 0) {
    c->rc = -1;
    return;
  }
  c->conn = cosam3_stream_accept(&c->ses);
  if (c->conn == NULL) {
    c->rc = -1;
    return;
  }
  c->rc = 0;

  if (cosam3_tcp_send(c->conn->fd, "!", 1) == 0 &&
      cosam3_tcp_receive(c->conn->fd, &ch, 1) == 1 && ch == '?')
    c->echo_ok = 1;
}

START_TEST(test_stream_accept) {
  char priv[TEST_PRIV_LEN + 1];
  char pub[TEST_PUB_LEN + 1];
  proto_ctx_t c;

  test_make_key(priv, TEST_PRIV_LEN, 'P');
  test_make_key(pub, TEST_PUB_LEN, 'Q');

  memset(&c, 0, sizeof(c));
  c.ses.fd = -1;
  c.priv = priv;
  c.pub = pub;
  c.lfd = test_listen_loopback(&c.port);

  test_run2(srv_stream_accept, &c, cli_stream_accept, &c);

  ck_assert_int_eq(c.server_ok, 1);
  ck_assert_int_eq(c.rc, 0);
  ck_assert_ptr_nonnull(c.conn);
  ck_assert_int_eq(c.echo_ok, 1);
  ck_assert_ptr_eq(c.conn->ses, &c.ses);
  ck_assert_str_eq(c.conn->destkey, pub);
  ck_assert_ptr_eq(c.ses.connlist, c.conn);

  ck_assert_int_eq(test_close_connection(c.conn), 0);
  ck_assert_ptr_null(c.ses.connlist);
  ck_assert_int_eq(test_close_session(&c.ses), 0);
  close(c.lfd);
}
END_TEST

////////////////////////////////////////////////////////////////////////////////
// stream forward

static int accept_stream_session(proto_ctx_t *c) {
  int fd = test_accept(c->lfd, 5000);

  if (fd < 0)
    return -1;
  (void)cosam3_tcp_set_timeout_receive(fd, 5000);
  if (!mock_create_session(fd, "STREAM", c->priv, c->pub)) {
    cosam3_tcp_disconnect(fd);
    return -1;
  }
  cosam3_tcp_disconnect(fd);
  return 0;
}

static void srv_stream_forward_ok(void *arg) {
  proto_ctx_t *c = arg;
  char line[1024];
  int fd;

  if (accept_stream_session(c) != 0)
    return;
  fd = test_accept(c->lfd, 5000);
  if (fd < 0)
    return;
  (void)cosam3_tcp_set_timeout_receive(fd, 5000);
  if (!mock_hello(fd))
    goto done;
  if (!test_read_expect(fd, "STREAM FORWARD ID=", line, sizeof(line)))
    goto done;
  if (c->expect_host ? strstr(line, c->expect) == NULL
                     : strstr(line, " HOST=") != NULL)
    goto done;
  if (!test_send_str(fd, "STREAM STATUS RESULT=OK\n"))
    goto done;
  c->server_ok = 1;
done:
  cosam3_tcp_disconnect(fd);
}

static void cli_stream_forward(void *arg) {
  proto_ctx_t *c = arg;

  if (cosam3_create_session(&c->ses, "127.0.0.1", c->port, NULL,
                            COSAM3_SESSION_STREAM,
                            COSAM3_SIG_EDDSA_SHA512_ED25519, NULL) != 0) {
    c->rc = -1;
    return;
  }
  c->rc = cosam3_stream_forward(&c->ses, c->host, 8080);
}

START_TEST(test_stream_forward_hostname) {
  static const struct {
    const char *host;
    const char *expect;
    int expect_host;
  } cases[] = {
      {"example.i2p", " HOST=example.i2p SILENT=false", 1},
      {"", " SILENT=false", 0},
      {" \t\n", " SILENT=false", 0},
      {"example.i2p \t\n", " HOST=example.i2p SILENT=false", 1},
      {"\"example.i2p\"", " HOST=\"example.i2p\" SILENT=false", 1},
  };
  char priv[TEST_PRIV_LEN + 1];
  char pub[TEST_PUB_LEN + 1];

  test_make_key(priv, TEST_PRIV_LEN, 'P');
  test_make_key(pub, TEST_PUB_LEN, 'Q');

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    proto_ctx_t c;

    memset(&c, 0, sizeof(c));
    c.ses.fd = -1;
    c.priv = priv;
    c.pub = pub;
    c.host = cases[i].host;
    c.expect = cases[i].expect;
    c.expect_host = cases[i].expect_host;
    c.lfd = test_listen_loopback(&c.port);

    test_run2(srv_stream_forward_ok, &c, cli_stream_forward, &c);

    ck_assert_int_eq(c.server_ok, 1);
    ck_assert_int_eq(c.rc, 0);
    ck_assert_str_eq(c.ses.error, "");
    ck_assert_int_ge(c.ses.fwd_fd, 0);
    ck_assert_int_eq(test_close_session(&c.ses), 0);
    ck_assert_int_eq(c.ses.fwd_fd, -1);
    close(c.lfd);
  }
}
END_TEST

static void srv_stream_forward_invalid(void *arg) {
  proto_ctx_t *c = arg;
  int fd;

  if (accept_stream_session(c) != 0)
    return;
  fd = test_accept(c->lfd, 200);
  if (fd >= 0) {
    c->unexpected = 1;
    cosam3_tcp_disconnect(fd);
  } else {
    c->server_ok = 1;
  }
}

static void cli_stream_forward_invalid(void *arg) {
  static const char *const bad[] = {NULL, "bad host", "bad\nhost",
                                    "bad\"host", "bad\\host"};
  proto_ctx_t *c = arg;

  if (cosam3_create_session(&c->ses, "127.0.0.1", c->port, NULL,
                            COSAM3_SESSION_STREAM,
                            COSAM3_SIG_EDDSA_SHA512_ED25519, NULL) != 0) {
    c->rc = -1;
    return;
  }
  c->rc = 0;
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
    if (cosam3_stream_forward(&c->ses, bad[i], 8080) != -1 ||
        strcmp(c->ses.error, "INVALID_HOSTNAME") != 0 ||
        c->ses.fwd_fd != -1)
      c->rc = -1;
  }
}

START_TEST(test_stream_forward_invalid_hostname) {
  char priv[TEST_PRIV_LEN + 1];
  char pub[TEST_PUB_LEN + 1];
  proto_ctx_t c;

  test_make_key(priv, TEST_PRIV_LEN, 'P');
  test_make_key(pub, TEST_PUB_LEN, 'Q');
  memset(&c, 0, sizeof(c));
  c.ses.fd = -1;
  c.priv = priv;
  c.pub = pub;
  c.lfd = test_listen_loopback(&c.port);

  test_run2(srv_stream_forward_invalid, &c, cli_stream_forward_invalid, &c);

  ck_assert_int_eq(c.server_ok, 1);
  ck_assert_int_eq(c.unexpected, 0);
  ck_assert_int_eq(c.rc, 0);
  ck_assert_int_eq(c.ses.fwd_fd, -1);
  ck_assert_int_eq(test_close_session(&c.ses), 0);
  close(c.lfd);
}
END_TEST

static void srv_stream_forward_close(void *arg) {
  proto_ctx_t *c = arg;
  char line[1024];
  int fd;

  if (accept_stream_session(c) != 0)
    return;
  fd = test_accept(c->lfd, 5000);
  if (fd < 0)
    return;
  (void)cosam3_tcp_set_timeout_receive(fd, 5000);
  if (!mock_hello(fd))
    goto done;
  if (!test_read_expect(fd, "STREAM FORWARD ID=", line, sizeof(line)))
    goto done;
  c->server_ok = 1;
done:
  cosam3_tcp_disconnect(fd);
}

START_TEST(test_stream_forward_error_cleanup) {
  char priv[TEST_PRIV_LEN + 1];
  char pub[TEST_PUB_LEN + 1];
  proto_ctx_t c;

  test_make_key(priv, TEST_PRIV_LEN, 'P');
  test_make_key(pub, TEST_PUB_LEN, 'Q');
  memset(&c, 0, sizeof(c));
  c.ses.fd = -1;
  c.priv = priv;
  c.pub = pub;
  c.host = "example.i2p";
  c.lfd = test_listen_loopback(&c.port);

  test_run2(srv_stream_forward_close, &c, cli_stream_forward, &c);

  ck_assert_int_eq(c.server_ok, 1);
  ck_assert_int_eq(c.rc, -1);
  ck_assert_int_eq(c.ses.fwd_fd, -1);
  ck_assert_int_ge(c.ses.fd, 0);
  ck_assert_int_eq(test_close_session(&c.ses), 0);
  close(c.lfd);
}
END_TEST

////////////////////////////////////////////////////////////////////////////////
// receive_str: NUL inside a reply line

typedef struct {
  int fd;
  int rc1;
  int rc2;
  char line[64];
} recv_str_ctx_t;

static void recv_str_nul_coro(void *arg) {
  recv_str_ctx_t *c = arg;

  c->rc1 = cosam3_tcp_receive_str(c->fd, c->line, sizeof(c->line));
  c->rc2 = cosam3_tcp_receive_str(c->fd, c->line, sizeof(c->line));
}

START_TEST(test_receive_str_rejects_nul) {
  static const char bad[] = "BAD\0LINE\n";
  recv_str_ctx_t c = {0};
  int sv[2];

  ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
  c.fd = sv[1];
  ck_assert_int_eq(write(sv[0], bad, sizeof(bad) - 1),
                   (ssize_t)(sizeof(bad) - 1));
  ck_assert_int_eq(write(sv[0], "OK\n", 3), 3);

  test_run(recv_str_nul_coro, &c);

  ck_assert_int_eq(c.rc1, -1);
  ck_assert_int_eq(c.rc2, 0);
  ck_assert_str_eq(c.line, "OK");

  close(sv[0]);
  ck_assert_int_eq(test_close_fd(sv[1]), 0);
}
END_TEST

////////////////////////////////////////////////////////////////////////////////
// name lookup

static void srv_name_lookup_ok(void *arg) {
  proto_ctx_t *c = arg;
  char line[1024];
  char reply[8192];
  int fd = test_accept(c->lfd, 5000);

  if (fd < 0)
    return;
  (void)cosam3_tcp_set_timeout_receive(fd, 5000);
  if (!mock_hello(fd))
    goto done;
  if (!test_read_expect(fd, "NAMING LOOKUP NAME=example.i2p", line,
                        sizeof(line)))
    goto done;

  snprintf(reply, sizeof(reply),
           "NAMING REPLY RESULT=OK NAME=example.i2p VALUE=%s\n", c->pub);
  c->server_ok = test_send_str(fd, reply);
done:
  cosam3_tcp_disconnect(fd);
}

static void cli_name_lookup_ok(void *arg) {
  proto_ctx_t *c = arg;

  c->rc = cosam3_name_lookup(&c->ses, "127.0.0.1", c->port, "example.i2p");
}

START_TEST(test_name_lookup_ok) {
  char pub[TEST_PUB_LEN + 1];
  proto_ctx_t c;

  test_make_key(pub, TEST_PUB_LEN, 'Q');
  memset(&c, 0, sizeof(c));
  c.ses.fd = -1;
  c.pub = pub;
  c.lfd = test_listen_loopback(&c.port);

  test_run2(srv_name_lookup_ok, &c, cli_name_lookup_ok, &c);

  ck_assert_int_eq(c.server_ok, 1);
  ck_assert_int_eq(c.rc, 0);
  ck_assert_str_eq(c.ses.destkey, pub);
  ck_assert_str_eq(c.ses.error, "");

  close(c.lfd);
}
END_TEST

static void srv_name_lookup_error(void *arg) {
  proto_ctx_t *c = arg;
  char line[1024];
  int fd = test_accept(c->lfd, 5000);

  if (fd < 0)
    return;
  (void)cosam3_tcp_set_timeout_receive(fd, 5000);
  if (!mock_hello(fd))
    goto done;
  if (!test_read_expect(fd, "NAMING LOOKUP NAME=missing.i2p", line,
                        sizeof(line)))
    goto done;
  c->server_ok = test_send_str(
      fd, "NAMING REPLY RESULT=NOT_FOUND NAME=missing.i2p\n");
done:
  cosam3_tcp_disconnect(fd);
}

static void cli_name_lookup_error(void *arg) {
  proto_ctx_t *c = arg;

  c->rc = cosam3_name_lookup(&c->ses, "127.0.0.1", c->port, "missing.i2p");
}

START_TEST(test_name_lookup_error) {
  proto_ctx_t c;

  memset(&c, 0, sizeof(c));
  c.ses.fd = -1;
  c.lfd = test_listen_loopback(&c.port);

  test_run2(srv_name_lookup_error, &c, cli_name_lookup_error, &c);

  ck_assert_int_eq(c.server_ok, 1);
  ck_assert_int_eq(c.rc, -1);
  ck_assert_str_eq(c.ses.error, "NOT_FOUND");

  close(c.lfd);
}
END_TEST

static void srv_name_lookup_missing_result(void *arg) {
  proto_ctx_t *c = arg;
  char line[1024];
  char reply[8192];
  int fd = test_accept(c->lfd, 5000);

  if (fd < 0)
    return;
  (void)cosam3_tcp_set_timeout_receive(fd, 5000);
  if (!mock_hello(fd))
    goto done;
  if (!test_read_expect(fd, "NAMING LOOKUP NAME=noresult.i2p", line,
                        sizeof(line)))
    goto done;

  snprintf(reply, sizeof(reply),
           "NAMING REPLY NAME=noresult.i2p VALUE=%s\n", c->pub);
  c->server_ok = test_send_str(fd, reply);
done:
  cosam3_tcp_disconnect(fd);
}

static void cli_name_lookup_missing_result(void *arg) {
  proto_ctx_t *c = arg;

  c->rc = cosam3_name_lookup(&c->ses, "127.0.0.1", c->port, "noresult.i2p");
}

START_TEST(test_name_lookup_missing_result) {
  char pub[TEST_PUB_LEN + 1];
  proto_ctx_t c;

  test_make_key(pub, TEST_PUB_LEN, 'Q');
  memset(&c, 0, sizeof(c));
  c.ses.fd = -1;
  c.pub = pub;
  c.lfd = test_listen_loopback(&c.port);

  test_run2(srv_name_lookup_missing_result, &c,
            cli_name_lookup_missing_result, &c);

  ck_assert_int_eq(c.server_ok, 1);
  ck_assert_int_eq(c.rc, -1);
  ck_assert_str_eq(c.ses.error, "I2P_ERROR");

  close(c.lfd);
}
END_TEST

////////////////////////////////////////////////////////////////////////////////
// key generation

static void srv_generate_keys(void *arg) {
  proto_ctx_t *c = arg;
  char line[1024];
  char reply[8192];
  int fd = test_accept(c->lfd, 5000);

  if (fd < 0)
    return;
  (void)cosam3_tcp_set_timeout_receive(fd, 5000);
  if (!mock_hello(fd))
    goto done;
  if (!test_read_expect(fd, "DEST GENERATE SIGNATURE_TYPE=", line,
                        sizeof(line)))
    goto done;

  snprintf(reply, sizeof(reply), "DEST REPLY PUB=%s PRIV=%s\n", c->pub,
           c->priv);
  c->server_ok = test_send_str(fd, reply);
done:
  cosam3_tcp_disconnect(fd);
}

static void cli_generate_keys(void *arg) {
  proto_ctx_t *c = arg;

  c->rc = cosam3_generate_keys(&c->ses, "127.0.0.1", c->port,
                               COSAM3_SIG_EDDSA_SHA512_ED25519);
}

START_TEST(test_generate_keys) {
  char priv[TEST_PRIV_LEN + 1];
  char pub[TEST_PUB_LEN + 1];
  proto_ctx_t c;

  test_make_key(priv, TEST_PRIV_LEN, 'P');
  test_make_key(pub, TEST_PUB_LEN, 'Q');
  memset(&c, 0, sizeof(c));
  c.priv = priv;
  c.pub = pub;
  c.lfd = test_listen_loopback(&c.port);

  test_run2(srv_generate_keys, &c, cli_generate_keys, &c);

  ck_assert_int_eq(c.server_ok, 1);
  ck_assert_int_eq(c.rc, 0);
  ck_assert_str_eq(c.ses.privkey, priv);
  ck_assert_str_eq(c.ses.pubkey, pub);

  close(c.lfd);
}
END_TEST

////////////////////////////////////////////////////////////////////////////////
// datagram receive

static void srv_datagram_receive(void *arg) {
  proto_ctx_t *c = arg;
  char reply[8192];
  int fd = test_accept(c->lfd, 5000);

  if (fd < 0)
    return;
  (void)cosam3_tcp_set_timeout_receive(fd, 5000);
  if (!mock_create_session(fd, "DATAGRAM", c->priv, c->pub))
    goto done;

  snprintf(reply, sizeof(reply),
           "DATAGRAM RECEIVED DESTINATION=%s SIZE=5\n", c->pub);
  if (!test_send_str(fd, reply))
    goto done;
  if (!test_send_str(fd, "hello"))
    goto done;

  snprintf(reply, sizeof(reply),
           "DATAGRAM RECEIVED DESTINATION=%s SIZE=10\n", c->pub);
  if (!test_send_str(fd, reply))
    goto done;
  if (!test_send_str(fd, "0123456789"))
    goto done;

  c->server_ok = 1;
  co_sleep_ms(20);
done:
  cosam3_tcp_disconnect(fd);
}

static void cli_datagram_receive(void *arg) {
  proto_ctx_t *c = arg;
  char small[4];

  if (cosam3_create_session(&c->ses, "127.0.0.1", c->port, NULL,
                            COSAM3_SESSION_DGRAM,
                            COSAM3_SIG_EDDSA_SHA512_ED25519, NULL) != 0) {
    c->rc = -1;
    return;
  }
  c->rc = 0;

  c->n1 = cosam3_datagram_receive(&c->ses, c->buf, sizeof(c->buf));
  c->n2 = cosam3_datagram_receive(&c->ses, small, sizeof(small));
}

START_TEST(test_datagram_receive) {
  char priv[TEST_PRIV_LEN + 1];
  char pub[TEST_PUB_LEN + 1];
  proto_ctx_t c;

  test_make_key(priv, TEST_PRIV_LEN, 'P');
  test_make_key(pub, TEST_PUB_LEN, 'Q');
  memset(&c, 0, sizeof(c));
  c.ses.fd = -1;
  c.priv = priv;
  c.pub = pub;
  c.lfd = test_listen_loopback(&c.port);

  test_run2(srv_datagram_receive, &c, cli_datagram_receive, &c);

  ck_assert_int_eq(c.server_ok, 1);
  ck_assert_int_eq(c.rc, 0);
  ck_assert_int_eq(c.n1, 5);
  ck_assert_int_eq(memcmp(c.buf, "hello", 5), 0);
  ck_assert_str_eq(c.ses.destkey, pub);
  ck_assert_int_eq(c.n2, -1);
  ck_assert_str_eq(c.ses.error, "I2P_ERROR_BUFFER_TOO_SMALL");

  ck_assert_int_eq(test_close_session(&c.ses), 0);
  close(c.lfd);
}
END_TEST

////////////////////////////////////////////////////////////////////////////////
// pure parsing / encoding helpers

START_TEST(test_parse_reply) {
  cosam3_field_list_t *rep =
      cosam3_parse_reply("HELLO REPLY RESULT=OK VERSION=3.1");

  ck_assert_ptr_nonnull(rep);
  ck_assert_str_eq(rep->name, "HELLO");
  ck_assert_str_eq(rep->value, "REPLY");
  ck_assert_str_eq(cosam3_find_field(rep, "RESULT"), "OK");
  ck_assert_str_eq(cosam3_find_field(rep, "VERSION"), "3.1");
  ck_assert_ptr_null(cosam3_find_field(rep, "MISSING"));
  ck_assert_int_eq(cosam3_is_good_reply(rep, "HELLO", "REPLY", "RESULT", "OK"),
                   1);
  ck_assert_int_eq(
      cosam3_is_good_reply(rep, "HELLO", "REPLY", "RESULT", "ERROR"), 0);
  ck_assert_int_eq(cosam3_is_good_reply(rep, "SESSION", "REPLY", NULL, NULL),
                   0);
  cosam3_free_field_list(rep);

  ck_assert_ptr_null(cosam3_parse_reply(""));
  ck_assert_ptr_null(cosam3_parse_reply("oneword"));
}
END_TEST

START_TEST(test_base32) {
  static const char *const plain[] = {"f",     "fo",     "foo",
                                      "foob",  "fooba",  "foobar"};
  static const char *const encoded[] = {"my======", "mzxq====", "mzxw6===",
                                        "mzxw6yq=", "mzxw6ytb",
                                        "mzxw6ytboi======"};
  char out[64];
  char back[64];

  for (size_t i = 0; i < sizeof(plain) / sizeof(plain[0]); ++i) {
    size_t len = strlen(plain[i]);
    ssize_t n = cosam3_base32_encode(out, sizeof(out), plain[i], len);

    ck_assert_int_eq(n, (ssize_t)cosam3_base32_encoded_length(len));
    ck_assert_str_eq(out, encoded[i]);

    ssize_t d = cosam3_base32_decode(back, sizeof(back), encoded[i],
                                     strlen(encoded[i]));
    ck_assert_int_eq(d, (ssize_t)len);
    ck_assert_str_eq(back, plain[i]);
  }

  const unsigned char binary[5] = {0x00, 0x01, 0x02, 0x7f, 0xff};
  ssize_t enc = cosam3_base32_encode(out, sizeof(out), binary, sizeof(binary));
  ck_assert_int_eq(enc, 8);

  unsigned char roundtrip[8];
  ssize_t dec =
      cosam3_base32_decode((char *)roundtrip, sizeof(roundtrip), out, (size_t)enc);
  ck_assert_int_eq(dec, 5);
  ck_assert_int_eq(memcmp(roundtrip, binary, 5), 0);

  ck_assert_int_eq(cosam3_base32_encode(NULL, 8, "x", 1), -1);
  ck_assert_int_eq(cosam3_base32_decode(NULL, 8, "x", 1), -1);
  ck_assert_int_eq(cosam3_base32_decode(back, sizeof(back), "!!!!", 4), -1);
}
END_TEST

START_TEST(test_channel_name) {
  char a[80];
  char b[80];
  size_t la = cosam3_gen_channel_name(a, 32, 64);
  size_t lb = cosam3_gen_channel_name(b, 32, 64);

  ck_assert_int_ge(la, 32);
  ck_assert_int_le(la, 64);
  ck_assert_int_ge(lb, 32);
  ck_assert_int_le(lb, 64);
  ck_assert_int_eq(strlen(a), la);
  ck_assert_int_eq(strlen(b), lb);

  for (size_t i = 0; i < la; ++i) {
    char ch = a[i];
    int ok = (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') ||
             (ch >= 'a' && ch <= 'z') || ch == '-' || ch == '_';
    ck_assert_int_eq(ok, 1);
  }

  /* two calls in the same process must not produce the same session name */
  ck_assert_str_ne(a, b);

  ck_assert_int_eq(cosam3_gen_channel_name(NULL, 32, 64), (size_t)-1);
  ck_assert_int_eq(cosam3_gen_channel_name(a, 0, 64), (size_t)-1);
  ck_assert_int_eq(cosam3_gen_channel_name(a, 64, 32), (size_t)-1);
}
END_TEST

START_TEST(test_valid_key_length) {
  char key[COSAM3_PUBKEY_SIZE + COSAM3_CERT_SIZE + 2];

  test_make_key(key, COSAM3_PUBKEY_SIZE - 1, 'K');
  ck_assert_int_eq(cosam3_check_valid_key_length(key), 0);

  test_make_key(key, COSAM3_PUBKEY_SIZE, 'K');
  ck_assert_int_eq(cosam3_check_valid_key_length(key), 1);

  test_make_key(key, COSAM3_PUBKEY_SIZE + COSAM3_CERT_SIZE, 'K');
  ck_assert_int_eq(cosam3_check_valid_key_length(key), 1);

  test_make_key(key, COSAM3_PUBKEY_SIZE + COSAM3_CERT_SIZE + 1, 'K');
  ck_assert_int_eq(cosam3_check_valid_key_length(key), 0);

  ck_assert_int_eq(cosam3_check_valid_key_length(NULL), 0);
}
END_TEST

Suite *test_protocol_suite(void) {
  Suite *s = suite_create("protocol");
  TCase *tc = tcase_create("protocol");
  tcase_set_timeout(tc, 30);

  tcase_add_test(tc, test_handshake);
  tcase_add_test(tc, test_create_session);
  tcase_add_test(tc, test_stream_connect);
  tcase_add_test(tc, test_stream_accept);
  tcase_add_test(tc, test_stream_forward_hostname);
  tcase_add_test(tc, test_stream_forward_invalid_hostname);
  tcase_add_test(tc, test_stream_forward_error_cleanup);
  tcase_add_test(tc, test_receive_str_rejects_nul);
  tcase_add_test(tc, test_name_lookup_ok);
  tcase_add_test(tc, test_name_lookup_error);
  tcase_add_test(tc, test_name_lookup_missing_result);
  tcase_add_test(tc, test_generate_keys);
  tcase_add_test(tc, test_datagram_receive);
  tcase_add_test(tc, test_parse_reply);
  tcase_add_test(tc, test_base32);
  tcase_add_test(tc, test_channel_name);
  tcase_add_test(tc, test_valid_key_length);

  suite_add_tcase(s, tc);
  return s;
}
