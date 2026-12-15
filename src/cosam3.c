/*
 * Copyright (c) 2023 I2P
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files
 * (the "Software"), to deal in the Software without restriction,
 * including without limitation the rights to use, copy, modify, merge,
 * publish, distribute, sublicense, and/or sell copies of the Software,
 * and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included
 * in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
 * OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE
 * OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * http://git.idk.i2p/i2p-hackers/libsam3/
 */

/*
 * cosam3 protocol layer: a coroutine-based port of libsam3.
 *
 * The SAM protocol logic is kept close to the original.  All socket I/O goes
 * through the cosam3_transport.c functions, which use co.h.
 */

#include "cosam3.h"

#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/sysinfo.h>

////////////////////////////////////////////////////////////////////////////////
int cosam3_debug = 0;

////////////////////////////////////////////////////////////////////////////////
int cosam3_check_valid_key_length(const char *pubkey) {
  if (pubkey == NULL)
    return 0;
  if (strlen(pubkey) >= COSAM3_PUBKEY_SIZE &&
      strlen(pubkey) <= COSAM3_PUBKEY_SIZE + COSAM3_CERT_SIZE) {
    return 1;
  }
  return 0;
}

////////////////////////////////////////////////////////////////////////////////
void cosam3_free_field_list(cosam3_field_list_t *list) {
  while (list != NULL) {
    cosam3_field_list_t *c = list;
    //
    list = list->next;
    if (c->name != NULL)
      free(c->name);
    if (c->value != NULL)
      free(c->value);
    free(c);
  }
}

void cosam3_dump_field_list(const cosam3_field_list_t *list) {
  for (; list != NULL; list = list->next) {
    fprintf(stderr, "%s=[%s]\n", list->name, list->value);
  }
}

const char *cosam3_find_field(const cosam3_field_list_t *list,
                              const char *field) {
  if (list != NULL && field != NULL) {
    for (list = list->next; list != NULL; list = list->next) {
      if (list->name != NULL && strcmp(field, list->name) == 0)
        return list->value;
    }
  }
  return NULL;
}

static char *xstrdup(const char *s, int len) {
  if (len >= 0) {
    char *res = malloc((size_t)len + 1);
    //
    if (res != NULL) {
      if (len > 0)
        memcpy(res, s, (size_t)len);
      res[len] = 0;
    }
    //
    return res;
  }
  //
  return NULL;
}

// returns NULL if there are no more tokens
static inline const char *xstrtokend(const char *s) {
  while (*s && isspace((unsigned char)*s))
    ++s;
  //
  if (*s) {
    char qch = 0;
    //
    while (*s) {
      if (*s == qch) {
        qch = 0;
      } else if (*s == '"') {
        qch = *s;
      } else if (qch) {
        if (*s == '\\' && s[1])
          ++s;
      } else if (isspace((unsigned char)*s)) {
        break;
      }
      ++s;
    }
  } else {
    s = NULL;
  }
  //
  return s;
}

cosam3_field_list_t *cosam3_parse_reply(const char *rep) {
  cosam3_field_list_t *first = NULL, *last, *c;
  const char *p = rep, *e, *e1;
  //
  // first 2 words
  while (*p && isspace((unsigned char)*p))
    ++p;
  if ((e = xstrtokend(p)) == NULL)
    return NULL;
  if ((e1 = xstrtokend(e)) == NULL)
    return NULL;
  //
  if ((first = last = c = malloc(sizeof(cosam3_field_list_t))) == NULL)
    return NULL;
  c->next = NULL;
  c->name = c->value = NULL;
  if ((c->name = xstrdup(p, (int)(e - p))) == NULL)
    goto error;
  while (*e && isspace((unsigned char)*e))
    ++e;
  if ((c->value = xstrdup(e, (int)(e1 - e))) == NULL)
    goto error;
  //
  p = e1;
  while (*p) {
    while (*p && isspace((unsigned char)*p))
      ++p;
    if ((e = xstrtokend(p)) == NULL)
      break; // no more tokens
    //
    if (cosam3_debug)
      fprintf(stderr, "<%s>\n", p);
    //
    if ((c = malloc(sizeof(cosam3_field_list_t))) == NULL)
      return NULL;
    c->next = NULL;
    c->name = c->value = NULL;
    last->next = c;
    last = c;
    //
    if ((e1 = memchr(p, '=', (size_t)(e - p))) != NULL) {
      // key=value
      if ((c->name = xstrdup(p, (int)(e1 - p))) == NULL)
        goto error;
      if ((c->value = xstrdup(e1 + 1, (int)(e - e1 - 1))) == NULL)
        goto error;
    } else {
      // only key (there is no such replies in SAMv3, but...
      if ((c->name = xstrdup(p, (int)(e - p))) == NULL)
        goto error;
      if ((c->value = strdup("")) == NULL)
        goto error;
    }
    p = e;
  }
  //
  if (cosam3_debug)
    cosam3_dump_field_list(first);
  //
  return first;
error:
  cosam3_free_field_list(first);
  return NULL;
}

// NULL: error; else: list of fields
// first item is always 2-word reply, with first word in name and second in
// value
cosam3_field_list_t *cosam3_read_reply(int fd) {
  char rep[8192]; // should be enough for any reply
  //
  if (cosam3_tcp_receive_str(fd, rep, sizeof(rep)) < 0)
    return NULL;
  if (cosam3_debug)
    fprintf(stderr, "SAM REPLY: [%s]\n", rep);
  return cosam3_parse_reply(rep);
}

// example:
//   r0: 'HELLO'
//   r1: 'REPLY'
//   field: NULL or 'RESULT'
//   value: NULL or 'OK'
// returns bool
int cosam3_is_good_reply(const cosam3_field_list_t *list, const char *r0,
                         const char *r1, const char *field,
                         const char *value) {
  if (list != NULL && list->name != NULL && list->value != NULL) {
    if (r0 != NULL && strcmp(r0, list->name) != 0)
      return 0;
    if (r1 != NULL && strcmp(r1, list->value) != 0)
      return 0;
    if (field != NULL) {
      for (list = list->next; list != NULL; list = list->next) {
        if (list->name == NULL || list->value == NULL)
          return 0; // invalid list, heh
        if (strcmp(field, list->name) == 0) {
          if (value != NULL && strcmp(value, list->value) != 0)
            return 0;
          return 1;
        }
      }
    }
    return 1;
  }
  return 0;
}

////////////////////////////////////////////////////////////////////////////////
// by Bob Jenkins
// public domain
// http://burtleburtle.net/bob/rand/smallprng.html
//
////////////////////////////////////////////////////////////////////////////////
typedef struct {
  uint32_t a, b, c, d;
} BJRandCtx;

#define BJPRNG_ROT(x, k) (((x) << (k)) | ((x) >> (32 - (k))))

static uint32_t bjprngRand(BJRandCtx *x) {
  uint32_t e;
  //
  e = x->a - BJPRNG_ROT(x->b, 23);
  x->a = x->b ^ BJPRNG_ROT(x->c, 16);
  x->b = x->c + BJPRNG_ROT(x->d, 11);
  x->c = x->d + e;
  x->d = e + x->a;
  //
  return x->d;
}

static void bjprngInit(BJRandCtx *x, uint32_t seed) {
  x->a = 0xf1ea5eed;
  x->b = x->c = x->d = seed;
  for (int i = 0; i < 20; ++i)
    bjprngRand(x);
}

static inline uint32_t hashint(uint32_t a) {
  a -= (a << 6);
  a ^= (a >> 17);
  a -= (a << 9);
  a ^= (a << 4);
  a -= (a << 3);
  a ^= (a << 10);
  a ^= (a >> 15);
  return a;
}

static uint32_t genSeed(void) {
  /*
   * NOTE: upstream uses a function-local `volatile uint32_t seed = 1`, so
   * __sync_fetch_and_add() always returns 1 and two calls within the same
   * second produce the same seed (and thus the same channel name).  A static
   * counter keeps names unique per call, as cosam3 tests require.
   */
  static uint32_t counter = 1;
  uint32_t res;
  //
  struct sysinfo sy;
  pid_t pid = getpid();
  //
  sysinfo(&sy);
  res = hashint((uint32_t)pid) ^ hashint((uint32_t)time(NULL)) ^
        hashint((uint32_t)sy.sharedram) ^ hashint((uint32_t)sy.bufferram) ^
        hashint((uint32_t)sy.uptime);
  //
  res += __sync_fetch_and_add(&counter, 1);
  //
  return hashint(res);
}

////////////////////////////////////////////////////////////////////////////////
size_t cosam3_gen_channel_name(char *dest, size_t minlen, size_t maxlen) {
  BJRandCtx rc;
  size_t len;
  size_t retlen;
  //
  if (dest == NULL || minlen < 1 || maxlen < minlen || minlen > 65536 ||
      maxlen > 65536)
    return (size_t)-1;
  bjprngInit(&rc, genSeed());
  len = minlen + (bjprngRand(&rc) % (maxlen - minlen + 1));
  retlen = len;
  while (len--) {
    int ch = (int)(bjprngRand(&rc) % 64);
    //
    if (ch >= 0 && ch < 10)
      ch += '0';
    else if (ch >= 10 && ch < 36)
      ch += 'A' - 10;
    else if (ch >= 36 && ch < 62)
      ch += 'a' - 36;
    else if (ch == 62)
      ch = '-';
    else if (ch == 63)
      ch = '_';
    else if (ch > 64)
      abort();
    *dest++ = (char)ch;
  }
  *dest++ = 0;
  return retlen;
}

////////////////////////////////////////////////////////////////////////////////
static int cosam3_handshake_internal(int fd) {
  cosam3_field_list_t *rep = NULL;
  //
  if (cosam3_tcp_printf(fd, "HELLO VERSION MIN=3.0 MAX=3.1\n") < 0)
    goto error;
  rep = cosam3_read_reply(fd);
  if (!cosam3_is_good_reply(rep, "HELLO", "REPLY", "RESULT", "OK"))
    goto error;
  cosam3_free_field_list(rep);
  return fd;
error:
  cosam3_tcp_disconnect(fd);
  if (rep != NULL)
    cosam3_free_field_list(rep);
  return -1;
}

int cosam3_handshake_ip(uint32_t ip, int port) {
  int fd;
  //
  if ((fd = cosam3_tcp_connect_ip(
           ip, (port < 1 || port > 65535 ? 7656 : port))) < 0)
    return -1;
  return cosam3_handshake_internal(fd);
}

int cosam3_handshake(const char *hostname, int port, uint32_t *ip) {
  int fd;
  //
  if ((fd = cosam3_tcp_connect(
           (hostname == NULL || !hostname[0] ? "localhost" : hostname),
           (port < 1 || port > 65535 ? 7656 : port), ip)) < 0)
    return -1;
  return cosam3_handshake_internal(fd);
}

////////////////////////////////////////////////////////////////////////////////
static inline void set_error(cosam3_session_t *ses, const char *errstr) {
  memset(ses->error, 0, sizeof(ses->error));
  if (errstr != NULL)
    strncpy(ses->error, errstr, sizeof(ses->error) - 1);
}

int cosam3_generate_keys(cosam3_session_t *ses, const char *hostname, int port,
                         int sig_type) {
  if (ses != NULL) {
    cosam3_field_list_t *rep = NULL;
    int fd, res = -1;
    static const char *sigtypes[5] = {
        "SIGNATURE_TYPE=DSA_SHA1", "SIGNATURE_TYPE=ECDSA_SHA256_P256",
        "SIGNATURE_TYPE=ECDSA_SHA384_P384", "SIGNATURE_TYPE=ECDSA_SHA512_P521",
        "SIGNATURE_TYPE=EdDSA_SHA512_Ed25519"};
    //
    if ((fd = cosam3_handshake(hostname, port, NULL)) < 0) {
      set_error(ses, "I2P_ERROR");
      return -1;
    }
    //
    if (sig_type < 0 || sig_type >= (int)(sizeof(sigtypes) / sizeof(sigtypes[0]))) {
      set_error(ses, "INVALID_SIGTYPE");
      cosam3_tcp_disconnect(fd);
      return -1;
    }
    if (cosam3_tcp_printf(fd, "DEST GENERATE %s\n", sigtypes[sig_type]) < 0) {
      set_error(ses, "DEST_ERROR");
      cosam3_tcp_disconnect(fd);
      return -1;
    }
    //
    rep = cosam3_read_reply(fd);
    const char *pub = cosam3_find_field(rep, "PUB");
    const char *priv = cosam3_find_field(rep, "PRIV");
    if (!cosam3_is_good_reply(rep, "DEST", "REPLY", NULL, NULL)) {
      set_error(ses, "DEST_ERROR");
    } else if (pub == NULL || !cosam3_check_valid_key_length(pub)) {
      set_error(ses, "PUBKEY_ERROR");
    } else if (priv == NULL || strlen(priv) < COSAM3_PRIVKEY_MIN_SIZE ||
               strlen(priv) > COSAM3_PRIVKEY_MAX_SIZE) {
      set_error(ses, "PRIVKEY_ERROR");
    } else {
      strncpy(ses->pubkey, pub, sizeof(ses->pubkey) - 1);
      ses->pubkey[sizeof(ses->pubkey) - 1] = 0;
      strncpy(ses->privkey, priv, sizeof(ses->privkey) - 1);
      ses->privkey[sizeof(ses->privkey) - 1] = 0;
      res = 0;
    }
    //
    cosam3_free_field_list(rep);
    cosam3_tcp_disconnect(fd);
    //
    return res;
  }
  return -1;
}

int cosam3_name_lookup(cosam3_session_t *ses, const char *hostname, int port,
                       const char *name) {
  if (ses != NULL && name != NULL && name[0]) {
    cosam3_field_list_t *rep = NULL;
    int fd, res = -1;
    //
    if ((fd = cosam3_handshake(hostname, port, NULL)) < 0) {
      set_error(ses, "I2P_ERROR");
      return -1;
    }
    //
    set_error(ses, "I2P_ERROR");
    if (cosam3_tcp_printf(fd, "NAMING LOOKUP NAME=%s\n", name) >= 0) {
      if ((rep = cosam3_read_reply(fd)) != NULL &&
          cosam3_is_good_reply(rep, "NAMING", "REPLY", "RESULT", NULL)) {
        const char *rs = cosam3_find_field(rep, "RESULT"),
                   *pub = cosam3_find_field(rep, "VALUE");
        //
        if (strcmp(rs, "OK") == 0) {
          if (pub != NULL && cosam3_check_valid_key_length(pub)) {
            strncpy(ses->destkey, pub, sizeof(ses->destkey) - 1);
            ses->destkey[sizeof(ses->destkey) - 1] = 0;
            set_error(ses, NULL);
            res = 0;
          }
        } else if (rs[0]) {
          set_error(ses, rs);
        }
      }
    }
    //
    cosam3_free_field_list(rep);
    cosam3_tcp_disconnect(fd);
    //
    return res;
  }
  return -1;
}

////////////////////////////////////////////////////////////////////////////////
static int cosam3_close_connection_internal(cosam3_connection_t *conn) {
  return (conn->fd >= 0 ? cosam3_tcp_disconnect(conn->fd) : 0);
}

int cosam3_close_connection(cosam3_connection_t *conn) {
  if (conn != NULL) {
    int res = cosam3_close_connection_internal(conn);
    //
    if (conn->ses != NULL) {
      for (cosam3_connection_t *p = NULL, *c = conn->ses->connlist; c != NULL;
           p = c, c = c->next) {
        if (c == conn) {
          if (p == NULL)
            conn->ses->connlist = c->next;
          else
            p->next = c->next;
          break;
        }
      }
    }
    free(conn);
    //
    return res;
  }
  return -1;
}

int cosam3_close_session(cosam3_session_t *ses) {
  if (ses != NULL) {
    for (cosam3_connection_t *n, *c = ses->connlist; c != NULL; c = n) {
      n = c->next;
      cosam3_close_connection_internal(c);
      free(c);
    }
    if (ses->fwd_fd >= 0)
      cosam3_tcp_disconnect(ses->fwd_fd);
    if (ses->fd >= 0)
      cosam3_tcp_disconnect(ses->fd);
    memset(ses, 0, sizeof(cosam3_session_t));
    ses->fd = -1;
    return 0;
  }
  return -1;
}

int cosam3_create_silent_session(cosam3_session_t *ses, const char *hostname,
                                 int port, const char *privkey,
                                 cosam3_session_type_t type,
                                 cosam3_sig_type_t sig_type,
                                 const char *params) {
  int r = cosam3_create_session(ses, hostname, port, privkey, type, sig_type,
                                params);
  if (r != 0) {
    return r;
  }
  ses->silent = true;
  return 0;
}

int cosam3_create_session(cosam3_session_t *ses, const char *hostname, int port,
                          const char *privkey, cosam3_session_type_t type,
                          cosam3_sig_type_t sig_type, const char *params) {
  static const char *typenames[3] = {"RAW", "DATAGRAM", "STREAM"};
  static const char *sigtypes[5] = {
      "SIGNATURE_TYPE=DSA_SHA1", "SIGNATURE_TYPE=ECDSA_SHA256_P256",
      "SIGNATURE_TYPE=ECDSA_SHA384_P384", "SIGNATURE_TYPE=ECDSA_SHA512_P521",
      "SIGNATURE_TYPE=EdDSA_SHA512_Ed25519"};
  cosam3_field_list_t *rep;
  const char *v = NULL;
  const char *pdel = (params != NULL ? " " : "");
  //
  if (ses == NULL)
    return -1;
  //
  memset(ses, 0, sizeof(cosam3_session_t));
  ses->fd = -1;
  ses->fwd_fd = -1;
  ses->silent = false;
  //
  if (privkey != NULL && strlen(privkey) < COSAM3_PRIVKEY_MIN_SIZE)
    goto error;
  if ((int)type < 0 || (int)type > 2)
    goto error;
  if (privkey == NULL)
    privkey = "TRANSIENT";
  //
  ses->type = type;
  ses->sig_type = sig_type;
  ses->port = (type == COSAM3_SESSION_STREAM ? (port ? port : 7656) : 7655);
  cosam3_gen_channel_name(ses->channel, 32, 64);
  if (cosam3_debug)
    fprintf(stderr, "cosam3_create_session: channel=[%s]\n", ses->channel);
  //
  if ((ses->fd = cosam3_handshake(hostname, port, &ses->ip)) < 0)
    goto error;
  //
  if (cosam3_debug)
    fprintf(stderr, "cosam3_create_session: creating session (%s)...\n",
            typenames[(int)type]);
  if (cosam3_tcp_printf(
          ses->fd, "SESSION CREATE STYLE=%s ID=%s DESTINATION=%s %s %s %s\n",
          typenames[(int)type], ses->channel, privkey, sigtypes[(int)sig_type],
          pdel, (params != NULL ? params : "")) < 0)
    goto error;
  if ((rep = cosam3_read_reply(ses->fd)) == NULL)
    goto error;
  if (!cosam3_is_good_reply(rep, "SESSION", "STATUS", "RESULT", "OK") ||
      (v = cosam3_find_field(rep, "DESTINATION")) == NULL ||
      strlen(v) < COSAM3_PRIVKEY_MIN_SIZE) {
    if (cosam3_debug)
      fprintf(stderr, "cosam3_create_session: invalid reply (%ld)...\n",
              (long)(v != NULL ? (long)strlen(v) : -1));
    if (cosam3_debug)
      cosam3_dump_field_list(rep);
    cosam3_free_field_list(rep);
    goto error;
  }
  // save our keys
  if (strlen(v) > COSAM3_PRIVKEY_MAX_SIZE) {
    fprintf(stderr, "ERROR, Unexpected key size (%li)!\n", (long)strlen(v));
    goto error;
  }
  strncpy(ses->privkey, v, sizeof(ses->privkey) - 1);
  ses->privkey[sizeof(ses->privkey) - 1] = 0;
  cosam3_free_field_list(rep);
  // get public key
  if (cosam3_tcp_printf(ses->fd, "NAMING LOOKUP NAME=ME\n") < 0)
    goto error;
  if ((rep = cosam3_read_reply(ses->fd)) == NULL)
    goto error;
  v = NULL;
  if (!cosam3_is_good_reply(rep, "NAMING", "REPLY", "RESULT", "OK") ||
      (v = cosam3_find_field(rep, "VALUE")) == NULL ||
      !cosam3_check_valid_key_length(v)) {
    if (cosam3_debug)
      fprintf(stderr, "cosam3_create_session: invalid NAMING reply (%ld)...\n",
              (long)(v != NULL ? (long)strlen(v) : -1));
    if (cosam3_debug)
      cosam3_dump_field_list(rep);
    cosam3_free_field_list(rep);
    goto error;
  }
  strncpy(ses->pubkey, v, sizeof(ses->pubkey) - 1);
  ses->pubkey[sizeof(ses->pubkey) - 1] = 0;
  cosam3_free_field_list(rep);
  //
  if (cosam3_debug)
    fprintf(stderr, "cosam3_create_session: complete.\n");
  return 0;
error:
  cosam3_close_session(ses);
  return -1;
}

cosam3_connection_t *cosam3_stream_connect(cosam3_session_t *ses,
                                           const char *destkey) {
  if (ses != NULL) {
    cosam3_field_list_t *rep;
    cosam3_connection_t *conn;
    //
    for (size_t i = 0; destkey[i] != 0; i++) {
      if (destkey[i] == '\n') {
        set_error(ses, "INVALID_KEY_SYMBOLS");
        return NULL;
      }
    }
    if (ses->type != COSAM3_SESSION_STREAM) {
      set_error(ses, "INVALID_SESSION_TYPE");
      return NULL;
    }
    if (ses->fd < 0) {
      set_error(ses, "INVALID_SESSION");
      return NULL;
    }
    if (destkey == NULL || !cosam3_check_valid_key_length(destkey)) {
      set_error(ses, "INVALID_KEY");
      return NULL;
    }
    if ((conn = calloc(1, sizeof(cosam3_connection_t))) == NULL) {
      set_error(ses, "NO_MEMORY");
      return NULL;
    }
    if ((conn->fd = cosam3_handshake_ip(ses->ip, ses->port)) < 0) {
      set_error(ses, "IO_ERROR_SK");
      goto error;
    }
    if (cosam3_tcp_printf(conn->fd,
                          "STREAM CONNECT ID=%s DESTINATION=%s SILENT=%s\n",
                          ses->channel, destkey, cosam3_check_is_silent(ses)) <
        0) {
      set_error(ses, "IO_ERROR");
      goto error;
    }
    if ((rep = cosam3_read_reply(conn->fd)) == NULL) {
      set_error(ses, "IO_ERROR");
      goto error;
    }
    if (!ses->silent) {
      if (!cosam3_is_good_reply(rep, "STREAM", "STATUS", "RESULT", "OK")) {
        const char *v = cosam3_find_field(rep, "RESULT");
        //
        set_error(ses, (v != NULL && v[0] ? v : "I2P_ERROR"));
        cosam3_close_connection_internal(conn);
        free(conn);
        conn = NULL;
      } else {
        // no error
        set_error(ses, NULL);
      }
    }
    cosam3_free_field_list(rep);
    if (conn != NULL) {
      strncpy(conn->destkey, destkey, sizeof(conn->destkey) - 1);
      conn->destkey[sizeof(conn->destkey) - 1] = 0;
      conn->ses = ses;
      conn->next = ses->connlist;
      ses->connlist = conn;
    }
    return conn;
  error:
    cosam3_close_connection_internal(conn);
    free(conn);
    return NULL;
  }
  return NULL;
}

cosam3_connection_t *cosam3_stream_accept(cosam3_session_t *ses) {
  if (ses != NULL) {
    cosam3_field_list_t *rep = NULL;
    char repstr[8192];
    cosam3_connection_t *conn;
    //
    if (ses->type != COSAM3_SESSION_STREAM) {
      set_error(ses, "INVALID_SESSION_TYPE");
      return NULL;
    }
    if (ses->fd < 0) {
      set_error(ses, "INVALID_SESSION");
      return NULL;
    }
    if ((conn = calloc(1, sizeof(cosam3_connection_t))) == NULL) {
      set_error(ses, "NO_MEMORY");
      return NULL;
    }
    if ((conn->fd = cosam3_handshake_ip(ses->ip, ses->port)) < 0) {
      set_error(ses, "IO_ERROR_SK");
      goto error;
    }
    if (cosam3_tcp_printf(conn->fd, "STREAM ACCEPT ID=%s\n", ses->channel) < 0) {
      set_error(ses, "IO_ERROR_PF");
      goto error;
    }
    if ((rep = cosam3_read_reply(conn->fd)) == NULL) {
      set_error(ses, "IO_ERROR_RP");
      goto error;
    }
    if (!ses->silent) {
      if (!cosam3_is_good_reply(rep, "STREAM", "STATUS", "RESULT", "OK")) {
        const char *v = cosam3_find_field(rep, "RESULT");
        //
        set_error(ses, (v != NULL && v[0] ? v : "I2P_ERROR_RES"));
        goto error;
      }
    }
    if (cosam3_tcp_receive_str(conn->fd, repstr, sizeof(repstr)) < 0) {
      set_error(ses, "IO_ERROR_RP1");
      goto error;
    }
    cosam3_free_field_list(rep);
    if ((rep = cosam3_parse_reply(repstr)) != NULL) {
      const char *v = cosam3_find_field(rep, "RESULT");
      //
      set_error(ses, (v != NULL && v[0] ? v : "I2P_ERROR_RES1"));
      goto error;
    }
    if (!cosam3_check_valid_key_length(repstr)) {
      set_error(ses, "INVALID_KEY");
      goto error;
    }
    cosam3_free_field_list(rep);
    strncpy(conn->destkey, repstr, sizeof(conn->destkey) - 1);
    conn->destkey[sizeof(conn->destkey) - 1] = 0;
    conn->ses = ses;
    conn->next = ses->connlist;
    ses->connlist = conn;
    set_error(ses, NULL);
    return conn;
  error:
    if (rep != NULL)
      cosam3_free_field_list(rep);
    cosam3_close_connection_internal(conn);
    free(conn);
    return NULL;
  }
  return NULL;
}

const char *cosam3_check_is_silent(cosam3_session_t *ses) {
  if (ses->silent == true) {
    return "true";
  } else {
    return "false";
  }
}

int cosam3_stream_forward(cosam3_session_t *ses, const char *hostname, int port) {
  if (ses != NULL) {
    cosam3_field_list_t *rep = NULL;
    //
    if (ses->type != COSAM3_SESSION_STREAM) {
      set_error(ses, "INVALID_SESSION_TYPE");
      return -1;
    }
    if (ses->fd < 0) {
      set_error(ses, "INVALID_SESSION");
      return -1;
    }
    if (ses->fwd_fd >= 0) {
      set_error(ses, "DUPLICATE_FORWARD");
      return -1;
    }
    if ((ses->fwd_fd = cosam3_handshake_ip(ses->ip, ses->port)) < 0) {
      set_error(ses, "IO_ERROR_SK");
      goto error;
    }
    if (cosam3_tcp_printf(ses->fwd_fd,
                          "STREAM FORWARD ID=%s PORT=%d HOST=%s SILENT=%s\n",
                          ses->channel, port, hostname,
                          cosam3_check_is_silent(ses)) < 0) {
      set_error(ses, "IO_ERROR_PF");
      goto error;
    }
    if ((rep = cosam3_read_reply(ses->fwd_fd)) == NULL) {
      set_error(ses, "IO_ERROR_RP");
      goto error;
    }
    if (!cosam3_is_good_reply(rep, "STREAM", "STATUS", "RESULT", "OK")) {
      const char *v = cosam3_find_field(rep, "RESULT");
      //
      set_error(ses, (v != NULL && v[0] ? v : "I2P_ERROR_RES"));
      goto error;
    }
    cosam3_free_field_list(rep);
    rep = NULL;
    set_error(ses, NULL);
    return 0;
  error:
    if (rep != NULL)
      cosam3_free_field_list(rep);
    return -1;
  }
  return -1;
}

int cosam3_datagram_send(cosam3_session_t *ses, const char *destkey,
                         const void *buf, size_t bufsize) {
  if (ses != NULL) {
    char *dbuf;
    int res, dbufsz;
    //
    if (ses->type == COSAM3_SESSION_STREAM) {
      set_error(ses, "INVALID_SESSION_TYPE");
      return -1;
    }
    if (ses->fd < 0) {
      set_error(ses, "INVALID_SESSION");
      return -1;
    }
    if (destkey == NULL || !cosam3_check_valid_key_length(destkey)) {
      set_error(ses, "INVALID_KEY");
      return -1;
    }
    if (buf == NULL || bufsize < 1 || bufsize > 31744) {
      set_error(ses, "INVALID_DATA");
      return -1;
    }
    dbufsz = (int)(bufsize + 4 + strlen(destkey) + 1 + strlen(ses->channel) + 1);
    if ((dbuf = malloc((size_t)dbufsz)) == NULL) {
      set_error(ses, "OUT_OF_MEMORY");
      return -1;
    }
    memset(dbuf, 0, (size_t)dbufsz);
    sprintf(dbuf, "3.0 %s %s\n", ses->channel, destkey);
    memcpy(dbuf + strlen(dbuf), buf, bufsize);
    res = cosam3_udp_send_to_ip(ses->ip, ses->port, dbuf, (size_t)dbufsz);
    free(dbuf);
    set_error(ses, (res < 0 ? "IO_ERROR" : NULL));
    return (res < 0 ? -1 : 0);
  }
  return -1;
}

ssize_t cosam3_datagram_receive(cosam3_session_t *ses, void *buf,
                                size_t bufsize) {
  if (ses != NULL) {
    cosam3_field_list_t *rep;
    const char *v;
    ssize_t size = 0;
    //
    if (ses->type == COSAM3_SESSION_STREAM) {
      set_error(ses, "INVALID_SESSION_TYPE");
      return -1;
    }
    if (ses->fd < 0) {
      set_error(ses, "INVALID_SESSION");
      return -1;
    }
    if (buf == NULL || bufsize < 1) {
      set_error(ses, "INVALID_BUFFER");
      return -1;
    }
    if ((rep = cosam3_read_reply(ses->fd)) == NULL) {
      set_error(ses, "IO_ERROR");
      return -1;
    }
    if (!cosam3_is_good_reply(rep, "DATAGRAM", "RECEIVED", "SIZE", NULL)) {
      set_error(ses, "I2P_ERROR");
      cosam3_free_field_list(rep);
      return -1;
    }
    //
    if ((v = cosam3_find_field(rep, "DESTINATION")) != NULL &&
        cosam3_check_valid_key_length(v)) {
      strncpy(ses->destkey, v, sizeof(ses->destkey) - 1);
      ses->destkey[sizeof(ses->destkey) - 1] = 0;
    }
    v = cosam3_find_field(rep, "SIZE"); // we have this field -- for sure
    if (!v[0] || !isdigit((unsigned char)*v)) {
      set_error(ses, "I2P_ERROR_SIZE");
      cosam3_free_field_list(rep);
      return -1;
    }
    //
    while (*v && isdigit((unsigned char)*v)) {
      size = size * 10 + v[0] - '0';
      if ((size_t)size > bufsize) {
        set_error(ses, "I2P_ERROR_BUFFER_TOO_SMALL");
        cosam3_free_field_list(rep);
        return -1;
      }
      ++v;
    }
    //
    if (*v) {
      set_error(ses, "I2P_ERROR_SIZE");
      cosam3_free_field_list(rep);
      return -1;
    }
    cosam3_free_field_list(rep);
    //
    if (cosam3_tcp_receive(ses->fd, buf, (size_t)size) != size) {
      set_error(ses, "IO_ERROR");
      return -1;
    }
    set_error(ses, NULL);
    return size;
  }
  return -1;
}

////////////////////////////////////////////////////////////////////////////////
// output 8 bytes for every 5 input
// return size or <0 on error
ssize_t cosam3_base32_encode(char *dest, size_t destsz, const void *srcbuf,
                             size_t srcsize) {
  if (dest != NULL && srcbuf != NULL) {
    static const char *const b32chars = "abcdefghijklmnopqrstuvwxyz234567=";
    const unsigned char *src = (const unsigned char *)srcbuf;
    ssize_t destsize = 0;
    //
    while (srcsize > 0) {
      int blksize = (int)(srcsize < 5 ? srcsize : 5);
      unsigned char n[8];
      //
      memset(n, 0, sizeof(n));
      switch (blksize) {
      case 5:
        n[7] = (src[4] & 0x1f);
        n[6] = ((src[4] & 0xe0) >> 5);
        /* fall through */
      case 4:
        n[6] |= ((src[3] & 0x03) << 3);
        n[5] = ((src[3] & 0x7c) >> 2);
        n[4] = ((src[3] & 0x80) >> 7);
        /* fall through */
      case 3:
        n[4] |= ((src[2] & 0x0f) << 1);
        n[3] = ((src[2] & 0xf0) >> 4);
        /* fall through */
      case 2:
        n[3] |= ((src[1] & 0x01) << 4);
        n[2] = ((src[1] & 0x3e) >> 1);
        n[1] = ((src[1] & 0xc0) >> 6);
        /* fall through */
      case 1:
        n[1] |= ((src[0] & 0x07) << 2);
        n[0] = ((src[0] & 0xf8) >> 3);
        break;
      }
      src += blksize;
      srcsize -= (size_t)blksize;
      // pad
      switch (blksize) {
      case 1:
        n[2] = n[3] = 32;
        /* fall through */
      case 2:
        n[4] = 32;
        /* fall through */
      case 3:
        n[5] = n[6] = 32;
        /* fall through */
      case 4:
        n[7] = 32;
        /* fall through */
      case 5:
        break;
      }
      // output
      if (destsize + 8 <= (ssize_t)destsz) {
        for (int f = 0; f < 8; ++f)
          *dest++ = b32chars[n[f]];
      }
      destsize += 8;
    }
    if (destsize <= (ssize_t)destsz) {
      *dest++ = 0; // make valid asciiz string
    }
    return destsize;
  }
  return -1;
}

////////////////////////////////////////////////////////////////////////////////
// output 5 bytes for every 8 input
// return size or <0 on error
ssize_t cosam3_base32_decode(char *dest, size_t destsz, const void *srcbuf,
                             size_t srcsize) {
  if (dest == NULL || srcbuf == NULL)
    return -1;
  //
  const unsigned char *src = (const unsigned char *)srcbuf;
  uint32_t acc = 0;
  int bits = 0;
  ssize_t out = 0;
  //
  for (size_t i = 0; i < srcsize; ++i) {
    unsigned char ch = src[i];
    int val;
    //
    if (ch >= 'a' && ch <= 'z')
      val = ch - 'a';
    else if (ch >= 'A' && ch <= 'Z')
      val = ch - 'A';
    else if (ch >= '2' && ch <= '7')
      val = ch - '2' + 26;
    else if (ch == '=')
      break; // padding
    else
      return -1;
    //
    acc = (acc << 5) | (uint32_t)val;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      if ((size_t)out >= destsz)
        return -1;
      dest[out++] = (char)((acc >> bits) & 0xff);
    }
  }
  //
  if ((size_t)out >= destsz)
    return -1;
  dest[out] = 0;
  return out;
}
