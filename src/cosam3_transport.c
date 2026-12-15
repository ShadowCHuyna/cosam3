/*
 * cosam3 transport layer: coroutine-aware replacements for libsam3 socket I/O.
 *
 * Every function here mirrors its libsam3 counterpart, but uses co.h for
 * networking.  co_* functions return -errno on failure, while libsam3 code
 * expects -1 with errno set; all conversions happen here.
 *
 * The application must provide a CO_IMPLEMENTATION for co.h exactly once.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "cosam3.h"

#include "co.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

////////////////////////////////////////////////////////////////////////////////
/* per-fd timeouts */

typedef struct timeout_entry {
  int fd;
  int rcv_ms;
  int snd_ms;
  struct timeout_entry *next;
} timeout_entry_t;

static timeout_entry_t *timeout_list = NULL;

static timeout_entry_t *timeout_find(int fd) {
  for (timeout_entry_t *e = timeout_list; e != NULL; e = e->next) {
    if (e->fd == fd)
      return e;
  }
  return NULL;
}

static timeout_entry_t *timeout_ensure(int fd) {
  timeout_entry_t *e = timeout_find(fd);
  //
  if (e != NULL)
    return e;
  if ((e = calloc(1, sizeof(*e))) == NULL)
    return NULL;
  e->fd = fd;
  e->rcv_ms = -1;
  e->snd_ms = -1;
  e->next = timeout_list;
  timeout_list = e;
  return e;
}

static int timeout_get_rcv(int fd) {
  timeout_entry_t *e = timeout_find(fd);
  return (e != NULL ? e->rcv_ms : -1);
}

static int timeout_get_snd(int fd) {
  timeout_entry_t *e = timeout_find(fd);
  return (e != NULL ? e->snd_ms : -1);
}

static void timeout_remove(int fd) {
  timeout_entry_t **pp = &timeout_list;
  //
  while (*pp != NULL) {
    if ((*pp)->fd == fd) {
      timeout_entry_t *e = *pp;
      *pp = e->next;
      free(e);
      return;
    }
    pp = &(*pp)->next;
  }
}

////////////////////////////////////////////////////////////////////////////////
/* coroutine helpers */

static int co_available(void) {
  co_t *self = co_self();
  return (self != NULL && self->sched != NULL);
}

static int co_require(void) {
  if (!co_available()) {
    errno = EINVAL;
    return -1;
  }
  return 0;
}

/*
 * Wait for an fd to become ready.  A timeout <= 0 means "no timeout" and
 * matches the original SO_SNDTIMEO/SO_RCVTIMEO semantics.
 * returns 1: ready; 0: timeout (errno = ETIMEDOUT); -1: error
 */
static int wait_io(int fd, short events, int timeout_ms) {
  if (timeout_ms <= 0)
    return 1;
  if (co_require() < 0)
    return -1;
  //
  int rc = co_poll(fd, (unsigned)events, timeout_ms);
  //
  if (rc == 0) {
    errno = ETIMEDOUT;
    return 0;
  }
  if (rc < 0) {
    errno = -rc;
    return -1;
  }
  return 1;
}

/* close an fd without shutdown, using coroutine I/O when possible */
static void close_fd(int fd) {
  if (fd < 0)
    return;
  if (co_available()) {
    (void)co_close(fd);
    return;
  }
  close(fd);
}

////////////////////////////////////////////////////////////////////////////////
int cosam3_tcp_set_timeout_send(int fd, int timeoutms) {
  if (fd >= 0 && timeoutms >= 0) {
    timeout_entry_t *e = timeout_ensure(fd);
    //
    if (e == NULL) {
      errno = ENOMEM;
      return -1;
    }
    e->snd_ms = timeoutms;
    return 0;
  }
  return -1;
}

int cosam3_tcp_set_timeout_receive(int fd, int timeoutms) {
  if (fd >= 0 && timeoutms >= 0) {
    timeout_entry_t *e = timeout_ensure(fd);
    //
    if (e == NULL) {
      errno = ENOMEM;
      return -1;
    }
    e->rcv_ms = timeoutms;
    return 0;
  }
  return -1;
}

////////////////////////////////////////////////////////////////////////////////
int cosam3_tcp_connect_ip(uint32_t ip, int port) {
  struct sockaddr_in addr;
  int fd, val = 1;
  char ipstr[18];
  //
  if (ip == 0 || ip == 0xffffffffUL || port < 1 || port > 65535)
    return -1;
  if (co_require() < 0)
    return -1;
  //
  if ((fd = co_socket(AF_INET, SOCK_STREAM, 0)) < 0) {
    errno = -fd;
    if (cosam3_debug)
      fprintf(stderr, "ERROR: can't create socket\n");
    return -1;
  }
  //
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = ip;
  //
  ipstr[0] = 0;
  if (cosam3_debug) {
    if (getnameinfo((struct sockaddr *)&addr, sizeof(struct sockaddr_in), ipstr,
                    sizeof(ipstr), NULL, 0, NI_NUMERICHOST) == 0) {
      fprintf(stderr, "connecting to [%s:%d]...\n", ipstr, port);
    }
  }
  //
  (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, (const char *)&val,
                   sizeof(val));
  //
  int rc = co_connect(fd, (struct sockaddr *)&addr, sizeof(struct sockaddr_in));
  //
  if (rc < 0) {
    errno = -rc;
    if (cosam3_debug)
      fprintf(stderr, "ERROR: can't connect\n");
    close_fd(fd);
    return -1;
  }
  //
  if (cosam3_debug && ipstr[0])
    fprintf(stderr, "connected to [%s:%d]\n", ipstr, port);
  //
  return fd;
}

/* returns fd or -1 */
int cosam3_tcp_connect(const char *hostname, int port, uint32_t *ip) {
  struct hostent *host = NULL;
  //
  if (hostname == NULL || !hostname[0] || port < 1 || port > 65535)
    return -1;
  //
  host = gethostbyname(hostname);
  if (host == NULL || host->h_name == NULL || !host->h_name[0]) {
    if (cosam3_debug)
      fprintf(stderr, "ERROR: can't resolve '%s'\n", hostname);
    return -1;
  }
  //
  if (cosam3_debug) {
    char ipstr[18];
    struct sockaddr_in addr;
    //
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr = *((struct in_addr *)host->h_addr);
    //
    if (getnameinfo((struct sockaddr *)&addr, sizeof(struct sockaddr_in), ipstr,
                    sizeof(ipstr), NULL, 0, NI_NUMERICHOST) == 0) {
      fprintf(stderr, "resolving: %s is [%s]...\n", hostname, ipstr);
    }
  }
  //
  if (ip != NULL)
    *ip = ((struct in_addr *)host->h_addr)->s_addr;
  return cosam3_tcp_connect_ip(((struct in_addr *)host->h_addr)->s_addr, port);
}

// <0: error; 0: ok
int cosam3_tcp_disconnect(int fd) {
  if (fd >= 0) {
    timeout_remove(fd);
    if (co_available()) {
      int rc;
      //
      (void)co_shutdown(fd, SHUT_RDWR);
      rc = co_close(fd);
      if (rc < 0) {
        errno = -rc;
        return -1;
      }
      return 0;
    }
    //
    (void)shutdown(fd, SHUT_RDWR);
    return close(fd);
  }
  //
  return -1;
}

////////////////////////////////////////////////////////////////////////////////
// <0: error; 0: ok
int cosam3_tcp_send(int fd, const void *buf, size_t bufSize) {
  const char *c = (const char *)buf;
  //
  if (fd < 0 || (buf == NULL && bufSize > 0))
    return -1;
  if (bufSize == 0)
    return 0;
  if (co_require() < 0)
    return -1;
  //
  while (bufSize > 0) {
    int ready = wait_io(fd, POLLOUT, timeout_get_snd(fd));
    //
    if (ready <= 0)
      return -1;
    //
    int wr = co_send(fd, c, bufSize, MSG_NOSIGNAL);
    //
    if (wr < 0) {
      errno = -wr;
      return -1; // error
    }
    if (wr == 0)
      return -1; // connection closed
    c += wr;
    bufSize -= (size_t)wr;
  }
  //
  return 0;
}

/* <0: received (-res) bytes; read error */
/* can return less that requested bytes even if `allowPartial` is 0 when
 * connection is closed */
ssize_t cosam3_tcp_receive_ex(int fd, void *buf, size_t bufSize,
                              int allowPartial) {
  char *c = (char *)buf;
  ssize_t total = 0;
  //
  if (fd < 0 || (buf == NULL && bufSize > 0))
    return -1;
  if (bufSize == 0)
    return 0;
  if (co_require() < 0)
    return -1;
  //
  while (bufSize > 0) {
    int ready = wait_io(fd, POLLIN, timeout_get_rcv(fd));
    //
    if (ready <= 0)
      return (total > 0 ? -total : -1);
    //
    int rd = co_recv(fd, c, bufSize, 0);
    //
    if (rd < 0) {
      errno = -rd;
      return (total > 0 ? -total : -1);
    }
    if (rd == 0)
      return total; // connection closed
    c += rd;
    total += rd;
    bufSize -= (size_t)rd;
    if (allowPartial)
      break;
  }
  //
  return total;
}

ssize_t cosam3_tcp_receive(int fd, void *buf, size_t bufSize) {
  return cosam3_tcp_receive_ex(fd, buf, bufSize, 0);
}

////////////////////////////////////////////////////////////////////////////////
__attribute__((format(printf, 2, 3))) int cosam3_tcp_printf(int fd,
                                                            const char *fmt,
                                                            ...) {
  int res;
  char buf[1024], *p = buf;
  int size = sizeof(buf) - 1;
  //
  for (;;) {
    va_list ap;
    char *np;
    int n;
    //
    va_start(ap, fmt);
    n = vsnprintf(p, (size_t)size, fmt, ap);
    va_end(ap);
    //
    if (n > -1 && n < size)
      break;
    if (n > -1)
      size = n + 1;
    else
      size *= 2;
    if (p == buf) {
      if ((p = malloc((size_t)size + 4)) == NULL)
        return -1;
    } else {
      if ((np = realloc(p, (size_t)size + 4)) == NULL) {
        free(p);
        return -1;
      }
      p = np;
    }
  }
  //
  if (cosam3_debug)
    fprintf(stderr, "SENDING: %s", p);
  res = cosam3_tcp_send(fd, p, strlen(p));
  if (p != buf)
    free(p);
  return res;
}

int cosam3_tcp_receive_str(int fd, char *dest, size_t maxSize) {
  size_t used = 0;
  //
  if (fd < 0 || dest == NULL || maxSize < 2)
    return -1;
  if (co_require() < 0)
    return -1;
  //
  dest[0] = 0;
  while (used + 1 < maxSize) {
    size_t room = maxSize - 1 - used;
    char *nl;
    //
    if (wait_io(fd, POLLIN, timeout_get_rcv(fd)) <= 0)
      return -1;
    //
    int rd = co_recv(fd, dest + used, room, MSG_PEEK);
    //
    if (rd < 0) {
      errno = -rd;
      return -1;
    }
    if (rd == 0) {
      // EOF before a complete line
      errno = ECONNRESET;
      return -1;
    }
    //
    nl = memchr(dest + used, '\n', (size_t)rd);
    if (nl != NULL) {
      size_t need = (size_t)(nl - (dest + used)) + 1;
      //
      if (cosam3_tcp_receive(fd, dest + used, need) != (ssize_t)need) {
        if (errno == 0)
          errno = ECONNRESET;
        return -1;
      }
      dest[used + need - 1] = 0; // remove '\n'
      return 0;
    }
    //
    // no newline in the available data: consume it and continue
    if (cosam3_tcp_receive(fd, dest + used, (size_t)rd) != (ssize_t)rd) {
      if (errno == 0)
        errno = ECONNRESET;
      return -1;
    }
    used += (size_t)rd;
    dest[used] = 0;
  }
  //
  // the string is too big
  errno = EMSGSIZE;
  return -1;
}

////////////////////////////////////////////////////////////////////////////////
int cosam3_udp_send_to_ip(uint32_t ip, int port, const void *buf,
                          size_t bufSize) {
  struct sockaddr_in addr;
  struct iovec iov;
  struct msghdr msg;
  int fd, res;
  //
  if (buf == NULL || bufSize < 1)
    return -1;
  if (port < 1 || port > 65535)
    port = 7655;
  if (co_require() < 0)
    return -1;
  //
  if ((fd = co_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) < 0) {
    errno = -fd;
    if (cosam3_debug)
      fprintf(stderr, "ERROR: can't create socket\n");
    return -1;
  }
  //
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = ip;
  //
  memset(&iov, 0, sizeof(iov));
  iov.iov_base = (void *)buf;
  iov.iov_len = bufSize;
  //
  memset(&msg, 0, sizeof(msg));
  msg.msg_name = &addr;
  msg.msg_namelen = sizeof(addr);
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  //
  res = co_sendmsg(fd, &msg, 0);
  //
  if (res < 0) {
    errno = -res;
    if (cosam3_debug) {
      int err = errno;
      fprintf(stderr, "UDP ERROR (%d): %s\n", err, strerror(err));
    }
    res = -1;
  } else {
    if (cosam3_debug)
      fprintf(stderr, "UDP: %d bytes sent\n", res);
    res = 0;
  }
  //
  close_fd(fd);
  //
  return res;
}

int cosam3_udp_send_to(const char *hostname, int port, const void *buf,
                       size_t bufSize, uint32_t *ip) {
  struct hostent *host = NULL;
  //
  if (buf == NULL || bufSize < 1)
    return -1;
  if (hostname == NULL || !hostname[0])
    hostname = "localhost";
  if (port < 1 || port > 65535)
    port = 7655;
  //
  host = gethostbyname(hostname);
  if (host == NULL || host->h_name == NULL || !host->h_name[0]) {
    if (cosam3_debug)
      fprintf(stderr, "ERROR: can't resolve '%s'\n", hostname);
    return -1;
  }
  //
  if (ip != NULL)
    *ip = ((struct in_addr *)host->h_addr)->s_addr;
  return cosam3_udp_send_to_ip(((struct in_addr *)host->h_addr)->s_addr, port,
                               buf, bufSize);
}
