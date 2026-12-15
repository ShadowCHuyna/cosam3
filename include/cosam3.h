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
 * cosam3 - coroutine-based port of libsam3.
 *
 * All I/O functions are blocking from the caller's point of view, but must
 * be called from a coroutine that runs on a co_sched_t (see co.h).  The
 * scheduler must be run with co_sched_run() from another coroutine or the
 * main context.  This library does not provide a CO_IMPLEMENTATION; the
 * application (or the test/example) must include co.h with
 * CO_IMPLEMENTATION exactly once.
 */

#ifndef COSAM3_H
#define COSAM3_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

////////////////////////////////////////////////////////////////////////////////
extern int cosam3_debug;

////////////////////////////////////////////////////////////////////////////////
#define COSAM3_HOST_DEFAULT (NULL)
#define COSAM3_PORT_DEFAULT (0)

#define COSAM3_DESTINATION_TRANSIENT (NULL)

#define COSAM3_PUBKEY_SIZE (516)
#define COSAM3_CERT_SIZE (3580)
#define COSAM3_PRIVKEY_MIN_SIZE (256)
#define COSAM3_PRIVKEY_MAX_SIZE (8192)

////////////////////////////////////////////////////////////////////////////////
/* returns fd or -1 */
/* 'ip': host IP; can be NULL */
extern int cosam3_tcp_connect(const char *hostname, int port, uint32_t *ip);
extern int cosam3_tcp_connect_ip(uint32_t ip, int port);

/* <0: error; 0: ok */
extern int cosam3_tcp_disconnect(int fd);

/*
 * Timeouts are implemented with co_poll() before each send/receive.  They are
 * stored per file descriptor in a small internal table.  A timeout of 0 means
 * "no timeout" (same as the original SO_SNDTIMEO/SO_RCVTIMEO semantics).
 */
/* <0: error; 0: ok */
extern int cosam3_tcp_set_timeout_send(int fd, int timeoutms);
/* <0: error; 0: ok */
extern int cosam3_tcp_set_timeout_receive(int fd, int timeoutms);

/* <0: error; 0: ok */
/* sends the whole buffer */
extern int cosam3_tcp_send(int fd, const void *buf, size_t bufSize);

/* <0: received (-res) bytes; read error */
/* can return less that requested bytes even if `allowPartial` is 0 when
 * connection is closed */
extern ssize_t cosam3_tcp_receive_ex(int fd, void *buf, size_t bufSize,
                                     int allowPartial);

extern ssize_t cosam3_tcp_receive(int fd, void *buf, size_t bufSize);

extern int cosam3_tcp_printf(int fd, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

extern int cosam3_tcp_receive_str(int fd, char *dest, size_t maxSize);

/* pass NULL for 'localhost' and 0 for 7655 */
/* 'ip': host IP; can be NULL */
extern int cosam3_udp_send_to(const char *hostname, int port, const void *buf,
                              size_t bufSize, uint32_t *ip);
extern int cosam3_udp_send_to_ip(uint32_t ip, int port, const void *buf,
                                 size_t bufSize);

////////////////////////////////////////////////////////////////////////////////
typedef struct cosam3_field_list {
  char *name;
  char *value;
  struct cosam3_field_list *next;
} cosam3_field_list_t;

extern void cosam3_free_field_list(cosam3_field_list_t *list);
extern void cosam3_dump_field_list(const cosam3_field_list_t *list);

/* read and parse SAM reply */
/* NULL: error; else: list of fields */
/* first item is always 2-word reply, with first word in name and second in
 * value */
extern cosam3_field_list_t *cosam3_read_reply(int fd);

extern cosam3_field_list_t *cosam3_parse_reply(const char *rep);

/*
 * example:
 *   r0: 'HELLO'
 *   r1: 'REPLY'
 *   field: NULL or 'RESULT'
 *   value: NULL or 'OK'
 * returns bool
 */
extern int cosam3_is_good_reply(const cosam3_field_list_t *list, const char *r0,
                                const char *r1, const char *field,
                                const char *value);

extern const char *cosam3_find_field(const cosam3_field_list_t *list,
                                     const char *field);

////////////////////////////////////////////////////////////////////////////////
/* pass NULL for 'localhost' and 0 for 7656 */
/* returns <0 on error or socket fd on success */
extern int cosam3_handshake(const char *hostname, int port, uint32_t *ip);
extern int cosam3_handshake_ip(uint32_t ip, int port);

////////////////////////////////////////////////////////////////////////////////
typedef enum {
  COSAM3_SESSION_RAW,
  COSAM3_SESSION_DGRAM,
  COSAM3_SESSION_STREAM
} cosam3_session_type_t;

typedef enum {
  COSAM3_SIG_DSA_SHA1,
  COSAM3_SIG_ECDSA_SHA256_P256,
  COSAM3_SIG_ECDSA_SHA384_P384,
  COSAM3_SIG_ECDSA_SHA512_P521,
  COSAM3_SIG_EDDSA_SHA512_ED25519
} cosam3_sig_type_t;

typedef struct cosam3_connection cosam3_connection_t;

typedef struct cosam3_session {
  cosam3_session_type_t type;
  cosam3_sig_type_t sig_type;
  int fd;
  char privkey[COSAM3_PRIVKEY_MAX_SIZE + 1]; // destination private key (asciiz)
  char pubkey[COSAM3_PUBKEY_SIZE + COSAM3_CERT_SIZE +
              1];   // destination public key (asciiz)
  char channel[66]; // name of this sam session (asciiz)
  char destkey[COSAM3_PUBKEY_SIZE + COSAM3_CERT_SIZE +
               1]; // for DGRAM sessions (asciiz)
  char error[256]; // error message (asciiz)
  uint32_t ip;
  int port; // this will be changed to UDP port for DGRAM/RAW (can be 0)
  cosam3_connection_t *connlist; // list of opened connections
  int fwd_fd;
  bool silent;
} cosam3_session_t;

struct cosam3_connection {
  cosam3_session_t *ses;
  cosam3_connection_t *next;
  int fd;
  char destkey[COSAM3_PUBKEY_SIZE + COSAM3_CERT_SIZE +
               1]; // remote destination public key (asciiz)
  int destcert;
  char error[256]; // error message (asciiz)
};

////////////////////////////////////////////////////////////////////////////////
/*
 * create SAM session
 * pass NULL as hostname for 'localhost' and 0 as port for 7656
 * pass NULL as privkey to create TRANSIENT session
 * 'params' can be NULL
 * see http://www.i2p2.i2p/i2cp.html#options for common options,
 * and http://www.i2p2.i2p/streaming.html#options for STREAM options
 * if result<0: error, 'ses' fields are undefined, no need to call
 * cosam3_close_session() if result==0: ok, all 'ses' fields are filled
 */
extern int cosam3_create_session(cosam3_session_t *ses, const char *hostname,
                                 int port, const char *privkey,
                                 cosam3_session_type_t type,
                                 cosam3_sig_type_t sig_type,
                                 const char *params);

/*
 * create SAM session with SILENT=True
 */
extern int cosam3_create_silent_session(cosam3_session_t *ses,
                                        const char *hostname, int port,
                                        const char *privkey,
                                        cosam3_session_type_t type,
                                        cosam3_sig_type_t sig_type,
                                        const char *params);

/*
 * close SAM session (and all it's connections)
 * returns <0 on error, 0 on ok
 * 'ses' must be properly initialized
 */
extern int cosam3_close_session(cosam3_session_t *ses);

/*
 * check to see if a SAM session is silent and output
 * characters for use with cosam3_tcp_printf()
 */
extern const char *cosam3_check_is_silent(cosam3_session_t *ses);

/*
 * Check to make sure that the destination in use is of a valid length,
 * returns 1 if true and 0 if false.
 */
extern int cosam3_check_valid_key_length(const char *pubkey);

/*
 * open stream connection to 'destkey' endpoint
 * 'destkey' is 516-byte public key (asciiz)
 * returns NULL on error, connection on ok
 * you still have to call cosam3_close_session() on failure
 * sets ses->error on error
 */
extern cosam3_connection_t *cosam3_stream_connect(cosam3_session_t *ses,
                                                  const char *destkey);

/*
 * accepts stream connection and sets 'destkey'
 * 'destkey' is 516-byte public key
 * returns NULL on error, connection on ok
 * you still have to call cosam3_close_session() on failure
 * sets ses->error on error
 * note that there is no timeouts for now, but you can use
 * cosam3_tcp_set_timeout_*()
 */
extern cosam3_connection_t *cosam3_stream_accept(cosam3_session_t *ses);

/*
 * sets up forwarding stream connection
 * an empty hostname sends no HOST and lets the bridge use its default; a NULL
 * hostname, or one with a space, control character, quote or backslash, is an
 * error (blanks at the end are left out; outer quotes are allowed)
 * returns <0 on error, 0 on ok
 * you still have to call cosam3_close_session() on failure
 * sets ses->error on error
 * note that there is no timeouts for now, but you can use
 * cosam3_tcp_set_timeout_*()
 */
extern int cosam3_stream_forward(cosam3_session_t *ses, const char *hostname,
                                 int port);

/*
 * close SAM connection
 * returns <0 on error, 0 on ok
 * 'conn' must be properly initialized
 * 'conn' is invalid after call
 */
extern int cosam3_close_connection(cosam3_connection_t *conn);

////////////////////////////////////////////////////////////////////////////////
/*
 * generate new keypair
 * fills 'privkey' and 'pubkey' only
 * you should not call cosam3_close_session() on 'ses'
 * will not set 'error' field
 * returns <0 on error, 0 on ok
 */
extern int cosam3_generate_keys(cosam3_session_t *ses, const char *hostname,
                                int port, int sig_type);

/*
 * do name lookup (something like gethostbyname())
 * fills 'destkey' only
 * you should not call cosam3_close_session() on 'ses'
 * will set 'error' field
 * returns <0 on error, 0 on ok
 */
extern int cosam3_name_lookup(cosam3_session_t *ses, const char *hostname,
                              int port, const char *name);

////////////////////////////////////////////////////////////////////////////////
/*
 * sends datagram to 'destkey' endpoint
 * 'destkey' is 516-byte public key
 * returns <0 on error, 0 on ok
 * you still have to call cosam3_close_session() on failure
 * sets ses->error on error
 * don't send datagrams bigger than 31KB!
 */
extern int cosam3_datagram_send(cosam3_session_t *ses, const char *destkey,
                                const void *buf, size_t bufsize);

/*
 * receives datagram and sets 'destkey' to source pubkey (if not RAW)
 * returns <0 on error (buffer too small is error too) or number of bytes
 * written to 'buf'
 * you still have to call cosam3_close_session() on failure
 * sets ses->error on error
 * will never receive datagrams bigger than 31KB (32KB for RAW)
 */
extern ssize_t cosam3_datagram_receive(cosam3_session_t *ses, void *buf,
                                       size_t bufsize);

/*
 * generate random sam channel name
 * return the size of the string
 */
extern size_t cosam3_gen_channel_name(char *dest, size_t minlen,
                                      size_t maxlen);

////////////////////////////////////////////////////////////////////////////////
/* NOT including '\0' terminator */
static inline size_t cosam3_base32_encoded_length(size_t size) {
  return (((size + 5 - 1) / 5) * 8);
}

/* output 8 bytes for every 5 input */
/* return size or <0 on error */
extern ssize_t cosam3_base32_encode(char *dest, size_t destsz,
                                    const void *srcbuf, size_t srcsize);

/* output 5 bytes for every 8 input */
/* return size or <0 on error */
extern ssize_t cosam3_base32_decode(char *dest, size_t destsz,
                                    const void *srcbuf, size_t srcsize);

#ifdef __cplusplus
}
#endif
#endif
