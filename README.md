# cosam3

`cosam3` is a coroutine-based fork/port of
[libsam3](https://github.com/i2p/libsam3), a C client library for the
[SAM v3 API](https://geti2p.net/en/docs/api/samv3).

The SAM protocol layer follows the original library closely. The socket I/O
layer is rewritten on top of [`co`](https://github.com/ShadowCHuyna/co), a
small header-only library that provides coroutines and asynchronous I/O through
`io_uring`.

This is not the upstream `libsam3` repository and it is not a drop-in
replacement. The public API uses the `cosam3_` prefix, and blocking I/O
functions must be called from a coroutine.

## Status

- Linux only.
- Requires a kernel with `io_uring` support (5.19 or newer).
- The scheduler is single-threaded; one scheduler should not be shared between
  threads.
- Windows and macOS are not supported yet.

The upstream library is maintained by the I2P project:
[I2P GitLab](https://i2pgit.org/i2p-hackers/libsam3) /
[GitHub mirror](https://github.com/i2p/libsam3).

## The `co` dependency

`co` is included as a git submodule in `vendors/co`. It is a header-only
"stb-style" library: `co.h` contains declarations by default, and the
implementation is compiled only in the translation unit that defines
`CO_IMPLEMENTATION`. There is no separate `libco` to link.

**`cosam3` itself does not provide `CO_IMPLEMENTATION`.** The library only
includes `co.h` for its declarations. The final application must enable the
implementation exactly once, in one `.c` file:

```c
#define CO_IMPLEMENTATION
#include "co.h"
#include "cosam3.h"

static void app(void *arg) {
    (void)arg;
    /* Create a session and do SAM work here, inside a coroutine. */
}

int main(void) {
    co_sched_t sched;

    co_sched_init(&sched);
    co_sched_spawn(&sched, app, NULL);

    co_sched_run(&sched);
    co_sched_free(&sched);
    return 0;
}
```

Defining `CO_IMPLEMENTATION` in more than one translation unit produces
duplicate symbols. Defining it nowhere produces undefined references at link
time.

A plain clone without submodules has an empty `vendors/co` directory. Fetch it
first:

```sh
git submodule update --init --recursive
```

Your build needs both `include/` and `vendors/co/` on the include path, plus
`-D_GNU_SOURCE` (the included Makefile already does this). `libcosam3.a`
contains the `cosam3` objects only; the `co` implementation remains part of the
final executable.

## Requirements

- Linux with `io_uring` support.
- A C23 compiler. The build currently uses `gcc` by default.
- GNU Make.
- `check` and `pkg-config` for the test suite.
- A running SAM bridge for real I2P traffic. The tests use
  `127.0.0.1:7656` by default and are skipped when no bridge is reachable.
- Optional: `valgrind` and `heaptrack` for the leak checks.
- Optional: `i2pd` for integration tests against a real SAM bridge.

## Building

```sh
git clone --recurse-submodules <repository>
cd cosam3

make          # build the library and run the tests
make lib      # build only the static library
make test     # build and run the tests
```

The static library is written to `build/lib/linux/libcosam3.a`.

To run the integration tests against a SAM bridge on a non-default endpoint:

```sh
COSAM3_SAM_HOST=127.0.0.1 COSAM3_SAM_PORT=7656 make test
```

If no SAM bridge is available, those tests are skipped and the local transport
and protocol tests still run.

## Using the library

All `cosam3_*` functions that perform network I/O must run inside a coroutine
attached to a `co_sched_t`. The scheduler itself must be started with
`co_sched_run()` from the main context or from another coroutine.

Important rules:

- Create and run a scheduler once per application or thread.
- Do not call `cosam3` socket I/O from `main()` directly.

A typical application creates a session inside a coroutine, spawns additional
coroutines for accepted connections, and closes the session when it is done.
See [`examples/echo_server.c`](examples/echo_server.c) and
[`examples/echo_client.c`](examples/echo_client.c).

The SAM bridge address defaults to `127.0.0.1:7656`. Passing `NULL` as the
hostname and `0` as the port to `cosam3_create_session()` selects that default.

## Implemented API

The library includes:

- SAM v3 handshake and session creation for `STREAM`, `RAW`, and `DGRAM`
  sessions;
- transient and persistent destinations, key generation, and name lookup;
- stream connect, accept, and `STREAM FORWARD`;
- datagram send/receive and UDP helpers;
- SAM reply parsing and field-list helpers;
- per-descriptor send/receive timeouts.

The protocol layer is intentionally kept close to upstream `libsam3`; the
transport functions in `src/cosam3_transport.c` translate `co` errors into the
`-1`/`errno` convention expected by the protocol code.

## Examples

```sh
make example E=echo_server
make example E=echo_client ARGS="<destination public key>"
```

Run `make example` without `E` to list the available examples.

## Tests and leak checks

```sh
make test
make leak-check
make leak-check-heaptrack
```

`make leak-check` runs a standalone allocation harness followed by the
`transport` and `protocol` Check suites under Valgrind, including file
descriptor tracking. `make leak-check-heaptrack` records the standalone harness
with heaptrack and fails if the reported leak total is not zero.

## Known limitations

- Hostname resolution in `cosam3_tcp_connect()` and `cosam3_udp_send_to()` is
  still blocking (`gethostbyname`); moving it to a worker thread is future work.
- There is no separate timeout for `connect` or the SAM handshake. Timeouts
  apply to already-created session and connection descriptors through
  `cosam3_tcp_set_timeout_send()` and `cosam3_tcp_set_timeout_receive()`.

## License

`cosam3` retains the MIT license from `libsam3`; see the copyright headers in
`src/` and `include/`. The vendored `co` library is also MIT-licensed; see
[`vendors/co/LICENSE`](vendors/co/LICENSE).
