# Leak checks

`leak_check` is a standalone harness that does not use Check.  It exercises the
allocation-heavy parts of the library:

- SAM reply parsing and field-list ownership;
- base32, channel names and key-length helpers;
- TCP send/receive/printf/timeouts/disconnect;
- UDP send and datagram send/receive (including error replies);
- mock-SAM session create, name lookup, key generation, stream
  connect/accept/forward.

All library I/O runs inside coroutines; the harness closes every library fd.

## Valgrind

```sh
make leak-check
```

This runs `leak_check`, then the existing `transport` and `protocol` Check
suites under Valgrind, with `CK_FORK=no` to keep the report readable.  A leak in
the tested paths makes the target fail.  Valgrind also tracks file descriptors;
only the inherited standard descriptors remain at exit.

`--undef-value-errors=no` is intentional: `co.h` switches stacks and uses
`io_uring`, which produces false uninitialised-value reports under Valgrind.
Leak detection and definite/indirect leak checks are still enabled.

## heaptrack

```sh
make leak-check-heaptrack
```

This records with `heaptrack --record-only`, prints the leak report through
`heaptrack_print`, and fails if the total leaked size is not `0B`.

`heaptrack.supp` suppresses glibc resolver allocations from `gethostbyname()`;
they are process-global libc state, not cosam3 leaks.  Valgrind frees that state
via glibc's exit hooks, which is why it does not show those blocks.

To inspect the recorded file with the GUI:

```sh
heaptrack --analyze build/tests/leaks/heaptrack/leak_check.<pid>.zst
```
