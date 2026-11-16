# strfry testing docs

Tests should be run from the *root* of the project.

## Tests for event writing, including replacements, deletions, etc:

    perl test/writeTest.pl

Note that this script relies on [`nostril`](https://github.com/jb55/nostril) being installed in your path.

## Fuzz tests

Note that these tests need a well populated DB. For best coverage, use the [wellordered 500k](https://wiki.wellorder.net/wiki/nostr-datasets/) data-set:

    zstdcat ../nostr-dumps/nostr-wellorder-early-500k-v1.jsonl.zst | ./strfry import

If successful, these tests will run forever, so you can run them overnight to see if any errors occur.

The tests are deterministic, but you can change the seed by setting the `SEED` env variable.

These commands test the query engine, with and without `limit`:

    perl test/filterFuzzTest.pl scan-limit
    perl test/filterFuzzTest.pl scan

These commands test the monitor engine:

    perl test/filterFuzzTest.pl monitor

## RAM ephemeral store tests

The relay keeps kinds 20000-29999 in a bounded process-local store instead of
LMDB. The store uses resident ID/created-at/kind indexes, acceptance-sequence
expiry/eviction, and pinned query snapshots with a short-lived handoff journal.
Restart intentionally clears RAM. Offline import/sync keeps legacy LMDB behavior;
relay negentropy/export/scan remains LMDB-only.

Run the deterministic unit tests and independent-model fuzzer:

    make test-ephemeral-store test-ephemeral-fuzz
    RAM_FUZZ_OPS=1000000 RAM_FUZZ_SEED=1 build/ephemeral_store_fuzz

Run the isolated WebSocket integration suite (fresh temporary LMDB and loopback
ports, no production relay/database/config is used):

    python -B test/ram_ws_suite.py --binary ./strfry --seed 20001

The suite covers LMDB+RAM union semantics, COUNT, duplicate handling, TTL,
acceptance-order eviction, NIP-09, pinned snapshots, REQ/EOSE races, restart,
and offline export verification. Use another `--seed` for additional schedules.
`--skip <method>` is available for explicitly timing-sensitive sanitizer runs;
do not skip tests in the normal release gate.

For sanitizer builds, use separate source directories so normal and instrumented
objects cannot mix. ASAN/UBSAN may need the upstream uWebSockets alignment
suppression and the pre-existing import/library leaks disabled. TSAN may need
`setarch -R`; suppress only the named pre-existing ThreadPool initialization
races and inspect all remaining reports. A timing-sensitive same-batch test may
be skipped only when sanitizer scheduling prevents coalescing; it must pass in
the normal build.
