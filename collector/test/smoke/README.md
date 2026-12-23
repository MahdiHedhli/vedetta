# Collector container smoke test

`run_tests.lua` and `test_parser.py` check the Lua transform and the parser regex
without Fluent Bit. This test builds the collector image, runs it with the shipped
configuration, sends the synthetic corpus from `specs/001-unifi-log-ingestion/corpus`
over UDP 5140, and checks what a stub Core receives. The docstring in `smoke_test.py`
lists the phases and what counts as a failure.

It needs Linux, Docker, and Python 3.9 or later. A run takes three to five minutes,
most of it spent waiting for a rollup window and for retry back-off.

```sh
python3 collector/test/smoke/smoke_test.py
```

CI runs it on pull requests that touch `collector/` or the corpus, and on `main`.

## Updating the Fluent Bit image

Compare the new version with the pinned one before changing `collector/Dockerfile`:

```sh
python3 collector/test/smoke/smoke_test.py --base-image fluent/fluent-bit:X.Y
```

Known difference, checked with 3.0.7 and 5.2.2: the `http` output in 5.2 no longer
retries a chunk that Core answers with a 4xx status other than 408 or 429. It logs
`chunk will not be retried` and drops it. In 3.0 every rejected chunk is retried up to
`Retry_Limit` times, so events survive a short period in which Core does not accept the
ingest token. The `retry-401` phase covers this and fails on 5.2, which has no setting
to restore the old behaviour. Moving to 5.2 therefore needs a decision on that change
first. The other phases pass on both versions.
