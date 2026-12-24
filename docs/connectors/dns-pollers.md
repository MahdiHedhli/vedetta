# Pi-hole And AdGuard Home Pollers

Pi-hole and AdGuard Home are optional event sources. Core and a native Vedetta sensor
remain the complete default deployment. Configure a poller in `.env`, then recreate the
backend with `docker compose up -d --force-recreate backend`; a blank URL leaves that
poller disabled.

## Pi-hole

```dotenv
VEDETTA_PIHOLE_URL=http://pi.hole
VEDETTA_PIHOLE_TOKEN=replace-with-dedicated-application-password
VEDETTA_PIHOLE_INTERVAL=60s
```

For Pi-hole v6, `VEDETTA_PIHOLE_TOKEN` is a dedicated application password
(recommended) or the regular Pi-hole password. Core exchanges the credential with
the documented `POST /api/auth`, caches the returned session ID, and sends that ID in
`X-FTL-SID` to `/api/queries`. It re-authenticates once after an expired-session `401`.
Core deletes the session during a clean shutdown so it does not consume one of Pi-hole's
bounded session slots until idle expiry.
If Pi-hole has no password, leave the token blank. Pi-hole documents both the
[session flow](https://docs.pi-hole.net/api/auth/) and its locally versioned API at
`http://pi.hole/api/docs`.

Legacy Pi-hole v5 remains compatible. Either use the host URL and allow Core's one-time
v6-not-found fallback, or set the explicit endpoint:

```dotenv
VEDETTA_PIHOLE_URL=http://pi.hole/admin/api.php
VEDETTA_PIHOLE_TOKEN=replace-with-v5-api-token
```

The v6 request is time-bounded and uses Pi-hole's snapshot cursor plus server-side
`start` offset in 1,000-row pages, up to a bounded 10,000 rows per poll. Each JSON
response is also byte- and row-bounded before it is decoded. If a window exceeds 10,000
rows, Core marks collection unhealthy and keeps the prior replay watermark instead of
silently accepting a partial snapshot; reduce the interval for networks that can exceed
that rate. Legacy v5 responses remain capped at 10,000 rows because that endpoint has no
cursor.

Vedetta treats Pi-hole status codes `1`, `4`-`11`, `15`, `16`, and `18` as blocked;
other current statuses are allowed, pending, cached, or unknown. These meanings follow
Pi-hole's [query database status table](https://docs.pi-hole.net/database/query-database/#supported-status-types).
Pi-hole v6's stable query ID is retained in event metadata and event identity, so a
replayed API window does not inflate findings.

Pi-hole recommends HTTPS for API credentials. Vedetta verifies HTTPS certificates and
does not provide a Pi-hole TLS-skip switch. If you deliberately use HTTP on a trusted
LAN, the application password and session traffic are plaintext on that segment.

## AdGuard Home

```dotenv
VEDETTA_ADGUARD_URL=http://adguard-home:3000
VEDETTA_ADGUARD_USER=vedetta-readonly
VEDETTA_ADGUARD_PASS=replace-me
VEDETTA_ADGUARD_INTERVAL=60s
```

Core reads `/control/querylog` using HTTP Basic authentication when either credential
field is set. The adapter follows AdGuard's `older_than` cursor in 100-row pages, up to a
bounded 1,000 rows per poll. It overlaps its timestamp watermark and uses deterministic
IDs to make replay safe. When more than 1,000 new rows are pending, Core preserves the
prior watermark and resumes from the `older_than` cursor on later polls until the burst
is drained; older retained history therefore does not make an otherwise healthy source
look failed. On first connection, Core intentionally establishes its watermark from the
newest bounded prefix instead of delaying live protection while replaying the appliance's
entire pre-Vedetta history. A missing or non-advancing cursor is still a visible collection
error, and every page is byte-bounded and rejected if the server returns more rows than
requested.

A row that cannot be read, or has no time, client, or name, is skipped, reported in the
activity log, and counted for the source as rejected with the reason `malformed_record`;
the other rows on its page are still collected. If ten or more rows, and more than half of
the new ones, are refused, the source is marked unhealthy while collection goes on. If a
batch has rows newer than the watermark and no usable row, the source is marked unhealthy
and the watermark stays where it was. The same applies when no time in a batch can be
read, because those rows may be new.

### Answers

`dns_answers` holds up to 32 answer values as AdGuard Home reports them.
`dns_answer_records` holds the type, TTL, and printable text (at most 255 bytes) of up to
16 of them, in the same shape as the sensor's records. TXT records appear there as
`length=N` only; `dns_answers` still holds their text. `dns_answers_truncated` is set when anything was left out or cut. HTTPS
and SVCB data uses AdGuard Home's text form, which quotes parameter values
(`1 . alpn="h2,h3"`); the sensor writes them without quotes.

### Restarts

The watermark and cursors are kept in memory. After a Core restart:

- The first poll collects the newest 1,000 rows, and current collection continues from
  there.
- Each poll then also re-reads one older batch of up to 1,000 rows, for up to 10 batches,
  until it reaches the oldest AdGuard event Core has stored or the end of the retained log.
  Rows already stored are recognised by ID and not added again.
- Older rows are processed after the newest ones. Their events keep their own time.
- If the limit is reached and the last batch read still held unseen rows, the activity log
  reports a coverage gap. With the defaults, that means more than about 11,000 queries were logged
  while Core was stopped.

If AdGuard Home's own log is emptied and its clock comes back earlier than the last
collected query, Core reports this and starts again from the newest rows.

Known limits:

- AdGuard Home's cursor is a timestamp, so rows that share the exact nanosecond of the
  last row on a page are not returned on the next page.
- Rows dated more than one hour ahead of Core are collected but never move the watermark.
  An appliance whose clock is that far ahead is read from its newest 1,000 rows on every
  poll, and more than 1,000 queries between two polls leave a gap.
- If the appliance's clock steps back while its log is kept, new rows are dated before the
  watermark and are not collected until the clock passes it again, or until the newest
  1,000 rows all date from after the step.

### Tested Versions

"Synthetic" means that the response shape was read from the AdGuard Home source at that
tag and reproduced with invented rows. No version has been tested against a running
AdGuard Home yet.

| AdGuard Home | Query-log response | How it was tested |
| --- | --- | --- |
| 0.107.80 | Baseline, includes the deprecated `rule` and `filterId` | Synthetic |
| 1.0.1, 1.0.2, 1.0.3 | Same, without `rule` and `filterId`; use `rules` | Synthetic; the query-log source is identical in all three |
| Other 0.107.x | The source at 0.107.0 and 0.107.40 returns the fields that Core reads in the same form | Source reading only |

All of these tags accept HTTP Basic authentication for the query log. The
`response_status` parameter that Core sends is no longer documented in 1.0, but the
1.0.1 to 1.0.3 source still accepts it. Event IDs do not depend on `rule`, `filterId`, or
the client's display name, so upgrading AdGuard Home from 0.107 or renaming a device does
not store retained rows twice.

Core releases before this one did include them. Rows they stored are still recognised after
upgrading Core, AdGuard Home, or both at once. The exception is a client renamed between
the old Core's last poll and the new Core's first one: its retained rows are stored a second
time.

To test against your own installation, run this from `backend/`. It only reads the query
log and prints counts, not rows, addresses, or credentials:

```bash
read -rs VEDETTA_ADGUARD_LIVE_PASS && export VEDETTA_ADGUARD_LIVE_PASS
VEDETTA_ADGUARD_LIVE_URL=http://adguard-home:3000 \
VEDETTA_ADGUARD_LIVE_USER=vedetta-readonly \
  go test ./internal/dnspoller -run TestAdGuardLive -count=1 -v
```

## Verify Collection

After recreating the backend, inspect its logs for `Pi-hole poller registered` or
`AdGuard Home poller registered`, then check the dashboard's collection-health state.
Authentication, malformed JSON, and transport failures mark the source unhealthy; an
empty but valid upstream query array is a healthy zero-event poll.

Keep `.env` private. Never place DNS credentials directly in `docker-compose.yml` or a
tracked file.
