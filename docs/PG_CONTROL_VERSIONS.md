# pg_control version support

`pg_control` is the 8192-byte file at `$PGDATA/global/pg_control`. PostgreSQL writes it; we read
it. Its field offsets differ between PostgreSQL majors, so support is a table plus a fixture per
major — never a guess.

## Current state

| PostgreSQL | Layout row | Real control file | Status |
|---|---|---|---|
| 16 | present | `tests/fixtures/pg16.pg_control` | **verified** |
| 13, 14, 15 | present | none | transcribed, unverified |
| 17, 18, 19 | present | none | transcribed, unverified |
| 9.6 – 12 | absent | none | unsupported, errors by design |

"Transcribed" means the offsets were read out of `src/postgres/interface/version.vendor.h` and not
checked against a single byte of that version's own control file. That is not support.

## The rule

A PostgreSQL major is supported when, and only when:

1. `tests/fixtures/pg<major>.pg_control` exists, copied from a cluster of that exact major;
2. `CONTROL_LAYOUTS` in `crates/crate-postgres/src/control.rs` carries its row;
3. `VERIFIED_MAJORS` in `crates/crate-postgres/tests/control_fixtures.rs` lists it;
4. `pg16_fixture_parses_to_the_values_pg_controldata_reported` has a sibling asserting that
   fixture's recorded values.

Anything less is an error at runtime, not a best effort. The parser already refuses an unknown
control/catalog version pair with upstream's wording.

## The future change: the certification sweep

Upstream supports 9.6 through 19 (`PG_VERSION_96` … `PG_VERSION_MAX` in
`src/postgres/version.auto.h`). Once **PostgreSQL 16 is certified working end to end** — meaning a
backup this code writes is restored and verified by the reference binary, the Phase D/T1 milestone —
sweep every supported major in one pass.

Sweep procedure, per major `N`:

```bash
apt-get install -y postgresql-$N                    # PGDG repository
/usr/lib/postgresql/$N/bin/initdb -D /tmp/pgc-$N    # scratch cluster, no network
/usr/lib/postgresql/$N/bin/pg_controldata -D /tmp/pgc-$N
cp /tmp/pgc-$N/global/pg_control \
   crates/crate-postgres/tests/fixtures/pg$N.pg_control
```

Then, in the same commit: add the `CONTROL_LAYOUTS` row if it is missing, add `N` to
`VERIFIED_MAJORS`, and add the value assertions for that fixture. A sweep commit that touches the
layout table without a fixture is exactly what `fixtures_and_claims_agree` fails on.

Budget: one fixture is 8 KB; twelve majors is ~96 KB of committed test data. The scratch clusters
are disposable and live in `/tmp` — no service is enabled, no port is used.

## Staying current

PostgreSQL releases a major each year. The daily upstream sync already watches
`src/postgres/version.auto.h`; a change to `PG_VERSION_MAX` or to `PG_CONTROL_VERSION` is the
signal. Add the new major's fixture within 30 days of upstream adding support, using the same
procedure. Until then the new major errors clearly rather than misreading.

## Why read the file instead of running `pg_controldata`

- It must work with the server stopped: restore needs the system identifier, WAL segment size and
  page size before a postmaster exists, and `pg_controldata` is not installed on repository-only
  hosts.
- Its text output is not a contract — it is localized and has changed across majors.
- The file carries a CRC32C; upstream validates it, so a wrong layout fails loudly instead of
  yielding a backup with the wrong `wal_segment_size`.

## When a row turns out wrong

The failure looks like a CRC mismatch mentioning the calculated and expected checksums. That means
the offsets for that major are wrong. Fix the offsets against that version's `pg_control.h` and
regenerate the fixture — never relax the CRC check and never widen a test's tolerance to make a
round pass.
