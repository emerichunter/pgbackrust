---
name: Bug report
about: A backup succeeds but cannot be restored, or any other compatibility break
title: "[bug] "
labels: bug
assignees: ''
---

<!--
The defects that matter most in this project are the ones where a backup succeeds and then cannot
be restored, or the ones the reference binary's `verify` accepts without complaint. Please fill in
as much of this as you can — the restore half is the part that most reports skip and we most need.
-->

## Versions

- Reference pgBackRest (`pgbackrest --version`): <!-- e.g. pgBackRest 2.60.0dev -->
- PgBackRust (`pgbackrust --version`): <!-- e.g. pgbackrust 0.1.0 -->
- PostgreSQL version: <!-- e.g. 16.4 -->

## Command that reproduces it

<!-- The exact command line, and the repository/stanza configuration. -->

## Background vs intelligence vs result

<!-- What you expected, what you observed. -->

## The backup

<!-- Command, output, exit code. -->

## The restore

<!-- Command, output, exit code. A backup that can't be restored is the report we want most. -->

## Does the reference binary's `verify` accept the result?

<!-- Run `pgbackrest ... verify` on the result. Yes / no, with the output. The worst defects are
the ones `verify` accepts. -->
