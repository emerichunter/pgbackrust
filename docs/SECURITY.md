# PgBackRust — Security Policy

PgBackRust reads and writes the same artifacts as pgBackRest, including encrypted repositories.
A defect here can therefore expose a backup, corrupt a repository another binary depends on, or
turn a failed restore into a successful-looking one. Reports about confidentiality, integrity or
availability of backup data are in scope even when the trigger is a malformed remote response
rather than a local file.

## Reporting a vulnerability

Do not report security issues in a public issue, a pull request, or a discussion.

Use GitHub's private reporting on this repository:

<https://github.com/emerichunter/pgbackrust/security/advisories/new>

GitHub private reporting is the only channel. There is no security email address: a public
mailbox on a public repository attracts spam and leaks the maintainer's personal address, so
please do not send reports to any address you may find elsewhere.

Please include what you can of:

- the PgBackRust version (`pgbackrust version`) and the commit,
- the repository format and cipher type, if a repository is involved,
- the configuration, with passphrases and keys redacted,
- the steps to reproduce and the impact you believe it has,
- whether pgBackRest shows the same behaviour, if you can test it. A shared behaviour is still a
  report; we need to know whether the fix belongs here or upstream.

## What to expect

- Acknowledgement within 72 hours.
- An assessment within seven days: accepted, needs more information, or out of scope with the
  reason.
- A fix on a private branch, a coordinated disclosure date, and credit in the release notes unless
  you ask otherwise.

Upstream pgBackRest is a separate project. If the defect is in its behaviour rather than ours, we
will tell you and help you route it to <security@pgbackrest.org> — but do not wait for us to do
that if the issue is live.

## Scope

In scope:

- reading or writing a repository in a way that loses, exposes or silently corrupts data,
- accepting a wrong passphrase, a wrong key, or a truncated artifact without an error,
- a restore that reports success while producing a different database,
- parsing untrusted input: pack files, manifests, info files, XML from S3/Azure responses,
- path traversal through a repository path, manifest entry, or remote object name,
- credential or passphrase disclosure in logs, error messages or process arguments.

Out of scope:

- running with `--allow-root` or as an OS user that already has the data directory's permissions,
- a passphrase that the operator chose badly. Format 6 refuses one that does not look generated,
  but format 5 has to keep accepting what it always accepted,
- anything that requires write access to the repository beyond what the tool is granted.

## Supported versions

PgBackRust is pre-1.0 and has no released binaries yet. Fixes land on `main`; there is no
back-port branch to maintain. This section changes when the first release is tagged.
