# Security

## Reporting a vulnerability

Report it privately through the repository's Security tab ▸ [Report a vulnerability](https://github.com/ReesBomgardner/Portus-File-Transfer/security/advisories/new).
Don't open a public issue. Include what you did, what happened, and the version (`CHANGELOG.md`, or the
package's file name).

This is maintained by one person in their own time. You'll get an answer within 7 days. A fix
or a published known issue follows within 90 days, and sooner if it is being exploited.

## Supported versions

Only the latest release.

## What the project defends against

[`docs/threat-model.md`](docs/threat-model.md) lists the threats, what answers each, and the
risks it accepts. A report that one of the listed defences doesn't hold is exactly what this is
for.

## Verifying a release

Each release lists the SHA-256 of every file in `SHA256SUMS`. Compare a download with its line:
`shasum -a 256 FILE` on a Mac, `Get-FileHash FILE` in PowerShell.
