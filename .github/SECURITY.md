# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's **Report a vulnerability**
button (Security tab → "Report a vulnerability", private vulnerability
reporting). You must be logged in to submit a report; GitHub lets you join
the temporary private fork associated with your report.

Please **do not open public issues or pull requests** for security problems,
and do not publish details before a fix is released.

Include what you found, the version and platform you tested, the steps to
reproduce it, and its impact. A proof of concept is welcome; do not include
data that does not belong to you.

## Supported versions

| Version | Security fixes |
|:--|:--|
| 0.3.x | yes |
| older | no — upgrade to 0.3.x |

## What to expect

- **Acknowledgement target: within 7 days** of your report. This is a
  courtesy best effort by a small project; there is no bug bounty.
- **Coordinated disclosure**: we agree on a publication date with you and
  credit you in the release notes unless you prefer otherwise. The fix lands
  in the next patch release of the supported line, together with a
  description in the release notes and, for the web app, a new published
  sha256 of `filejaunt.html`.
- **No fix planned**: if a report describes a documented non-guarantee (see
  `docs/SECURITY.md`, "Not guaranteed"), we will say so and close the report
  with the reasoning.

## Verifying releases

Release artifacts come with sha256 sidecars (`filejaunt.html.sha256`,
`fj.js.sha256`; check with `sha256sum -c`). Minisign-signed releases are
planned; until then, compare the sha256 you compute with the value published
alongside the release.
