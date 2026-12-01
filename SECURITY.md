# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub's private vulnerability reporting instead:
<https://github.com/NaviAndrei/spy/security/advisories/new>

Include the version (the `__version__` in `spy/__init__.py`), what you did, what you expected and what happened. Say
whether the problem needs local access to the laptop or can be triggered
remotely.

spy is maintained by one person in spare time. Reports are read on a best-effort
basis, with a first reply aimed at within 7 days. A confirmed problem is fixed
forward in a new patch release and recorded in `CHANGELOG.md`.

## Supported versions

| Version | Supported |
|---|---|
| 1.1.x | Yes |
| Older than 1.1.0 | No |

## Scope

spy runs from source on the owner's own Windows laptop. It is a personal
detection tool, not a security boundary. The design documents list what it does
and does not protect against in `docs/sdlc/system-design-sdd.md` (threat model)
and `docs/sdlc/high-level-risks.md` (residual risks). Reports about a known and
documented limit, such as an administrator being able to stop the agent, are
welcome but are likely to be closed as accepted risks.

## What the repository already checks

The `ci` workflow runs Bandit, gitleaks and pip-audit on every push. Secret
scanning, push protection and Dependabot alerts are enabled on GitHub.
