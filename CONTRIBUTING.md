# Contributing to NetGuard

Thank you for your interest in contributing to NetGuard.

## Development Workflow

- `main` contains verified releases only.
- `dev` is the integration branch.
- Create feature branches from `dev` using `feature/*`, `fix/*`, `refactor/*`, `test/*`, or `docs/*`.
- Use Conventional Commits in English (e.g., `feat(policy): add route intersection`, `fix(vpn): invalidate reused utun epoch`).

## Code Quality Standards

- Write clean, idiomatic Swift 6 using Structured Concurrency and Actors for shared mutable state.
- Never hardcode secrets, credentials, or personal signing identities.
- All security-critical changes (Policy Engine, Route Engine, Proxy Engine, System Extension) require unit and security test coverage.
- Keep English (`Documentation/en/`) and Russian (`Documentation/ru/`) documentation synchronized.

## Running Tests

```bash
./scripts/test.sh
```
