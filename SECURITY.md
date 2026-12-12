# Security policy

This is reference code for "Sign in with Tokenbar", meant to be copied. A flaw here can be copied too, so reports are very welcome.

## Report a vulnerability privately

Please do not open a public issue. Use GitHub's private vulnerability reporting instead: the **Security** tab of this repository, then **Report a vulnerability** ([direct link](https://github.com/bluet/tokenbar-sso-demo/security/advisories/new)).

A useful report includes:

- the commit you tested
- a reproduction: a request and response, or a failing test
- the impact you see (session forgery, CSRF, rate-limit bypass, leaked secrets, ...)

We aim to acknowledge reports within a few business days, and we will agree on a disclosure date with you once a fix is ready.

## Scope

- In scope: this repository's code, Dockerfile, CI and documentation.
- Out of scope: Tokenbar itself (`tokenbar.me`, `POST /verify`, OTK minting). If you are unsure where an issue belongs, report it here and we will route it.

Only the latest commit on `main` is supported.
