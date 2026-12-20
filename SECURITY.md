# Security policy

v6check accepts a name or an address from anyone and then talks to the
network, so reports about its limits are especially welcome: a way to make it
connect to an address it should refuse, to get around the rate limit, to make
one request fan out further than the documented bounds, or to learn something
about another visitor.

## Reporting

Report privately through
[GitHub security advisories](https://github.com/KrisIsNew/v6check/security/advisories/new).
Please do not open a public issue for a vulnerability.

Include what you did, what happened and what you expected. A request that
reproduces the problem is worth more than a description of it.

## What to expect

An acknowledgement within a week. A fix, or an explanation of why the
behaviour is intended, as soon as the report is understood. Credit in the
advisory unless you would rather not be named.

## Supported versions

Only the latest commit on `main`, which is what the published image is built
from. There are no maintained release branches.
