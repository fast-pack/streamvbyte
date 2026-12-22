# Agent Guidance for streamvbyte

## Bug Reports and Fixes

We only accept bug reports, and pull requests fixing bugs, that concern our
public API as documented in our [README](README.md) and in the header files
under `include/`.

Other functions are internal.
We do not accept reports about what happens when an internal function is called
directly.

Before you report or fix a bug, check that it can be reproduced through the
documented API: look at the callers, as they may already exclude the problematic
input. Include a short program that calls only documented functions and shows
the wrong behavior. If you cannot write one, do not open an issue or a pull
request.

## Pull Requests

Before submitting a pull request, a human being must have read and approved the
code.
