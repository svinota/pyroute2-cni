Mock-backed tests
=================

Purpose
-------

Test controller behavior, reconciliation workflows, and interactions with
infrastructure without requiring a running cluster or modifying host
networking. Exercise real project components where their cooperation is
the subject of the test, and replace external boundaries with mocks or
stateful fakes.

Boundaries
----------

Typical assertions cover requests sent to an API, desired/current state
comparison, retries, conflicts, cleanup, and preservation of state across
multiple reconciliation steps. Fakes should model the external behavior
relevant to the scenario, including failures, rather than merely repeat
the implementation's expected calls.

Use ``../test_unit/`` for isolated models, pure transformations, and
component-local logic. Unit tests may also use mocks; their presence alone
does not determine placement. Some pure selector/compiler and protocol
checks currently live here, so existing placement is not a strict rule.

Use ``../test_functional/`` when correctness depends on actual Kubernetes
resources, FRR behavior, packet forwarding, or installed kernel networking
state. Mock-backed tests cannot establish those integration properties.

Environment and execution
-------------------------

Tests should not require a live Kubernetes API, kubeconfig, FRR daemon, or
privileged host networking. Replace infrastructure access explicitly rather
than relying on the developer's environment. Real asyncio tasks and events
may be used; ensure they are cancelled and awaited during cleanup.
