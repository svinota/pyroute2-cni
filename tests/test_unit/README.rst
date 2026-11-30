Unit tests
==========

Purpose
-------

Test individual models, transformations, algorithms, and component-local
state transitions. Prefer small inputs and deterministic assertions that
identify which behavior failed.

Boundaries
----------

Mocks are allowed. Replacing a clock, reader, or collaborator to isolate the
component under test does not make a test belong in ``test_mock``.

Use ``../test_mock/`` when the main subject is a workflow across components
or interactions with simulated infrastructure, such as Kubernetes API
conflicts, reconciliation sequences, or subprocess failures. Use
``../test_functional/`` for verification against a real Kubernetes cluster.

Environment and execution
-------------------------

The suite generally needs no live Kubernetes API, FRR daemon, or privileged
host networking.
