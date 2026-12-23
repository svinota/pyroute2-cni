Decisions log
=============

This document tracks important technical and security decisions for
``pyroute2-cni``. Keep entries concise, evidence-based, and easy to revisit.
The decisions are documented in reverse chronological order (newest first).
Decision IDs use the format ``YYYYMMDD-XX``.

How to use
----------

* Record decisions that change architecture, security posture, operations,
  observability, or compatibility.
* Use one entry per decision.
* Update status as decisions evolve.
* Do not delete historical entries; mark superseded/rejected and reference the
  newer decision ID.

Status values
-------------

* ``proposed``: under discussion, not yet adopted
* ``accepted``: approved and current
* ``superseded``: replaced by a newer accepted decision
* ``rejected``: considered and explicitly not adopted

Implementation values
---------------------

* ``planned``: not started yet
* ``in-progress``: implementation work is underway
* ``partial``: implemented in part, follow-up required
* ``implemented``: fully applied in code/manifests

Index
-----

.. list-table::
   :header-rows: 1
   :widths: 22 48 14 16

   * - ID
     - Title
     - Status
     - Implementation
   * - :ref:`20261211-01 <decision-20261211-01>`
     - Select inter-node IPsec traffic by protocol and destination port
     - accepted
     - implemented
   * - :ref:`20261203-01 <decision-20261203-01>`
     - Replicate standard NetworkPolicies with PolicyReplication
     - accepted
     - implemented
   * - :ref:`20261202-01 <decision-20261202-01>`
     - Deterministic bridge MAC addresses
     - accepted
     - implemented
   * - :ref:`20261115-01 <decision-20261115-01>`
     - Enable BGP graceful restart
     - accepted
     - implemented
   * - :ref:`20261110-02 <decision-20261110-02>`
     - CM is the only writer of CNIStatus objects
     - accepted
     - planned
   * - :ref:`20261110-01 <decision-20261110-01>`
     - CNI role is read-only for non-IPAM CRDs
     - accepted
     - implemented


Decision template
-----------------

Copy this block for new entries.

.. code-block:: rst

   YYYYMMDD-XX: <Short title>
   ~~~~~~~~~~~~~~~~~~~~~~~~~~

   :Status: proposed|accepted|superseded|rejected
   :Implementation: planned|in-progress|partial|implemented
   :Supersedes: <optional decision ID>
   :Superseded-by: <optional decision ID>

   Context
   ^^^^^^^

   <Why this decision is needed.>

   Decision
   ^^^^^^^^

   <What we decided.>

   Alternatives considered
   ^^^^^^^^^^^^^^^^^^^^^^^

   * <Alternative A and why not chosen>
   * <Alternative B and why not chosen>

   Consequences
   ^^^^^^^^^^^^

   * <Consequence A>
   * <Consequence B>

   Evidence and references
   ^^^^^^^^^^^^^^^^^^^^^^^

   * Code: ``path/to/file.py``
   * Config: ``path/to/manifest.yaml``
   * Tracking: ``issue/PR/reference``

   Review trigger
   ^^^^^^^^^^^^^^

   <When this should be revisited.>


Entries
-------

.. _decision-20261211-01:

20261211-01: Select inter-node IPsec traffic by protocol and destination port
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

:Status: accepted
:Implementation: implemented

Context
^^^^^^^

Inter-node VXLAN needs encryption without reserving a separate UDP port for
IPsec. Ordinary Linux XFRM policies can match the outer IP addresses and UDP
ports, but not the VNI inside the UDP payload. Two VNIs using the same VTEP
pair and port cannot be selected independently by those policies.

The original design described UDP traffic between Node IPs, with one IKEv2
profile per node pair. The decision below reflects the current implementation.

Decision
^^^^^^^^

Introduce a cluster-scoped ``IPSecPolicy`` in ``cni.pyroute2.org/v1alpha1``.
Its only spec fields are ``protocol`` (``TCP`` or ``UDP``) and a nonempty set
of ``destinationPorts`` (1 through 65535). The controller skips UDP ports
500 and 4500 when applying policies. For example, ``protocol: UDP`` with
``destinationPorts: [4789]`` selects VXLAN on its standard port without
changing ``VRFDomain`` or reserving a new port.

The agent chooses the first endpoint source available on every node: VTEP
addresses from ``VRFNodeConfig``, then Node ``InternalIP``, then Node
``ExternalIP``. The selector applies in both directions and covers matching
traffic, not just VXLAN. Explicit endpoints and external peers are out of
scope.

With ``ipsec_policy_enabled`` enabled in the ``server-config``, the node-local
``IPSecController`` reconciles the union of protocol and destination port pairs
through VICI. For each remote node, it pairs sorted local and remote addresses
positionally, leaving surplus addresses unpaired. It uses one IKEv2 profile per
address pair, with a shared PSK and two mirrored ESP CHILD profiles per
protocol and port so either node can send to that destination port. The node
whose encoded ID sorts first initiates missing CHILD SAs. Unchanged profiles
are not reloaded. When a successful Kubernetes API read returns no policies,
the controller unloads managed profiles and terminates managed CHILD SAs. A
failed API read is not treated as an empty policy list.

The MVP does not install an independent fail-closed guard. Matching traffic
may leave in plaintext if no applicable ESP policy is installed or if that
policy is bypassed.

Alternatives considered
^^^^^^^^^^^^^^^^^^^^^^^

* A dedicated VXLAN port: useful in the POC, but it requires changing tunnel
  configuration and coordinating the port change across nodes.
* ``VRFDomain.spec.ipsec`` or a ``vrfDomainSelector``: expresses domain-level
  intent, but still needs distinct outer selectors or packet classification
  to separate protected and open VNIs on the same endpoints and port.
* Separate VTEP addresses or explicit dataplane marking: allow the same port
  to carry protected and open traffic, at the cost of address and EVPN changes
  or additional packet classification. Revisit if mixed mode is required.

Consequences
^^^^^^^^^^^^

* All VNIs sharing the same selected UDP endpoint pair and port are covered
  together. VXLAN traffic whose outer addresses do not match a selected
  endpoint pair is not covered by this policy.
* Policy application is eventually consistent across nodes. The MVP has no
  independent fail-closed guard: matching traffic can leave in plaintext
  when an ESP policy is absent or bypassed. A policy object or an established
  IKE SA alone is not proof of encryption; verify ESP counters and capture
  traffic on the underlay.
* The strongSwan image disables ``bypass-lan`` because a subnet-wide bypass
  can take precedence over the more specific ESP policy in Linux XFRM.

Evidence and references
^^^^^^^^^^^^^^^^^^^^^^^

* Schema: ``kubernetes/crds/0.5/ipsecpolicy.yaml``.
* Endpoint selection: ``pyroute2_cni/endpoints.py``.
* Reconciliation: ``pyroute2_cni/controllers/ipsec_controller.py``.
* strongSwan configuration: ``images/strongswan/strongswan.conf``.

Review trigger
^^^^^^^^^^^^^^

Revisit before promising fail-closed encryption, or when separate VTEP
addresses, external peers, or mixed protection on one port are required.

.. _decision-20261203-01:

20261203-01: Replicate standard NetworkPolicies with PolicyReplication
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

:Status: accepted
:Implementation: implemented

Context
^^^^^^^

Shared network policies need to be distributed across selected namespaces.
Introducing cluster-wide enforcement semantics through references to ordinary
NetworkPolicies would change their namespace context and make their normal
enforcement depend on whether another resource references them.

Decision
^^^^^^^^

Introduce a cluster-scoped ``PolicyReplication`` CRD (plural
``policyreplications``, singular ``policyreplication``, short name ``polrep``)
and a separate ``PolicyReplicationController``. The name avoids a kubectl
completion collision with standard ``NetworkPolicy`` resources.
PolicyReplication describes replication, not a new policy tier or a new
packet-filtering resource. Its spec selects destination namespaces and
explicitly references namespaced source policies:

.. code-block:: yaml

   apiVersion: cni.pyroute2.org/v1alpha1
   kind: PolicyReplication
   metadata:
     name: baseline-ingress
   spec:
     namespaceSelector:
       matchLabels:
         network-policy-profile: restricted
     policies:
     - policySourceRef:
         name: allow-ingress-port8080
         namespace: pyroute2-cni-policies

The replication contract is:

* Copy the source NetworkPolicy's ``spec``, not its UID, resource version,
  status, or other source metadata. Add controller-managed metadata to copies.
* Source policies remain ordinary, active NetworkPolicies in their own
  namespaces. Referencing them does not exclude them from normal enforcement.
* Do not create a copy of a source policy in its own namespace, even when
  that namespace matches the destination selector.
* Use deterministic ``replica-<hash>`` copy names and an ``ownerReference`` to
  the PolicyReplication. Set the ``cni.pyroute2.org/policy-replication-uid``
  owner UID label and ``cni.pyroute2.org/policy-source`` annotation. Never
  overwrite or adopt an unrelated object when a name conflicts; report the
  conflict in replication resource status.
* Reconcile source spec changes into copies. Recreate deleted managed copies
  and correct manual changes to their desired spec and managed metadata.
* Reconcile namespace creation and label changes. Delete only owned copies
  when a namespace leaves the selection or a source reference is explicitly
  removed. Deleting the replication resource removes its owned copies through
  garbage collection.
* If a referenced source disappears, retain its last applied copies and report
  the unresolved reference in replication resource status. Do not treat source
  disappearance as an instruction to remove isolation. This does not prevent
  cleanup after an explicit reference removal, namespace deselection, or
  replication resource deletion.
  While the source is unavailable, leave existing copies unchanged and do not
  recreate deleted copies. Resume normal reconciliation when the source returns;
  do not persist a backup of its spec. Treat generated sources as invalid,
  retain any existing copies, and report the error in the same way.
* Do not allow generated copies to serve as replication sources, preventing
  replication chains and cycles.

The replicator watches PolicyReplications, source and generated NetworkPolicies,
and Namespaces. Reconciliation is idempotent and converges to the desired
copies without changing unrelated NetworkPolicies.
Run reconciliation synchronously in the main thread, with watch threads feeding
a standard thread-safe queue. SIGTERM sets a stop event checked between API
operations and while waiting for events; no asyncio loop or executor is needed.

The existing ``NetworkPolicyController`` remains unchanged for replication:
it consumes all ordinary NetworkPolicies, including copies, without knowing
about replication resources. Namespace-relative selectors retain standard
semantics in each copy's namespace. Permissions remain additive; a replicated
policy cannot impose a deny that another applicable NetworkPolicy cannot
override by allowing the traffic.

The replicator should run in a separate Deployment with its own ServiceAccount
and RBAC. Keep one active replicator for a shared management scope. Do not run
independent writers on every CNI node. Replication permissions belong to the
replicator's deployment role, not to the node-local CNI role.

Alternatives considered
^^^^^^^^^^^^^^^^^^^^^^^

* A ``ClusterNetworkPolicy`` that references and suppresses ordinary policies:
  rejected because it introduces implicit enforcement modes and ambiguous
  namespace-relative selectors.
* A separate cluster policy language or administrative tier: not needed for
  distributing additive policies; reconsider if mandatory deny or precedence
  over tenant policies becomes a requirement.

Consequences
^^^^^^^^^^^^

* Standard tooling can inspect the actual policies in each destination
  namespace. Replication is independent of the CNI datapath implementation.
* Propagation is eventually consistent, not atomic across namespaces. New
  namespaces may exist before their policy copies have been created.
* Writers of source policies can affect all their destinations. Restrict
  source namespace RBAC accordingly.
* Missing sources preserve existing copies but cannot supply policies to new
  destinations. Retained copies are not a complete fail-closed guarantee.

Evidence and references
^^^^^^^^^^^^^^^^^^^^^^^

* Code: ``pyroute2_cni/controllers/policy_replication_controller.py`` and
  ``pyroute2_cni/replicator.py``; ``PolicyReplicationCondition`` and
  ``PolicyReplicationStatus`` in ``pyroute2_cni/crds/policy_replication.py``.
* Config: ``kubernetes/base/0.4/replicator-controller.yaml``,
  ``kubernetes/base/0.4/replicator-rbac.yaml``, and ``kubernetes/crds/0.4/crd.yaml``.
* Related decisions: :ref:`20261110-01 <decision-20261110-01>` and
  :ref:`20261110-02 <decision-20261110-02>`.

Review trigger
^^^^^^^^^^^^^^

Revisit if policies must override tenant permissions, namespace provisioning
requires isolation before workloads can start, or retained copies after source
loss no longer meet operational requirements.


.. _decision-20261202-01:

20261202-01: Deterministic bridge MAC addresses
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

:Status: accepted
:Implementation: implemented

Context
^^^^^^^

The previous implementation left bridge MAC assignment to the kernel.
Adding veth ports repeatedly changed bridge MAC addresses, causing FDB
discrepancies and BGP restarts.

L2 and L3 VNI bridges therefore need explicit, deterministic MAC addresses
that do not change when veth ports are added.

Decision
^^^^^^^^

Use the following six-byte layout for both L2 and L3 VNI bridges:

.. code-block:: text

   02 : node ID (2 bytes) : VNI (3 bytes)

The first byte marks a locally administered unicast address. Encode the
16-bit node ID and 24-bit attachment VNI in network byte order (big-endian).
For example, node ID ``0x1234`` and VNI ``0x56789a`` produce
``02:12:34:56:78:9a``.

The two-byte node ID is derived by hashing the Kubernetes node UID
with collision detection. The same algorithm and the same set of Node UIDs
produces consistent results across the cluster.

Concurrent changes in cluster membership might lead to node ID drift,
but it should not prevent the system from starting, since the addresses
are learned via BGP. We do not require identical node ID allocation maps
on all nodes; instead we need a reasonable level of MAC uniqueness.

Alternatives considered
^^^^^^^^^^^^^^^^^^^^^^^

* Kernel-assigned addresses: lead to MAC address changes.
* Persistent cluster-wide allocation: adds storage and coordination beyond
  the current startup-snapshot design.

Consequences
^^^^^^^^^^^^

* The same UID set produces the same allocation regardless of list order.
  Within that allocation, distinct node IDs and VNIs distinguish bridges.
* Reconciliation corrects existing MAC addresses, including during upgrade;
  peers may need to relearn changed addresses.
* The map is a startup snapshot, not a persistent or continuously refreshed
  allocation. Membership changes can alter collision resolution after a
  restart. Controllers using different snapshots are not guaranteed to
  agree on IDs or avoid collisions across those snapshots.
* Recreating a Kubernetes Node with a new UID can change its bridge MACs.
* Initialization requires listing Nodes and finding the local Node UID.

Evidence and references
^^^^^^^^^^^^^^^^^^^^^^^

* Code: ``pyroute2_cni/controllers/vrf_controller.py``,
  ``hash_node_uid()``, ``allocate_node_ids()``, and ``ensure_vni()``.

Review trigger
^^^^^^^^^^^^^^

Revisit if membership changes or mixed startup snapshots cause collisions
or unwanted MAC changes, if addresses must survive Node UID replacement,
or if the 16-bit node ID space becomes insufficient.


.. _decision-20261115-01:

20261115-01: Enable BGP graceful-restart
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

:Status: accepted
:Implementation: implemented

Context
^^^^^^^

Talos uplink interface restarts can interrupt BGP sessions even when the
node's workload networking configuration remains intact. Immediately
withdrawing learned routes during these transient interruptions adds
control-plane churn and can delay recovery after the uplink returns.

Decision
^^^^^^^^

Enable BGP graceful-restart in the shared FRR configuration template for
the main BGP instance carrying the cluster's IPv4 and EVPN sessions:

.. code-block:: text

   bgp graceful-restart
   bgp graceful-restart restart-time 30
   bgp graceful-restart stalepath-time 120

Use a 30-second restart time and a 120-second stale-path time to allow
short interruptions while bounding stale-route retention. Route retention
depends on negotiated graceful-restart capabilities and peer behavior;
these settings are not a guarantee of uninterrupted forwarding.

Alternatives considered
^^^^^^^^^^^^^^^^^^^^^^^

* Immediate route withdrawal on session loss: removes failed paths promptly,
  but causes avoidable route churn during transient uplink restarts.
* Longer BGP hold timers alone: delay failure detection rather than provide
  graceful-restart route retention and recovery.

Consequences
^^^^^^^^^^^^

* Compatible peers can retain routes during eligible session interruptions,
  reducing withdrawals and subsequent route relearning.
* Traffic can still be lost while the uplink or forwarding path is down.
* Retained stale routes can blackhole traffic after a genuine node or
  forwarding failure until they are removed or replaced.
* Peer capability negotiation and recovery behavior must be verified in
  deployments, including any external route reflectors.
* This does not establish pod network readiness or replace end-to-end
  connectivity checks.

Evidence and references
^^^^^^^^^^^^^^^^^^^^^^^

* Config: ``kubernetes/base/0.3/config.yaml``, ``frr.conf.tpl``.
* Commit: ``74bd3845297cbeb19786616b6e656d23062fe62d``
  (``frr: use graceful-restart``), introduced for Talos uplink restarts.

Review trigger
^^^^^^^^^^^^^^

Revisit the timers or enablement if transient restarts exceed the recovery
window, stale routes prolong outages, or the FRR version or peer topology
changes. Validate both transient uplink recovery and permanent node failure.


.. _decision-20261110-02:

20261110-02: CM is the only writer of CNIStatus objects
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

:Status: accepted
:Implementation: planned

Context
^^^^^^^

``CNIStatus`` CRD is planned as a cluster-wide status surface for subsystems
(``config``, ``bgp``, ``evpn``, ``ipam``, etc.). Allowing node-local,
privileged CNI/FRR containers to write these objects would expand write
capabilities, weaken least-privilege boundaries, and possibly lead to write
races.

Decision
^^^^^^^^

Only the CM pod writes ``CNIStatus`` objects and their status subresources.
Node-local CNI/FRR containers publish health via probe/metrics endpoints and
remain non-writers for ``CNIStatus``.

This planned resource is distinct from ``CNINodeStatus``, introduced in
0.3.2 and written directly by node-local CNI agents.

The CM pod observes the local node for BGP/FDB inconsistencies to catch
failures quickly, but relies on metrics to mark subsystems as healthy.

Alternatives considered
^^^^^^^^^^^^^^^^^^^^^^^

* Per-node push directly to ``CNIStatus`` CRDs (rejected: broad write surface).
* Per-node push to CM HTTP endpoint (rejected: requires an additional
  authentication/authorization layer).

Consequences
^^^^^^^^^^^^

* Single trusted writer, simpler audit trail, stronger RBAC boundaries.
* Consistent cluster-wide aggregation semantics.
* CM must discover and poll node endpoints, and handle partial
  visibility/staleness.

Review trigger
^^^^^^^^^^^^^^

Revisit if CM polling becomes too latent/expensive.


.. _decision-20261110-01:

20261110-01: CNI role restricts non-IPAM writes
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

:Status: accepted
:Implementation: implemented

Context
^^^^^^^

The CNI DaemonSet runs privileged on every node and has broad cluster impact.
To reduce blast radius, the CNI role should follow strict least privilege.

Decision
^^^^^^^^

The ``pyroute2-cni-clusterrole`` role must be restricted as follows:

* For non-IPAM CRDs, allow read-only access (``get``, ``list``, ``watch``),
  except for the explicitly listed permissions below.
* Allow updates only for status subresources where needed for reconciliation.
* Starting with 0.3.2, allow ``get`` and ``create`` on ``cninodestatuses``
  and ``patch`` on ``cninodestatuses/status``. Node agents create missing
  objects and publish local observations through the status subresource.
* Do not grant ``update``, ``patch``, or ``delete`` on the main
  ``cninodestatuses`` resource endpoint.
* Keep write access for IPAM CRDs required by node-local allocation flows.
* Do not grant spec mutation rights for other CNI CRDs.

Alternatives considered
^^^^^^^^^^^^^^^^^^^^^^^

* Keep broad write permissions in the CNI role (rejected: larger compromise
  impact).
* Move all writes to CNI and remove CM writes (rejected: weakens separation
  of duties).

Consequences
^^^^^^^^^^^^

* Reduced control-plane abuse surface from privileged node agents.
* Each node agent uses its node name as the ``CNINodeStatus`` object name.
  This is application behavior, not an authorization boundary: the shared
  ClusterRole does not restrict these permissions to the agent's own
  node-status object.

Review trigger
^^^^^^^^^^^^^^

Revisit if additional non-IPAM write permissions are requested for the
CNI service account.
