Monitoring and Troubleshooting
==============================

Use ``CNINodeVersion`` to see what was reported at startup, ``CNINodeStatus``
to inspect the agent's last-known node observations, and the HTTP probes to
check current process health and readiness.

Component versions
------------------

Set ``NODE`` to the Kubernetes node name to inspect a single report.

.. code-block:: sh

   kubectl get cninodeversions.cni.pyroute2.org -o wide
   kubectl get cninodeversions.cni.pyroute2.org "$NODE" -o yaml

The CNI agent publishes one ``CNINodeVersion`` per node at startup. The image
columns show tags or digests from the configured images in ``Pod.spec``, not
the running containers' ``imageID`` values. For the actual runtime image IDs,
inspect ``status.containerStatuses[].imageID`` on the CNI Pod.

The report also includes the detected FRR, strongSwan, and pyroute2 versions.
Wide output adds ``CNIGitDescribe``, the CNI build's ``git describe`` value.
These fields can be empty if the information was unavailable. The report is
not refreshed continuously and an image condition with reason
``ImageConfigured`` does not mean that the container is healthy.

Node status
-----------

.. code-block:: sh

   kubectl get cninodestatuses.cni.pyroute2.org
   kubectl get cninodestatuses.cni.pyroute2.org "$NODE" -o yaml

The default columns show VRF support, forwarding, the detected uplink, and
the system VRF. Inspect ``status.conditions`` for the details. These are
last-known observations, not a readiness or connectivity verdict. In
particular, the current agent does not read interface traffic counters, so
the BGP and VXLAN receive-traffic conditions report ``Unknown`` with reason
``CountersUnavailable``.

Probes and metrics
------------------

The DaemonSet uses host networking. The default ports are ``24800`` for
``cni`` and ``24801`` for ``frr``.

* ``cni /livez`` confirms that the probe server can respond. ``cni /readyz``
  reports whether the agent has completed startup and is ready to serve CNI
  requests.
* ``frr /livez`` checks the local daemons and compares the expected forwarding
  database entries for EVPN type-5 routes with the kernel's entries.
  ``frr /readyz`` checks that ``watchfrr`` reports ``zebra``, ``staticd``, and
  ``bgpd`` as up.
* ``cni /metrics`` exposes two Prometheus gauges: ``pyroute2_cni_ready``
  (``1`` when ready, otherwise ``0``) and ``pyroute2_cni_registry_entries``
  (the number of CNI requests currently tracked, not a cumulative count).

Readiness does not confirm that BGP sessions are established, routes have
converged, or traffic is encrypted. For route checks, see
:ref:`quickstart-inject-routes`. For IPsec verification, see :ref:`ipsec`.
