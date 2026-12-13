.. _ipsec:

Inter-node IPsec (alpha)
========================

``IPSecPolicy`` selects traffic for IPsec by protocol and destination port.
Unlike ``NetworkPolicy``, it does not define which workloads may communicate.
See :ref:`decision-20261211-01` for the design rationale.

.. warning::

   The alpha does not install an independent fail-closed guard. Matching
   traffic may leave in plaintext if no applicable ESP policy is installed
   or if that policy is bypassed. CNI readiness does not wait for a
   ``CHILD_SA`` and is not proof of encryption.

Enable IPsec
------------

Install the ``0.5`` CRD bundle and use the alpha workloads. From the repository
root, on a fresh installation or when migrating from a fixed-port IPsec POC:

.. code-block:: sh

   kubectl apply -k kubernetes/crds/0.5
   kubectl wait --for=condition=Established crd/ipsecpolicies.cni.pyroute2.org
   kubectl apply -f examples/ipsec-policy.yaml
   kubectl apply -k kubernetes/releases/alpha

The example selects standard VXLAN traffic. If the POC used a different
port, set the policy to that port before upgrading the agent. There is no
fallback to a fixed port if no ``IPSecPolicy`` exists. Plan for a possible
interruption when replacing old CHILD profiles during an upgrade.

``base/0.5`` enables ``ipsec_policy_enabled = true`` under ``[network]`` in
``server.ini`` in the ``pyroute2-cni/server-config`` ConfigMap. If you override
that ConfigMap, keep the flag enabled and restart ``pyroute2-cm`` and the
``pyroute2-cni`` DaemonSet to apply a flag change. At startup ``pyroute2-cm``
creates ``pyroute2-cni/strongswan-psk`` if missing and leaves an existing
Secret unchanged. The sidecar requires its ``psk.conf`` key, and generated
credentials use the shared IKE identity ``pyroute2-cni``. Disabling the flag
does not remove the sidecar or make its Secret mount optional.

Allow IKE between Node IPs (UDP 500 and 4500), and allow the negotiated ESP
traffic on the underlay (IP protocol 50 or ESP encapsulated in UDP 4500).
Ensure the path MTU accounts for both VXLAN and ESP overhead.

Policy scope
------------

``IPSecPolicy`` is cluster-scoped. Its ``spec.protocol`` must be ``UDP``, and
``spec.destinationPorts`` must be a nonempty set of unique integers from 1 to
65535, excluding 500 and 4500. The controller combines the ports from all
policies. Removing one policy does not remove a port selected by another.

The agent uses the first valid ``InternalIP`` of each Node, falling back to a
valid ``ExternalIP``. The ports apply in both directions between these
addresses, regardless of the UDP source port. For VXLAN, the actual VTEP
addresses and destination port must match. ``IPSecPolicy`` does not change
``VRFDomain`` attachments or EVPN routes, distinguish VNIs sharing the same
outer tuple, or cover external peers outside the selected Node inventory.

The agent loads profiles through VICI and automatically initiates missing
CHILD SAs from the node whose name sorts first in each pair. Manual peer
configuration and manual initiation are not needed.

Verify encryption
-----------------

Set ``POD`` to the CNI Pod on the node you want to inspect:

.. code-block:: sh

   kubectl -n pyroute2-cni exec "$POD" -c strongswan -- swanctl --list-conns
   kubectl -n pyroute2-cni exec "$POD" -c strongswan -- swanctl --list-sas
   kubectl -n pyroute2-cni logs "$POD" -c strongswan

``--list-conns`` shows loaded profiles. In ``--list-sas``, check that the
expected CHILD SAs (for example, ``vxlan-out-4789`` and ``vxlan-in-4789``)
are ``INSTALLED``. An ``ESTABLISHED`` IKE session on its own only confirms
that the control channel is up.

Generate pod traffic across two nodes. Compare ESP counters before and after
and capture on the receiving underlay, not on the VXLAN interface. For
example, on the host with ``IFACE`` set to the underlay interface and
``PEER_IP`` set to the sending Node IP:

.. code-block:: sh

   ip -s xfrm policy list
   ip -s xfrm state list nokeys
   tcpdump -pni "$IFACE" -Q in \
     "host $PEER_IP and (esp or udp port 4500 or udp dst port 4789)"

Look for rising ESP counters and no plaintext UDP 4789 for the tested
inter-node flow. UDP 4500 by itself is not proof of encryption because it
also carries IKE. If SAs are installed but counters do not move, check the
actual VTEP addresses and port, then look for a higher-priority XFRM bypass
policy. In XFRM, a smaller numeric priority wins; the alpha strongSwan image
disables ``bypass-lan`` to avoid a subnet-wide bypass taking precedence.
