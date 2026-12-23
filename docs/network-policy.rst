.. _network-policy:

NetworkPolicy
=============

pyroute2-cni enforces standard ``networking.k8s.io/v1`` NetworkPolicies
for IPv4 TCP/UDP ingress to managed pods on the nftables ``forward`` hook.
The 0.4 release manifests enable enforcement with
``[network] network_policy_enabled = true`` in ``server.ini``.

Ingress supports pod and namespace selectors, numeric destination ports,
and port ranges (``endPort``). Egress, IPv6 enforcement, and named ports are
not supported. Traffic other than TCP/UDP is not filtered by these policies.

Pod and namespace selectors used as ingress peers match only pods with a
managed IP allocation in the same VRF as the destination pod. A matching
label alone does not allow traffic across VRFs. An ``ipBlock`` peer matches
the source IP instead of a managed pod allocation.

IPv4 ipBlock
------------

Starting with 0.4.1, an ingress ``ipBlock.cidr`` allows sources in an IPv4
range. Optional ``except`` entries must be strict subnets of that range.
An exception removes an allowance from this peer only: another rule or
policy can still allow the same traffic.

.. code-block:: yaml

    apiVersion: networking.k8s.io/v1
    kind: NetworkPolicy
    metadata:
      name: allow-ingress-ipblock-8081
      namespace: default
    spec:
      podSelector:
        matchLabels:
          app: nginx-ingress-test
      policyTypes:
        - Ingress
      ingress:
        - from:
            - ipBlock:
                cidr: 172.16.0.0/24
                except:
                  - 172.16.0.64/26
          ports:
            - protocol: TCP
              port: 8081

Replace the documentation CIDRs with reachable source ranges and use a pod
in ``default`` labeled ``app: nginx-ingress-test`` and listening on TCP 8081.
Test fresh connections directly to the pod IP from inside and outside the
exception. Check for other applicable policies before interpreting the result.

``ipBlock`` matches the source address seen at the forwarding hook; NAT or
proxies can change it. IPv4 addresses on the local node and all IPBlock
gateway addresses are admitted before policy rules are evaluated. Self-traffic
and established or related flows also have allowances.

PolicyReplication
-----------------

The :ref:`PolicyReplication controller <decision-20261203-01>` copies ordinary
NetworkPolicy specs to selected namespaces. Inspect ``Ready`` with
``kubectl get policyreplication <name> -o yaml``. It reports reconciliation
of the copies, not whether traffic is allowed or denied.
