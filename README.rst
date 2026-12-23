Introduction
------------

pyroute2-cni is a Kubernetes networking layer for service provider and
enterprise environments built around VRFs and BGP-routed network fabrics.

* Documentation Home: https://cni.pyroute2.org/
* Project Sources: https://github.com/svinota/pyroute2-cni

Requirements
============

* Kubernetes 1.32+
* Ubuntu 24.04+ or Talos 1.14.0+
* vrf support
* nftables support

Install
=======

.. _standard-kubernetes-install:

Standard Kubernetes install
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Development version:

.. code::

    kubectl apply -k https://github.com/svinota/pyroute2-cni/kubernetes/crds/0.5/
    kubectl wait --for=condition=Established crd/ipblocks.ipam.pyroute2.org
    kubectl apply -k https://github.com/svinota/pyroute2-cni/kubernetes/releases/dev/

Stable version (0.5.1):

.. code::

    kubectl apply -k https://github.com/svinota/pyroute2-cni/kubernetes/crds/0.5/
    kubectl wait --for=condition=Established crd/ipblocks.ipam.pyroute2.org
    kubectl apply -k https://github.com/svinota/pyroute2-cni/kubernetes/releases/0.5.1/

This waits for the CRD to become established before applying the namespace,
RBAC, ConfigMaps, controller deployments, and DaemonSet.

Talos install
~~~~~~~~~~~~~

When using Talos, it is important to restrict `nodeIP` with `validSubnets`;
otherwise, kubelet will interfere with CNI bridges. Set `validSubnets` to the
network used by your nodes.

.. code::

    ---
    apiVersion: v1alpha1
    kind: KubeNodeConfig
    nodeIP:
      validSubnets:
        - 192.168.124.0/24

Make sure that Talos loads VRF kernel module:

.. code::

    ---
    apiVersion: v1alpha1
    kind: KernelModuleConfig
    name: vrf

To turn off the default CNI setup, use config patch:

.. code::

    ---
    apiVersion: v1alpha1
    kind: KubeFlannelCNIConfig
    $patch: delete

After running `talosctl ... health`, continue with the standard Kubernetes
install from the section above and run `kubectl apply -k ...`

Maintenance
===========

Allocated IP blocks:

.. code::

    $ kubectl get ipblocks.ipam.pyroute2.org
    NAME                      CIDR              NODE    VRF   ALLOCATED   CAPACITY
    vrf-200-10-150-0-0-26     10.150.0.0/26     k8s03   200   62          62
    vrf-200-10-150-0-128-26   10.150.0.128/26   k8s03   200   41          62
    vrf-200-10-150-0-192-26   10.150.0.192/26   k8s02   200   41          62
    vrf-200-10-150-0-64-26    10.150.0.64/26    k8s02   200   62          62
    vrf-42-10-244-0-0-26      10.244.0.0/26     k8s03   42    4           62
    vrf-42-10-244-0-64-26     10.244.0.64/26    k8s02   42    4           62

CNI node status reports:

.. code::

    $ kubectl get cninodestatuses.cni.pyroute2.org
    NAME   VRF         FORWARDING   UPLINK    SYSTEMVRF
    k8s02  Supported   Enabled      vlan101   vrf-42
    k8s03  Supported   Enabled      vlan101   vrf-42

Access FRR shell:

.. code::

    kubectl -n pyroute2-cni exec -ti daemonsets/pyroute2-cni -c frr -- vtysh

It might be handy to add it as an alias in `.bashrc`.

Useful vtysh commands:

.. code::

    show bgp l2vpn evpn summary
    show bgp l2vpn evpn route type 5
    show ip route vrf {{vrf-name}}

Configuration
=============

The default settings start the CNI with full-mesh BGP and one system VRF.

This should be enough to run a medium-sized cluster in most typical setups.

Large clusters work better with route reflectors, so you must set some up
before deploying the CNI and use `VRFNodeConfigs` to instruct the CNI to use
them.

If you want to customize the CNI, use the following CRDs:

**VRFNodeConfig**

If no configured VTEP interface matches, the CNI uses the outgoing interface
(``oif``) and preferred source address (``prefsrc``) from a route lookup to
``1.1.1.1`` at startup. If the lookup returns no ``prefsrc``, the CNI uses
``127.0.0.1``. The lookup does not send traffic to ``1.1.1.1``.

Otherwise, `VRFNodeConfig` helps configure these parameters on a per-node
basis:

.. code::

    apiVersion: cni.pyroute2.org/v1alpha1
    kind: VRFNodeConfig
    metadata:
      name: k8s02-vrnc
    spec:
      nodeRef:
        name: k8s02
      routerId: 192.168.124.2
      routeReflectors:
        - 192.168.124.1
      interfaces:
        - name: eth1
          local: 192.168.124.2

* nodeRef.name: target node name
* routerId: optional BGP router ID; also used by full-mesh discovery as
  the BGP neighbor address for this node
* routeReflectors: (optional) BGP route reflector peers for the node
* interfaces: underlay interfaces and their local VXLAN VTEP addresses

If no `routeReflectors` are given, the CNI builds a BGP mesh in the cluster.

Changing `VRFNodeConfig` refreshes BGP peering but does not by itself
reconcile existing VXLAN interfaces. VTEP settings are read when the
corresponding `VRFDomain` is reconciled.

.. warning::

    Nodes using full-mesh discovery prefer a peer's `routerId` over its
    Kubernetes node addresses. When this node is a mesh peer, use a unique,
    reachable IPv4 address assigned to the node, not an arbitrary logical
    identifier. Without a configured `routerId`, mesh discovery uses the
    peer's first InternalIP, falling back to its first ExternalIP.

    Setting `routerId` does not assign an address to an interface or
    configure BGP `update-source`. Likewise, `interfaces[].local` configures
    the VXLAN VTEP address, not the BGP transport source address.

**VRFDomain**

At startup, the cluster config manager (`pyroute2-cm`) creates the system
`VRFDomain` if its configured name is missing, even if other domains exist.
The default is `vrf-42` with one `l3vni` attachment.

Here is an example `VRFDomain` you can use to create your own:

.. code::

    apiVersion: cni.pyroute2.org/v1alpha1
    kind: VRFDomain
    metadata:
      name: vrf-200
    spec:
      vrf: 200
      table: 10200
      prefix: 10.1.0.0
      prefixlen: 16
      ipblocklen: 26
      attachments:
        - type: l3vni
          vni: 60200
          port: 4789

* vrf: VRF id
* table: routing table ID; values below ``service_vrf_max`` also enable
  automatic destination-based lookup of the domain's routes outside its VRF
* prefix: pod network prefix
* prefixlen: pod network prefix length
* ipblocklen: IPBlock sub-prefix length
* attachments: VNI attachments deployed in the VRF

.. warning::

    ``[default] service_vrf_max`` defaults to ``512``. When
    ``spec.table < service_vrf_max``, the CNI installs an RPDB rule at
    priority ``12000`` matching the domain's entire destination prefix
    and selecting its routing table. The rule is not restricted to an
    incoming interface or originating VRF.

    Use a table ID at or above the configured threshold for tenant
    networks that must not receive this automatic global lookup rule.
    For example, the ``table: 10200`` above is outside the default service
    range. Avoid overlapping prefixes between service VRFs.

    This rule changes local policy routing; it is not an EVPN route-target
    import policy and does not bypass firewall rules.

Available attachment types:

* `l2vni`: stretches a layer 2 switching domain across the cluster
* `l3vni`: builds a routing domain and uses node-specific subranges

If a VRF has multiple attachments, `l2vni` is preferred for attaching
pods, while `l3vni` can be used to integrate with external infrastructure.

**VRFDomainBinding**

`VRFDomainBinding` CRs are cluster-scoped. They map Kubernetes namespaces to
cluster-scoped `VRFDomain` resources. If there is a `VRFDomainBinding` for a
namespace, then pods in this namespace will be attached to the corresponding
VRF when they are created.

.. code::

    apiVersion: cni.pyroute2.org/v1alpha1
    kind: VRFDomainBinding
    metadata:
      name: test02-vrf-200
    spec:
      namespaceRef:
        name: test02
      vrfDomainRef:
        name: vrf-200

* namespaceRef.name: target namespace name
* vrfDomainRef.name: target `VRFDomain` name

**IPSecPolicy**

``IPSecPolicy`` selects inter-node traffic for IPsec by protocol and 
destination port. It requires the ``0.5`` CRD bundle and
``ipsec_policy_enabled = true`` under ``[network]`` in ``server-config``.

.. code-block:: yaml

    apiVersion: cni.pyroute2.org/v1alpha1
    kind: IPSecPolicy
    metadata:
      name: cluster-vxlan
    spec:
      protocol: UDP
      destinationPorts: [4789]

This example selects UDP destination port 4789 between the selected endpoints,
including VXLAN when its VTEPs use those addresses. It does not select
individual ``VRFDomain`` objects or VNIs. The project does not install an
independent fail-closed guard, so matching traffic may leave in plaintext
if no applicable ESP policy is installed or if that policy is bypassed.
See the `IPsec operator guide <docs/ipsec.rst>`_ for setup and verification.

**IPBlock**

The whole `VRFDomain` prefix is divided into `IPBlocks` in order to set up
routing for the pods. `IPBlock` CRs are created and managed by the CNI, so no
manual setup is needed. They describe the mapping of pods to IP addresses.
Every sub-range has a gateway address that is used to announce the sub-range
to neighbors.

Monitoring
==========

``CNINodeVersion`` is a per-node startup snapshot of configured CNI, FRR,
and strongSwan image versions and detected component versions. Use
``kubectl get cninodeversions.cni.pyroute2.org -o wide`` to view it, including
the CNI build's ``git describe`` when available.

The `cni` container exposes `/livez`, `/readyz`, and `/metrics`
on port `24800`.
The `frr` container exposes probe endpoints (`/livez`, `/readyz`)
on port `24801`.

See `Monitoring and Troubleshooting <https://cni.pyroute2.org/monitoring.html>`_
for details on node reports, probes, and metrics.
