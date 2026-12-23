Changelog
=========

0.5.1 (2026-12-23)
------------------

Protect IPAM and VRF resources from accidental deletion and improve IPsec
reconciliation and node version reporting.

Warning: Downgrades from 0.5.1 are not supported because the IPBlock naming
convention has changed

Added
~~~~~

- CRD: CNINodeVersion: version reports
- Admission: protect IPBlocks and VRFDomains resources

Fixed
~~~~~

- IPsec: deleting the last IPSecPolicy unloads managed connection profiles
  and terminates their CHILD SAs after a successful API read.
- Bootstrap: CM creates the required ``strongswan-psk`` Secret if absent,
  even when IPsec policy enforcement is disabled.

Changed
~~~~~~~

- IPsec: use the first address source available on every node: VTEP addresses
  from VRFNodeConfig, then Node InternalIP, then Node ExternalIP.  Remove
  ``assume_node_ips``. Adding or removing a node, or changing its IP addresses,
  triggers an additional reconciliation

Upgrade notes
~~~~~~~~~~~~~

- Apply the full ``kubernetes/crds/0.5`` bundle before the ``0.5.1`` workload
  overlay. CNINodeStatus is defined in a separate file in that bundle;
  its API is unchanged.
- IPAM: IPBlock names no longer include the CIDR prefix length. For example,
  ``vrf-42-10-244-0-0-26`` becomes ``vrf-42-10-244-0-0``. Each CNI agent
  migrates its own blocks before serving CNI requests, copying their allocation
  status before deleting the old objects. This migration is one-way.

0.5.0 (2026-12-15)
-----------------

Basic in-cluster IPSec MVP.

Added
~~~~~

- IPSecPolicies: TCP & UDP ESP between endpoints defined in VRFNodeConfig
- Strongswan sidecar, see the ``strongswan`` container in the daemonset

Fixed
~~~~~

- Network: fix MTU for bridges and container ports
- BGP: avoid routes flap when there is another zebra instance

Changed
~~~~~~~

- Container names in the daemonset changed to ``cni`` and ``frr``
- CNI container mounts now only specific host dirs, including netns

0.4.1 (2026-12-09)
------------------

NetworkPolicies improvements.

Added
~~~~~

- NetworkPolicies: IPv4 ingress ``ipBlock.cidr`` and ``except`` support

Fixed
~~~~~

- NetworkPolicies: include IPBlock gateways into the allow list

0.4.0 (2026-12-03)
------------------

Introduce network policies support and replication.

Added
~~~~~

- CRD: PolicyReplication: replicate NetworkPolicies across namespaces
- NetworkPolicies: support for the ingress filters

Fixed
~~~~~

- CNI containers: fixed shutdown
- Dataplane: fixed bridge MAC address allocation, making the EVPN dataplane
  more stable

0.3.2 (2026-11-29)
------------------

Added
~~~~~

- CRD: CNINodeStatus: report node status conditions

Changed
~~~~~~~

- Image: change base image from Alpine to Debian Trixie

Fixed
~~~~~

- CM: fixed CNI bootstrap, move the deployment to control plane
- BGP: refresh peers on node changes

Upgrade notes
~~~~~~~~~~~~~

- CM now runs on control-plane nodes using the standard
  ``node-role.kubernetes.io/control-plane: ""`` selector and host networking.

0.3.1 (2026-11-20)
------------------

A fixup release for IPAM and NFT management.

Fixed
~~~~~

- Network: IP allocation when completed pods are present
- Network: NFT rules reconciliation when NetlinkDumpInterrupted

0.3.0 (2026-11-18)
------------------

Improve control-plane resilience, separate CM and CNI responsibilities,
and harden CNI configuration deployment.

Changed
~~~~~~~

- Security: separate CM and CNI service accounts and RBAC
- Security: restrict node-local CNI access to non-IPAM CRDs
- BGP: enable BGP graceful-restart to tolerate transient Talos uplink restarts

Fixed
~~~~~

- Network: fix VTEP local address if it differs from intended
- Security: validate CNIConfig filenames and resolved paths

Upgrade notes
~~~~~~~~~~~~~

- VRFDomain finalizer management has been removed. Existing
  ``cni.pyroute2.org/vrfdomains`` finalizers may require administrative
  cleanup after verifying that associated resources have been cleaned up.

0.2.0 (2026-11-02)
------------------

Improve installation routines and add config management
using CNIConfig and CNIConfigSelection.

Added
~~~~~

- CRD: CNIConfig: define CNI config file
- CRD: CNIConfigSelection: select the desired CNI configuration
- CRD: VRFRoutingPolicy: define custom routing policies

Changed
~~~~~~~

- FRR: restart container on FDB discrepancies
- Tolerate network restart during CNI pod startup
- Fix IPBlock management: don't remove the only IPBlock in VRF
- Fix install: handle errors on config deployment

0.1.0 (2026-06-18)
------------------

Initial public release

Added
~~~~~

- FRR runtime: bgpd, zebra, staticd
- FRR config: `vrf`, `router bgp` sections
- Dataplane: EVPN-VXLAN Type-5
- EVPN Type-5 prefix propagation to/from PE
- CRD: IPBlock: IPAM database, represent routed subranges
- CRD: VRFDomain attachments: l2vni, l3vni
- CRD: VRFNodeConfig: custom local VTEP address, optional RR list
- CRD: VRFDomainBinding: namespace-to-VRF mapping
