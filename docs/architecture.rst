.. architecture:

CNI architecture and protocols
==============================

Network topology
----------------

.. image:: _images/CNI-overview.svg
   :target: _images/CNI-overview.svg

Plugin
------

* `/opt/cni/bin/pyroute2-cni-plugin`
* a static binary that only forwards info to the server container

The plugin workflow:

1. executed by kubelet
2. get CNI JSON from `stdin`
3. get environment variables
4. parse the variables and open `CNI_NETNS` -> obtain an open FD
5. obtain a new request id from the server
6. send the FD to the server over `socket_path_fd`
7. send the CNI and env data to the server over `socket_path_api`
8. await the response
9. print the response to `stdout`

Server
------

Container: frr
~~~~~~~~~~~~~~

* image: `ghcr.io/svinota/pyroute2-frr:{version}`
* runs FRR: zebra, staticd, bgpd
* runs EVPN-VXLAN controlplane
* exposes and monitors a UNIX socket to reload configuration

Container: cni
~~~~~~~~~~~~~~

* image:  `ghcr.io/svinota/pyroute2-cni:{version}`
* uses the host network namespace
* exposes two UNIX sockets for the API and an HTTP probe/metrics endpoint

The server workflow:

#. start background controllers and watch cluster state
#. reconcile periodic address-pool and firewall jobs
#. await request init
#. allocate and respond with a request id
#. collect netns FD, CNI data and env variables from all the communication sockets
#. set up the container network
#. send the CNI response to the plugin

.. image:: _images/CNI-plugin-flow.svg
   :target: _images/CNI-plugin-flow.svg

Container: strongswan (alpha)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* Runs ``charon`` for IKEv2 authentication, key exchange, and rekeying.
* Shares a Pod-local VICI Unix socket with the node agent. The PSK Secret is
  mounted only in the strongSwan container.
* Installs ESP states and policies in the host network namespace. Linux XFRM
  encrypts packets; FRR still handles EVPN independently.

Controller flow
---------------

The server keeps node state synchronised with background controllers:

* `NamespaceController` watches namespaces and triggers namespace lifecycle hooks.
* `VRFController` watches `VRFDomain` objects, creates or removes VRFs and VXLAN-backed bridges, and reconciles firewall rules.
* `VRFNodeConfigController` watches `VRFNodeConfig` and refreshes BGP peering. The `VRFController` reads VTEP interface settings when it reconciles a domain.
* `VRFRoutingPolicyController` watches `VRFRoutingPolicy` and applies routing policy rules.
* `CNIConfigSelectionController` watches `CNIConfigSelection/default` and applies the selected CNI config on each node.
* ``IPSecController`` watches ``IPSecPolicy`` and reconciles IKE profiles and
  CHILD SAs through VICI. Node changes also trigger reconciliation. CNI
  readiness does not wait for IPsec peers. See :ref:`ipsec`.

The server also has managers:

* `AddressPool` handles allocation, reconciliation, and garbage collection of pod address blocks.
* `FirewallManager` owns the nftables setup and per-VRF NAT and marking rules.

CM flow
-------

The `pyroute2-cm` deployment provides cluster bootstrap for config CRDs:

* watches and reconciles `CNIConfig` resources
* creates `CNIConfigSelection/default` at startup if it is missing
* creates the system `VRFDomain` at startup if its configured name is missing, using values from `server-config`
* creates the shared ``strongswan-psk`` Secret at startup if it does not
  already exist, even when IPsec policy enforcement is disabled
* keeps default/control-plane bootstrap logic out of the node-local privileged CNI daemon
