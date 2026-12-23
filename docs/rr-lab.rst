.. rr-lab:

.. container:: rightside

   .. image:: _images/CNI-quickstart.svg
      :target: _images/CNI-quickstart.svg

Route Reflector Lab Guide
=========================

In this guide, we will:

#. install the CNI in a fresh Kubernetes cluster
#. configure nodes to use external route reflectors
#. create a tenant VRF
#. announce a prefix from the provider network to the VRF

This quickstart walks through the setup from a fresh test cluster to a
tenant VRF with an imported EVPN route. It verifies route propagation and
installation, not end-to-end workload connectivity.

Contents
--------

* :ref:`quickstart-prerequisites`
* :ref:`quickstart-install-cni`
* :ref:`quickstart-list-crds`
* :ref:`quickstart-access-vtysh`
* :ref:`quickstart-route-reflectors`
* :ref:`quickstart-tenant-vrf`
* :ref:`quickstart-inject-routes`

Components involved
-------------------

.. list-table::
   :header-rows: 1

   * - Component
     - Role
     - Where it runs
     - Document anchors
   * - CNI plugin
     - Reconciles networking state, runs BGP and EVPN control-plane
     - In the Kubernetes cluster as a `daemonset`
     - :ref:`quickstart-install-cni`, :ref:`quickstart-access-vtysh`
   * - Route reflector
     - Aggregates BGP sessions for the cluster
     - Outside the Kubernetes node
     - :ref:`quickstart-route-reflectors`
   * - `VRFDomain`
     - Defines the tenant VRF template and address pool
     - Cluster-scoped CRD
     - :ref:`quickstart-list-crds`
   * - `IPBlock`
     - Represents a node-local allocation from the shared prefix
     - Cluster-scoped CRD
     - :ref:`quickstart-list-crds`
   * - `VRFNodeConfig`
     - Binds a node to the BGP setup and local interface
     - Cluster-scoped CRD
     - :ref:`quickstart-route-reflectors`
   * - Tenant workload
     - Set of pods and services representing the tenant's cloud-native workload
     - In the tenant namespace
     - :ref:`quickstart-tenant-vrf`

.. _quickstart-prerequisites:

Prerequisites
-------------

If you do not have a fresh Kubernetes cluster available, you can use
the test script from the `pyroute2-cni` CI to start and set up an
Ubuntu VM and a test cluster.

On the host system, you should have the following:

Utilities:

* bash
* tee
* curl
* jq
* opentofu

Additional dependencies:

* Ubuntu provisioning
  * ssh-keygen
  * ansible
* Talos provisioning
  * kubectl
  * talosctl (optional)

Services and resources:

* working libvirt / KVM
* 2×30 GB disk space for the VMs
* 2×4 GB memory for the VMs
* internet access

Install the VM
~~~~~~~~~~~~~~

This step bootstraps the example environment used throughout the rest of the
guide. When it succeeds, you should have a ready-to-use test cluster, SSH
credentials for Ubuntu or Talos client credentials, and a kubeconfig under
`vm-test`.

.. code-block::

    # clone the repo
    git clone https://github.com/svinota/pyroute2-cni.git && cd pyroute2-cni

    # install the VM
    make vm

    # setup env
    . env.sh

Ubuntu 26 remains the default. To create a Talos v1.14.0 cluster with
Kubernetes v1.37.0 instead:

.. code-block:: bash

    make vm noxconfig='{"platform":"talos"}'
    . env.sh

As an alternative to creating a persistent lab with ``make vm``, you can
run ``make test``, which runs unit and mock tests, then installation and
functional tests with the ``0.5`` CRD bundle and ``dev`` overlay. This provisions
a fresh cluster and destroys it after successful completion; it is not a
subsequent step in this lab. A failed run can leave the environment intact
for debugging.

Run ``make clean`` before running ``make vm`` or ``make test`` if an
environment already exists, even when using the same platform.

The script takes several minutes to run: it downloads the VM base image,
starts the VM, and runs scripts there to set up the system and install
Kubernetes. The output of the script is itself usable as a shell script: it
exports `NODE_IP` and `KUBECONFIG`, plus `TALOSCONFIG` for Talos. You can
simply source it with `. env.sh`, and then use `kubectl` against the test cluster.

After this step, you should have a two-node Ubuntu 26.04 Kubernetes cluster
installed, but without any CNI. Installation logs, kubeconfig, and SSH keys
are located in the `vm-test` directory. Also, the script creates a `tmp`
directory where it downloads the VM base image; if you do not remove it, it
will be used as the image cache.

For Ubuntu, OpenTofu creates the VMs, then the script generates
``vm-test/inventory.json`` and runs Ansible to prepare and bootstrap
the Kubernetes control planes. Ansible execution is logged to
``vm-test/ansible.log``.

For Talos, OpenTofu installs the OS, applies both control-plane
configurations, bootstraps the cluster, and retrieves its credentials.
Ansible and SSH keys are not used. ``vm-test/kubeconfig`` retains its
existing location, and ``vm-test/talosconfig`` is exported through
``TALOSCONFIG`` in ``env.sh``.

Both platforms initially have no CNI. Provisioning waits for node
registration, not Kubernetes node readiness.

Secrets and Terraform state are stored under ``vm-test``. Use ``make clean``
before deleting that directory so the VMs and storage pool are removed
before their state is discarded.

You can use the SSH keys to access the VM shell when running Ubuntu:

.. code-block::

    $ . env.sh
    $ ssh -i vm-test/id-cni-test ubuntu@${NODE_IP}
    ...
    ubuntu@cni-test:~$

Or use `kubectl` to access the Kubernetes API:

.. code-block::

    $ . env.sh
    $ kubectl get nodes
    NAME         STATUS     ROLES           AGE     VERSION
    cni-test-0   NotReady   control-plane   2m28s   v1.37.2
    cni-test-1   NotReady   control-plane   13s     v1.37.2

    $ kubectl get pods -A
    NAMESPACE     NAME                               READY   STATUS    RESTARTS   AGE
    kube-system   coredns-589f44dc88-m8m5n           0/1     Pending   0          4m11s
    kube-system   coredns-589f44dc88-t9ztr           0/1     Pending   0          4m11s
    kube-system   etcd-cni-test                      1/1     Running   0          4m17s
    kube-system   kube-apiserver-cni-test            1/1     Running   0          4m17s
    kube-system   kube-controller-manager-cni-test   1/1     Running   0          4m17s
    kube-system   kube-proxy-nwnzp                   1/1     Running   0          4m11s
    kube-system   kube-scheduler-cni-test            1/1     Running   0          4m17s

As you can see, the `coredns` pods are in the `Pending` state; this is because
there is no CNI installed yet.

.. _quickstart-install-cni:

Install CNI
-----------

Follow the :ref:`stable installation instructions <standard-kubernetes-install>`,
then wait for the CNI pods to become ready:

.. code-block::

    kubectl -n pyroute2-cni wait --for=condition=Ready pods --all

.. _quickstart-list-crds:

List the CRDs
-------------

At startup, the config manager creates the system `VRFDomain` if its
configured name is missing. It uses values from the `server-config`
ConfigMap, including the pod network prefix and IPBlock size:

.. code-block::

    $ kubectl get vrfdomains -o yaml
    apiVersion: v1
    items:
    - apiVersion: cni.pyroute2.org/v1alpha1
      kind: VRFDomain
      metadata:
        name: vrf-42
        ...
      spec:
        attachments:
        - port: 4789
          type: l3vni
          vni: 42
        ipblocklen: 26
        prefix: 10.244.0.0
        prefixlen: 16
        table: 42
        vrf: 42
    kind: List
    metadata:
      resourceVersion: ""

`ipblocklen` is the prefix length used to divide the common prefix (`prefix`,
`prefixlen`) into subranges.

`IPBlock` is the per-node allocation created from the shared prefix. The CNI
automatically allocates `IPBlocks` for the subranges and announces them for
the node they are set up on:

.. code-block::

    $ kubectl get ipblocks -o yaml
    apiVersion: v1
    items:
    - apiVersion: ipam.pyroute2.org/v1alpha1
      kind: IPBlock
      metadata:
        name: vrf-42-10-244-0-0-26
        ...
      spec:
        cidr: 10.244.0.0/26
        nodeName: cni-test-0
        vrfTable: 42
      status:
        allocated: 3
        allocations:
          10.244.0.1: gateway
          10.244.0.2: 9c9567d8-fd38-45ef-956c-b7624d667b85
          10.244.0.3: 20bad6ec-5a5f-4801-97d7-bb2243eb2357
        capacity: 62
    kind: List
    metadata:
      resourceVersion: ""

.. _quickstart-access-vtysh:

Access vtysh
------------

Every CNI pod has its own FRR instance, and you can access the integrated
FRR shell `vtysh`, which is the quickest way to inspect the control-plane
state on the node.

.. code-block::

    $ kubectl -n pyroute2-cni exec -ti daemonsets/pyroute2-cni -c frr -- vtysh

    cni-test-0#

Use ``show version`` to check the running FRR version. You can also inspect
VRFs, BGP status, and routes:

.. code-block::

    cni-test-0# show evpn vni
    VNI        Type VxLAN IF              # MACs   # ARPs   # Remote VTEPs  Tenant VRF
    42         L3   l3vx-42               1        1        n/a             vrf-42

There will be one neighbor visible, because there are two nodes in the
cluster:

.. code-block::

    cni-test-0# show bgp summary

    IPv4 Unicast Summary (VRF default):
    BGP router identifier 192.168.124.47, local AS number 65000 vrf-id 0
    BGP table version 0
    RIB entries 1, using 192 bytes of memory
    Peers 1, using 717 KiB of memory
    Peer groups 1, using 64 bytes of memory

    Neighbor        V         AS   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State/PfxRcd   PfxSnt Desc
    192.168.124.217 4      65000         7         7        0    0    0 00:02:38            0        0 N/A

    Total number of neighbors 1

    L2VPN EVPN Summary (VRF default):
    BGP router identifier 192.168.124.47, local AS number 65000 vrf-id 0
    BGP table version 0
    RIB entries 3, using 576 bytes of memory
    Peers 1, using 717 KiB of memory
    Peer groups 1, using 64 bytes of memory

    Neighbor        V         AS   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State/PfxRcd   PfxSnt Desc
    192.168.124.217 4      65000         7         7        0    0    0 00:02:38            1        1 N/A

    Total number of neighbors 1

But if you have a cluster with multiple nodes, then you'll see the BGP mesh
by default.

.. _quickstart-route-reflectors:

Set up Route Reflectors
-----------------------

BGP mesh is simple, but not scalable. To set up larger networks, it is
better to use route reflectors to aggregate the BGP sessions. It is better to
have two or more RRs, but for testing purposes we will set up one.

.. note:: `RR` here means route reflector.

Adjust the example configuration to match your topology. The examples use
``192.168.124.47`` for ``cni-test-0``, ``192.168.124.217`` for ``cni-test-1``,
and ``192.168.124.1`` for the RR host's libvirt bridge. Set the node peer
addresses in ``examples/frr/frr.conf`` and the node addresses and interface
names in ``examples/vrfnodeconfig.yaml``. If the RR address differs, update
``bgp router-id`` in ``frr.conf``, both nodes' ``routeReflectors`` lists, and
the local VXLAN address in ``examples/frr/create-vrf.sh``.

Start the standalone RR with the same FRR image tag (``0.3.11``) as the
stable ``0.5.0`` overlay:

.. code-block::

    # Ubuntu / docker run:
    docker run --rm -d -v ./examples/frr/:/etc/frr --privileged --network host --name frr ghcr.io/svinota/pyroute2-frr:0.3.11

    # Fedora / podman run:
    sudo podman run --rm -d -v ./examples/frr/:/etc/frr:Z --privileged --network host --name frr ghcr.io/svinota/pyroute2-frr:0.3.11

Once the FRR daemons are ready, load the mounted configuration explicitly.
Unlike the Kubernetes sidecar, the standalone RR has no CNI process to
request a reload:

.. code-block:: bash

    # Docker:
    docker exec frr vtysh -b

    # Podman:
    sudo podman exec frr vtysh -b

Alternatively, you can use your existing BGP routers, but then adjust
your setup accordingly in order to inject prefixes.

Now it's time to configure Kubernetes nodes to use our RR. Adjust and apply
the VRFNodeConfig from examples:

.. warning::

    For this lab, use your node IP address for both `routerId` and
    `interfaces[].local`, and place the RR address in `routeReflectors[]`.

    These fields have different purposes: `routerId` sets the BGP router
    ID and is also used as the peer address by nodes using full-mesh
    discovery; `interfaces[].local` sets the VXLAN VTEP address.
    Neither field configures BGP `update-source`.

.. code-block::

    $ cat ./examples/vrfnodeconfig.yaml
    ---
    apiVersion: cni.pyroute2.org/v1alpha1
    kind: VRFNodeConfig
    metadata:
      name: cni-test-0
    spec:
      nodeRef:
        name: cni-test-0
      routerId: 192.168.124.47
      routeReflectors:
        - 192.168.124.1
      interfaces:
        - name: enp1s0
          local: 192.168.124.47
    ---
    apiVersion: cni.pyroute2.org/v1alpha1
    kind: VRFNodeConfig
    metadata:
      name: cni-test-1
    spec:
      nodeRef:
        name: cni-test-1
      routerId: 192.168.124.217
      routeReflectors:
        - 192.168.124.1
      interfaces:
        - name: enp1s0
          local: 192.168.124.217
 
The `VRFNodeConfig` declares the local interface for VXLAN. Route reflectors
are optional; if none are specified, the CNI builds a BGP mesh within the
cluster.

.. code-block::

    $ kubectl apply -f ./examples/vrfnodeconfig.yaml
    vrfnodeconfig.cni.pyroute2.org/cni-test-0 unchanged
    vrfnodeconfig.cni.pyroute2.org/cni-test-1 configured

    $ kubectl get vrnc
    NAME         ROUTERID          ROUTEREFLECTORS   INTERFACES   ACCEPTED   READY
    cni-test-0   192.168.124.47    1                 1            true       true
    cni-test-1   192.168.124.217   1                 1            true       true

You can see a short summary of the node config: how many interfaces are
defined there, how many route reflectors it is using, and whether it is
applied to the system.

Let's check the BGP summary on the node:

.. code-block::

    $ kubectl -n pyroute2-cni exec daemonsets/pyroute2-cni -c frr -- vtysh -c "show bgp summary"

    IPv4 Unicast Summary (VRF default):
    BGP router identifier 192.168.124.47, local AS number 65000 vrf-id 0
    BGP table version 0
    RIB entries 1, using 192 bytes of memory
    Peers 1, using 717 KiB of memory
    Peer groups 1, using 64 bytes of memory

    Neighbor        V         AS   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State/PfxRcd   PfxSnt Desc
    192.168.124.1   4      65000        12        11        0    0    0 00:07:15        NoNeg    NoNeg N/A

    Total number of neighbors 1

    L2VPN EVPN Summary (VRF default):
    BGP router identifier 192.168.124.47, local AS number 65000 vrf-id 0
    BGP table version 0
    RIB entries 3, using 576 bytes of memory
    Peers 1, using 717 KiB of memory
    Peer groups 1, using 64 bytes of memory

    Neighbor        V         AS   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State/PfxRcd   PfxSnt Desc
    192.168.124.1   4      65000        12        11        0    0    0 00:07:15            1        1 N/A

    Total number of neighbors 1

Here we see that the node has connected to the RR.

And for the RR:

.. code-block::

    $ sudo podman exec -ti frr vtysh -c "show bgp summary"

    L2VPN EVPN Summary (VRF default):
    BGP router identifier 192.168.124.1, local AS number 65000 vrf-id 0
    BGP table version 0
    RIB entries 3, using 576 bytes of memory
    Peers 2, using 1434 KiB of memory
    Peer groups 1, using 64 bytes of memory

    Neighbor        V         AS   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State/PfxRcd   PfxSnt Desc
    192.168.124.47  4      65000        12        14        0    0    0 00:08:07            1        2 N/A
    192.168.124.217 4      65000         9        12        0    0    0 00:05:26            1        2 N/A

    Total number of neighbors 2

.. _quickstart-tenant-vrf:

Set up tenant VRF
-----------------

Let's create a tenant VRF and bind a Kubernetes namespace to it. This is the
point where the tenant abstraction becomes visible in the cluster state.
The `VRFDomain` CRD describes the VRF, while `VRFDomainBinding` instructs the
CNI to attach pods in a namespace to a specific VRF:

.. code-block::

    $ kubectl create -f ./examples/vrfdomain.yaml
    vrfdomain.cni.pyroute2.org/vrf-200 created
    vrfdomainbinding.cni.pyroute2.org/vrf-200 created
    vrfroutingpolicy.cni.pyroute2.org/vrf-200-leak created

Deploy the tenant workload:

.. code-block::

    $ kubectl apply -f examples/tenant.yaml
    namespace/test-namespace created
    deployment.apps/test-deployment created
    service/test-service created

Check that L3 VRF `vrf-200` has appeared in the CNI BGP shell:

.. code-block::

    $ kubectl -n pyroute2-cni exec -ti daemonsets/pyroute2-cni -c frr -- vtysh
    ...
    cni-test-0# show evpn vni
    VNI        Type VxLAN IF              # MACs   # ARPs   # Remote VTEPs  Tenant VRF
    50200      L3   l3vx-50200            1        1        n/a             vrf-200
    42         L3   l3vx-42               1        1        n/a             vrf-42
    cni-test-0# 

.. _quickstart-inject-routes:

Inject routes
-------------

So far we have no working VRFs on the RR side, only FRR config for it. Note
`Tenant VRF: Unknown`. This confirms that the route reflector has the BGP
configuration, but the VRF itself still needs to be created on the host.

.. code-block::

    $ sudo podman exec -ti frr vtysh
    ...
    rr-01# show evpn vni
    VNI        Type VxLAN IF              # MACs   # ARPs   # Remote VTEPs  Tenant VRF
    50200      L3   None                  1        1        n/a             Unknown

First, start the VRF. The script will create `bridge`, `vxlan`, and `vrf`
interfaces, link them as FRR expects, set them up, and inject a route
in the VRF.

.. code-block::

    $ ./examples/frr/create-vrf.sh setup

Then check FRR, look at the `Tenant VRF` field:

.. code-block::

    $ sudo podman exec -ti frr vtysh
    ...
    rr-01# show evpn vni
    VNI        Type VxLAN IF              # MACs   # ARPs   # Remote VTEPs  Tenant VRF
    50200      L3   vxlan-200             2        2        n/a             vrf-200


Check the routes. The script `create-vrf.sh` injects the `1.2.3.0/24` prefix.
This is the route that the Kubernetes side should learn and later expose
inside the tenant VRF.

.. code-block::

    $ sudo podman exec -ti frr vtysh
    ...
    rr-01# show bgp l2vpn evpn route
    BGP table version is 1, local router ID is 192.168.124.1
    Status codes: s suppressed, d damped, h history, * valid, > best, i - internal
    Origin codes: i - IGP, e - EGP, ? - incomplete
    EVPN type-1 prefix: [1]:[EthTag]:[ESI]:[IPlen]:[VTEP-IP]:[Frag-id]
    EVPN type-2 prefix: [2]:[EthTag]:[MAClen]:[MAC]:[IPlen]:[IP]
    EVPN type-3 prefix: [3]:[EthTag]:[IPlen]:[OrigIP]
    EVPN type-4 prefix: [4]:[ESI]:[IPlen]:[OrigIP]
    EVPN type-5 prefix: [5]:[EthTag]:[IPlen]:[IP]

       Network          Next Hop            Metric LocPrf Weight Path
                        Extended Community
    Route Distinguisher: 0.0.0.0:2
    *> [5]:[0]:[24]:[1.2.3.0]
                        192.168.124.1            0         32768 ?
                        ET:8 RT:65000:200 Rmac:c6:23:4a:d0:c4:f3
    Route Distinguisher: 10.150.0.1:3
    *>i[5]:[0]:[26]:[10.150.0.0]
                        192.168.124.217          0    100      0 ?
                        RT:65000:200 ET:8 Rmac:32:91:8a:3b:9e:88
    Route Distinguisher: 10.150.0.65:3
    *>i[5]:[0]:[26]:[10.150.0.64]
                        192.168.124.47           0    100      0 ?
                        RT:65000:200 ET:8 Rmac:3e:67:df:83:fa:22
    Route Distinguisher: 10.244.0.1:2
    *>i[5]:[0]:[26]:[10.244.0.0]
                        192.168.124.47           0    100      0 ?
                        RT:65000:42 ET:8 Rmac:ba:2a:f0:a8:22:39
    Route Distinguisher: 10.244.0.65:2
    *>i[5]:[0]:[26]:[10.244.0.64]
                        192.168.124.217          0    100      0 ?
                        RT:65000:42 ET:8 Rmac:7e:e7:81:30:f1:f5

    Displayed 5 prefixes (5 paths)

Here we see the route. But let's check it on the Kubernetes side:

.. code-block::

    $ kubectl -n pyroute2-cni exec -ti daemonsets/pyroute2-cni -c frr -- vtysh
    ...
    cni-test-0# show ip route vrf vrf-200
    Codes: K - kernel route, C - connected, S - static, R - RIP,
           O - OSPF, I - IS-IS, B - BGP, E - EIGRP, N - NHRP,
           T - Table, v - VNC, V - VNC-Direct, A - Babel, F - PBR,
           f - OpenFabric,
           > - selected route, * - FIB route, q - queued, r - rejected, b - backup
           t - trapped, o - offload failure

    VRF vrf-200:
    B>* 1.2.3.0/24 [200/0] via 192.168.124.1, l3br-200 onlink, weight 1, 00:02:38
    B>* 10.150.0.0/26 [200/0] via 192.168.124.217, l3br-200 onlink, weight 1, 00:04:27
    C>* 10.150.0.64/26 is directly connected, l3br-200, 00:04:27

The RR advertised ``1.2.3.0/24`` as an EVPN type-5 route, and the Kubernetes
node installed it in ``vrf-200``. This verifies route propagation and
installation; the script does not create a destination in that subnet.
To test end-to-end reachability, provision a provider-side destination in
the prefix with a return route to the tenant pod subnet, then connect to it
from a pod in ``test-namespace``.

Troubleshooting
---------------

* a VM starts to fail: all the logs are in the `vm-test` directory; once
  done with the debugging, feel free to clean up the workspace with any
  started VMs using `make clean`; then you can try again

* `bgpd` and/or `zebra` don't start on the RR side in the container: in
  some setups you have to start them under root; also LSM/AppArmor can
  affect signals delivery between FRR daemons, you can see that in `dmesg`

* `podman` starts the container, but doesn't mount the `/etc/frr` directory:
  don't forget `:Z` in the volume mount argument, if you are using SELinux.

* RR and VM don't see each other: if you are using multiple libvirt networks,
  make sure that the RR address is the bridge address for the corresponding
  network.
