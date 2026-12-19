# Linux boot service and field checks

These scripts install the VPN as a systemd service and check a link between two PCs. They publish nothing, upload nothing and do not change the VPN's mandatory Rosenpass setup.

## Install once, run at boot

Stop any manually running `snout up`. Build as an ordinary user, then install:

```sh
cargo build --release -p snoutwire
sudo sh contrib/install-service.sh target/release/snout
```

This installs `/usr/local/bin/snout` and `/etc/systemd/system/snoutwire.service`. If `/etc/snoutwire` is not initialized, the installer runs `snout init` and prints the new group secret once; save it privately.

On the other PC, pass the group secret over stdin:

```sh
chmod 600 shared-secret.txt
sudo sh contrib/install-service.sh target/release/snout --join < shared-secret.txt
```

The secret never appears in command arguments or the unit, and state is never copied between PCs. Existing identities are validated and kept. The installer refuses to replace an initialized group with `--join`, to update a running service, or to overwrite a differing unit. A partial or invalid identity is an error, not a reason to generate a new one.

```sh
sudo systemctl status snoutwire.service
sudo journalctl -u snoutwire.service -f
sudo systemctl stop snoutwire.service
```

`active (running)` is not proof of a connection; look for peer `UP` and working tunnel traffic. If networking comes up late, discovery and exchanges keep retrying.

The service runs `snout up --dir /etc/snoutwire --resolved`, so the host resolves peers as `<name>.snout` through systemd-resolved (see [Names](../bins/snoutwire/README.md#names)); without systemd-resolved, the VPN still runs and logs a warning. On failure it restarts after 5 s, at most five starts in five minutes. Before `systemctl reset-failed`, check the journal and the worker log, `/etc/snoutwire/ipfs/snoutwire.log`. A normal stop kills the control group, and the IPFS worker also dies if the VPN is killed.

The unit limits capabilities to CAP_NET_ADMIN and CAP_NET_BIND_SERVICE (for the resolver on port 53 of the tunnel address), sets no-new-privileges, keeps the filesystem read-only except the app state and IPv6 interface sysctls, hides home directories, allows only the TUN device and blocks namespace creation. The app drops its own capabilities after setup ([Privileges](../bins/snoutwire/README.md#the-easy-vpn)), and the IPFS worker's Landlock sandbox needs Linux 6.2 or newer ([the worker](../crates/snoutwire-ipfs/README.md#the-worker)). The unit still runs as UID 0, because the IPv4-only TUN setup writes a root-owned interface sysctl; this is not separate-UID isolation. See [Security](../doc/security.md).

To add `--ipv6`, `--bootstrap`, `--port` or other `snout up` options, override `ExecStart` in a drop-in (`sudo systemctl edit snoutwire.service`). Never put the group secret in the unit. IPv4 stays the default.

### Safe staging and validation scope

```sh
mkdir -p target/service-stage
sh contrib/install-service.sh --stage target/service-stage target/release/snout
```

Staging needs no root and touches no identity, account or live service. Tests check staging, file modes, argument refusals and `systemd-analyze verify` in an isolated synthetic root. Namespace tests exercise real TUN and IPFS worker startup, restrictions, recovery and the field script. No test installs a host service, so a full systemd-managed boot on an independent PC is untested.

## Running a hub

Nodes normally find each other through the public IPFS bootstrap nodes and DHT, or mDNS on a LAN. A hub replaces the public network: a `snout` IPFS node your nodes bootstrap from. Besides the DHT, relay circuits and pubsub forwarding described in [Hubs](../crates/snoutwire-ipfs/README.md#hubs), it answers AutoNAT probes. Nodes that can reach each other only through IPFS circuits need a hub: public relays cannot carry a Rosenpass public key.

Run it where the nodes can reach it, with inbound TCP and UDP open on port 4001:

```sh
snout hub --dir /var/lib/snoutwire-hub
```

`--dir` holds the hub identity and must be writable. `--port` sets the TCP and QUIC port. `--bootstrap MULTIADDR` joins another hub; without it the hub stands alone. It runs until SIGINT or SIGTERM and prints `peer ID`, then one `listen ADDRESS/p2p/ID` line per address. Pass a reachable one to `snout up`:

```sh
sudo snout up --bootstrap /ip4/HUB_IP/tcp/4001/p2p/PEER_ID
```

`--bootstrap` can be repeated and replaces the public bootstrap nodes; mDNS still works on a LAN. For the service, run `sudo systemctl edit snoutwire.service` and add:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/snout up --dir /etc/snoutwire --bootstrap /ip4/HUB_IP/tcp/4001/p2p/PEER_ID
```

A hub cannot read VPN messages, which are sealed. It sees which peers connect, the topic hashes and the traffic volume.

## Independent-PC field check

Once both PCs report their peers UP, run this on **both**, with the other PC's tunnel IPv4 address (this one is an example):

```sh
sudo sh contrib/field-check.sh 10.170.12.34 snout0
```

The script prints the binary and kernel versions and the chosen interface, address and route, then sends five full-MTU IPv4 pings within 12 s. Route lookup and ping are forced onto the given TUN device, never the physical default route. It reads no secrets and contacts no public service. `SNOUT_BIN=/path/to/snout` selects an uninstalled build. The output shows interface and address details; review it before sharing. Nothing is uploaded.

In a report, record the app commit and kernel version, hub or public IPFS, time to peer UP, both field-check results, recovery times, and whether debug logs show direct or port-zero relay sessions. Never include `group.secret`, private keys or the `ipfs/` repository.

Before claiming broad plug-and-play reachability, run this matrix on real independent machines:

| Environment/action | Required observation |
|---|---|
| Same LAN, IPv4 only | Automatic discovery; bidirectional 1500-byte IP traffic. |
| Different home routers | Automatic discovery; direct or authenticated relay traffic without port forwards. |
| Cellular/CGNAT on one side | Record actual reachability/path; no claim based only on local masquerading labs. |
| Restrictive firewall permitting only IPFS | Relay carries traffic; a usable pubsub path is still required. |
| Kill/restart app; reboot either PC | No orphan IPFS worker or TUN; saved identity reconnects automatically. |
| Block/restore direct tunnel UDP | Relay fallback followed by direct recovery; repeat both field checks. |
| LAN discovery application on the TUN | UDP group broadcast or multicast joined on the VPN interface reaches the other PC. |
| `--ipv6` explicitly enabled on both | IPv4 still works; IPv6 unicast works without enabling it by default elsewhere. |

Public relay availability and independent-PC and CGNAT operation are not yet validated; universal NAT traversal is not claimed. The field script measures reachability, not throughput; see [Performance](../doc/performance.md).
