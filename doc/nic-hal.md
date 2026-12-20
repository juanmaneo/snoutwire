# OS network adapters

Snoutwire uses the operating system's network interfaces and standard kernel drivers, so hardware support follows the OS. There is no separate NIC support list, and nothing extra to install: no vendor SDKs, userspace NIC drivers, device bindings, BPF programs, hardware queue settings, flow-steering rules or C and C++ build steps.

## Layering and framing

- `snoutwire-nic-hal` (safe Rust): endpoint traits, bounded in-memory ports, and Linux/FreeBSD OS adapters. OS calls and platform-specific behavior stay behind this crate.
- `snoutwire-nic-drivers` is a compatibility facade that re-exports the endpoints from `snoutwire-nic-hal`.
- The tunnel in `bins/snoutwire/src/build.rs` owns one TUN endpoint (inner side) and one UDP endpoint (outer side). The frame pool belongs to the tunnel, not to an endpoint.

Each call moves one L3 packet; nothing on the path carries or expects a link-layer header. The TUN device is a layer-3 device, so the kernel exchanges IP packets without Ethernet headers. Outer UDP payloads carry the tunnel fragments after encryption, protection and tagging. Heartbeat probes and echoes use the same pipeline, so there is no separate heartbeat socket.

Lengths are checked at the boundary. An inner packet is accepted only if it is at most `fragmenter.max_datagram` bytes and its IPv4 or IPv6 length fields match its size. An outer datagram longer than `MAX_FRAME_LEN` (9600 bytes) is dropped. Drops are counted in the `dropped` metric of the live snapshot.

## Available adapters

| Endpoint | Implementation | Availability |
|---|---|---|
| `UdpEndpoint` | Connected nonblocking UDP socket | Always compiled; binds `tunnel.listen` |
| `UdpMesh` | Unconnected nonblocking UDP socket for many peers | Always compiled; binds the address it is given |
| `TunEndpoint` | Linux TUN through `tappers`; FreeBSD TUN through `/dev/tunN` and `ifconfig` | Linux needs `CAP_NET_ADMIN`; FreeBSD needs permission to create/configure interfaces |
| `MemoryPort` | Bounded in-process queues | Always compiled; for tests |

The constructor signatures are in the [`snoutwire-nic-hal` README](../crates/snoutwire-nic-hal/README.md). `snout run` uses `UdpEndpoint::open` and `TunEndpoint::open`, with `mtu` set to `fragmenter.max_datagram`. The easy VPN (`snout up`) uses `UdpMesh::bind` and `open_ipv4` or `open_dual` on Linux.

`UdpEndpoint::open` binds `listen` and connects to `peer`. The connection limits which addresses the socket receives from; the tunnel still authenticates every packet.

`TunEndpoint` constructors create a new device exclusively, set its MTU, assign addresses, then bring it up. An existing interface is refused, never reused or reconfigured. An empty name or invalid prefix returns `InvalidInput`. Linux uses `snout0` by default and the `tappers` adapter; FreeBSD uses canonical `tunN` names (default `tun0`) and creates/destroys the interface through native tools. For IPv4 subnets below `/32`, FreeBSD adds an explicit route through the TUN; Linux leaves routing to the host. `open` takes one IPv4 or IPv6 address and `open_dual` one of each. IPv4-only setup disables automatic IPv6 configuration using the platform's native mechanism.

### UDP endpoint

Receive is nonblocking. It reads into a 65536-byte scratch buffer first, so a datagram larger than the caller's buffer is consumed and returns `InvalidData` rather than being truncated. A short send returns `WriteZero`. After an ICMP refusal from the peer, a later send returns `ConnectionRefused`; the tunnel treats that as fatal, and `snout run` stops.

### UDP mesh

`UdpMesh` is a UDP socket with no connected peer, implementing `AddressedEndpoint`. Receives and short sends behave as for `UdpEndpoint`. Nothing restricts senders, so the caller must authenticate every datagram.

### TUN endpoint

Receive returns one IP packet per call. A short write returns `WriteZero`. If the device cannot be created, the OS error is returned; there is no fallback to another endpoint. No routes are configured, so the host routing table decides which packets reach the device.

## Datagram endpoints and memory ports

`DatagramEndpoint` is the boundary the tunnel polls. Calls are nonblocking, and a successful `send` consumes exactly one datagram. Implementations report short writes and oversized receives as errors, never truncating; every error is a plain `std::io::Error`. `AddressedEndpoint` has the same rules, with `receive_from` also returning the sender's address and `send_to` naming the destination.

- Each `Tunnel::step` polls each endpoint for at most 32 datagrams (`POLL_BUDGET`); the supervisor sleeps 1 ms (`SUPERVISOR_TICK`) between steps.
- A receive returning `WouldBlock` or `Interrupted` ends that poll.
- An outer receive returning `InvalidData` drops the datagram.
- A send returning `WouldBlock` or `Interrupted` drops the frame.
- Any other error ends `snout run` with a failure exit.

`MemoryPort::pair(capacity)` cross-connects two bounded ports, each queue holding `capacity` datagrams (at least one). `MemoryPort::handle()` returns a `MemoryHandle`: `inject` queues a datagram for the port to receive, `drain` takes everything the port has sent, and `rx_pending` counts datagrams waiting to be received. Errors: `InvalidInput` for a datagram over 65535 bytes, `WouldBlock` for a full queue, and `InvalidData` for a receive buffer that is too small (the datagram is consumed). Memory ports are not a real network; tests build a tunnel on them with `Tunnel::with_endpoints`.

## Pool allocation

`Tunnel` allocates its frame pool with `FramePool::allocate(general.frame_pool)`, and the pool lives as long as the tunnel. `general.frame_pool` is 1024 to 65536 slots, 4096 by default. Each slot is 12288 bytes: `HEADROOM` (128) plus `MAX_FRAME_LEN` (9600), rounded up to three 4096-byte pages. When no slot is free, the frame is dropped; the tunnel keeps running.

## Testing

```sh
cargo test -p snoutwire-nic-hal -p snoutwire-nic-drivers
cargo xtask network-test
```

`network-test` runs the portable endpoint tests, passing on any arguments after `--`. The UDP tests (`tests/udp.rs`) use loopback sockets. Linux TUN tests (`tests/tun.rs`) use user and network namespaces when available; FreeBSD TUN tests (`tests/tun_freebsd.rs`) create real interfaces and therefore require root and a FreeBSD host. Unit tests cover short writes, prefix validation and platform setup calculations. The memory-port tests cover the in-process endpoints.

## Limitations and deployment

- OS-specific endpoint operations are isolated in `snoutwire-nic-hal`; Linux TUN tests need namespaces, while FreeBSD TUN tests need a privileged native host.
- The native FreeBSD TUN/UDP adapters are implemented, but the easy VPN (`snout up`) is still Linux-only: FreeBSD capability-mode confinement cannot support the current libp2p worker's outbound networking, DNS and interface monitoring. FreeBSD currently fails closed before setup rather than running an unsandboxed worker.
- On FreeBSD, `snout cores` conservatively treats each usable logical CPU as a separate candidate; it does not currently group SMT siblings.
- Creating a TUN device needs the privileges the OS requires; without them `snout run` does not start.
- The TUN MTU is `fragmenter.max_datagram`, between 64 and 9600 bytes.
- The [in-process measurements](performance.md) exclude these endpoints, sockets and the real IPFS transport, so they give no network or line-rate figure. Throughput and latency including devices are still to be measured.
