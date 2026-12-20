# snoutwire-nic-drivers

Compatibility re-exports for the OS network endpoints implemented in
`snoutwire-nic-hal`: connected and unconnected UDP sockets, and a layer 3 TUN
device. Platform setup, behavior, limitations and tests are documented in
[doc/nic-hal.md](../../doc/nic-hal.md#available-adapters).

| Endpoint | Trait | Constructor | Requirement |
|---|---|---|---|
| `UdpEndpoint` | `DatagramEndpoint` | `open(listen, peer)` | Permission to bind `listen`; the socket is connected to `peer` |
| `UdpMesh` | `AddressedEndpoint` | `bind(listen)` | Permission to bind `listen`; the socket is not connected |
| `TunEndpoint` | `DatagramEndpoint` | `open(name, address, prefix, mtu)`, `open_ipv4(name, address, prefix, mtu)`, `open_dual(name, address, prefix, address_v6, prefix_v6, mtu)` | The OS privilege for creating a TUN device |

**Structure.** `src/lib.rs` only re-exports the HAL endpoints. It has
`#![forbid(unsafe_code)]`; the crate has no platform dependencies or build script.

```sh
cargo test -p snoutwire-nic-drivers -p snoutwire-nic-hal
cargo xtask network-test
```
