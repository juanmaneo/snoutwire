# snoutwire-nic-drivers

OS network endpoints behind the `snoutwire-nic-hal` traits: a connected UDP
socket, an unconnected UDP socket for many peers, and a layer 3 TUN device from
the `tappers` crate. Their behaviour, errors, limitations and tests are in
[doc/nic-hal.md](../../doc/nic-hal.md#available-adapters).

| Endpoint | Trait | Constructor | Requirement |
|---|---|---|---|
| `UdpEndpoint` | `DatagramEndpoint` | `open(listen, peer)` | Permission to bind `listen`; the socket is connected to `peer` |
| `UdpMesh` | `AddressedEndpoint` | `bind(listen)` | Permission to bind `listen`; the socket is not connected |
| `TunEndpoint` | `DatagramEndpoint` | `open(name, address, prefix, mtu)`, `open_ipv4(name, address, prefix, mtu)`, `open_dual(name, address, prefix, address_v6, prefix_v6, mtu)` | The OS privilege for creating a TUN device |

**Structure.** `src/lib.rs` is the only source file. It has
`#![forbid(unsafe_code)]`; the crate has no Cargo features and no build script.

```sh
cargo test -p snoutwire-nic-drivers -p snoutwire-nic-hal
cargo xtask network-test
```
