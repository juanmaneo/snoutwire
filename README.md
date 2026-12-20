![Snoutwire](doc/assets/snoutwire.png)

# Snoutwire

<a href="https://github.com/juanmaneo/snoutwire/actions/workflows/ci.yml"><img src="https://github.com/juanmaneo/snoutwire/actions/workflows/ci.yml/badge.svg?branch=main" alt="Tests passing" /></a>

> [!WARNING]
> **Work in progress.** Nothing here is stable yet: APIs, layout, and behavior can change at any time.

Snoutwire is a peer-to-peer VPN for Linux, with FreeBSD support in progress. On Linux, nodes discover
each other through IPFS and establish encrypted tunnels after a mandatory post-quantum key exchange.
If direct UDP is blocked, Snoutwire can relay encrypted traffic through IPFS circuits.

The FreeBSD HAL has a native TUN adapter, but the easy VPN (`snout up`) remains unavailable there
until the IPFS worker can be confined without weakening its Linux sandbox guarantees. It fails
explicitly rather than running an unsandboxed worker.

Each node gets an IPv4 address; IPv6 is optional. Connections
depend on available relays and network firewall rules.

## Quick start

Build `snout` with Rust/Cargo. It is a single binary: IPFS runs inside it, in a sandboxed
worker process. The easy VPN currently requires Linux 6.2 or newer (Landlock).

```sh
cargo build --release -p snoutwire
```

On the first computer, create a node identity and start the VPN:

```sh
sudo target/release/snout init
sudo target/release/snout up
```

`init` prints a group secret. Share it securely with each computer you want to join. Do not copy a
node's identity or state directory. On each other computer, save the secret in `shared-secret.txt`
and run:

```sh
chmod 600 shared-secret.txt
sudo target/release/snout init --join - < shared-secret.txt
sudo target/release/snout up
```

Nodes find each other through the public IPFS network, or through mDNS on a LAN. To keep off
the public network, run a hub on a host every node can reach, and point the nodes at it:

```sh
snout hub --dir ~/.snoutwire-hub          # prints its listen addresses
sudo snout up --bootstrap /ip4/203.0.113.7/tcp/4001/p2p/12D3KooW...
```

A hub never sees VPN traffic in the clear; see [Running a hub](contrib/README.md#running-a-hub).

Once connected, reach a peer by name. Each node answers `<name>.snout` on its tunnel address;
with systemd-resolved, `snout up --resolved` makes the host use it (the service does this):

```sh
sudo snout up --resolved
ssh nas.snout          # or nas-3f9a.snout, with the start of its public key
```

See [Names](bins/snoutwire/README.md#names) and the
[Easy VPN guide](bins/snoutwire/README.md#the-easy-vpn) for connection details. For automatic startup,
see [Deployment](contrib/README.md).

## Fixed-peer mode

For manually configured peers without automatic discovery or Rosenpass, run the lower-level tunnel:

```sh
cargo run --release -p snoutwire -- example-config > snoutwire.toml
cargo run --release -p snoutwire -- check-config snoutwire.toml
cargo run --release -p snoutwire -- run snoutwire.toml
```

Configure the key file referenced by `encrypt.key_file` before checking or running the tunnel. Run
`cargo run --release -p snoutwire -- --help` for all commands.

## More information

- [Overview](doc/overview.md)
- [Architecture](doc/architecture.md)
- [Configuration reference](doc/configuration.md)
- [IPFS layer](crates/snoutwire-ipfs/README.md)
- [Development](doc/development.md)
- [Testing](doc/testing.md)

## License

Snoutwire is available under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
