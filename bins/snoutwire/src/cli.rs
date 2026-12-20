// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use snoutwire_config::Config;
use snoutwire_ipfs::{Multiaddr, Net, Policy};

use crate::error::AppError;
use crate::signals::Signals;
use crate::{cores_cmd, monitor_cmd, runtime, vpn};

#[derive(Debug, Parser)]
#[command(
    name = "snout",
    version,
    about = "Snoutwire: a fragmenting tunnel for small-MTU transports"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Clone, Debug, PartialEq, Eq, Subcommand)]
pub enum Command {
    #[command(name = "__ipfs-worker", hide = true)]
    IpfsWorker {
        #[arg(long)]
        parent: u32,
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        exclude: Vec<Net>,
        #[arg(long)]
        bootstrap: Vec<Multiaddr>,
    },
    #[command(
        about = "Run an IPFS hub for nodes that cannot use the public IPFS network",
        long_about = "Run an IPFS hub until SIGINT or SIGTERM. It serves the DHT, relays for \
                      nodes behind NAT and forwards pubsub. Give its printed listen addresses \
                      to `snout up --bootstrap`. Without --bootstrap the hub stands alone."
    )]
    Hub {
        #[arg(
            long,
            default_value = "/var/lib/snoutwire-hub",
            help = "Directory of the hub identity"
        )]
        dir: PathBuf,
        #[arg(long, default_value_t = 4001, help = "TCP and UDP (QUIC) port")]
        port: u16,
        #[arg(
            long,
            value_name = "MULTIADDR",
            help = "Other hub or IPFS node to join"
        )]
        bootstrap: Vec<Multiaddr>,
    },
    #[command(
        about = "Run the encrypted TUN/UDP tunnel until SIGINT or SIGTERM; SIGHUP reloads log level"
    )]
    Run { config: PathBuf },
    #[command(about = "Parse and validate a configuration file")]
    CheckConfig { config: PathBuf },
    #[command(about = "Print a complete example configuration")]
    ExampleConfig,
    #[command(about = "Measure the core-to-core latency and print the cores to pin a lane to")]
    Cores {
        #[arg(long, default_value_t = 14, help = "Number of workers to place")]
        workers: usize,
        #[arg(
            long,
            default_value_t = 1000,
            help = "Round trips per sample; each pair is the median of 101 samples"
        )]
        rounds: u32,
        #[arg(long, help = "Print the latency matrix before the placement")]
        matrix: bool,
    },
    #[command(about = "Print a monitoring snapshot written by a running instance")]
    Monitor {
        snapshot: PathBuf,
        #[arg(
            long,
            default_value_t = true,
            action = clap::ArgAction::Set,
            help = "Follow live snapshots by default; --follow false prints once"
        )]
        follow: bool,
    },
    #[command(about = "Create this node's identity and the group secret, or join a group")]
    Init {
        #[arg(long, default_value = vpn::DEFAULT_DIR, help = "Directory of the node identity and the group secret")]
        dir: PathBuf,
        #[arg(
            long,
            value_name = "SECRET",
            help = "Join using this secret; use - to read one line from stdin instead of argv"
        )]
        join: Option<String>,
    },
    #[command(about = "Print this node's public identity and tunnel address, never its secret")]
    Identity {
        #[arg(long, default_value = vpn::DEFAULT_DIR)]
        dir: PathBuf,
    },
    #[command(about = "Persistently revoke a peer's public key on this node (restart up to apply)")]
    Revoke {
        #[arg(long, default_value = vpn::DEFAULT_DIR)]
        dir: PathBuf,
        key: String,
    },
    #[command(about = "Bring the VPN up: find the group's nodes over IPFS and tunnel to them")]
    Up {
        #[arg(long, default_value = vpn::DEFAULT_DIR, help = "Directory of the node identity and the group secret")]
        dir: PathBuf,
        #[arg(long, default_value = snoutwire_nic_hal::DEFAULT_TUN_NAME, help = "Name of the TUN device")]
        tun: String,
        #[arg(long, default_value_t = 51820, help = "UDP port of the tunnel")]
        port: u16,
        #[arg(
            long,
            value_name = "MULTIADDR",
            help = "IPFS peer to bootstrap from, such as a `snout hub` [default: the public IPFS bootstrap nodes]"
        )]
        bootstrap: Vec<Multiaddr>,
        #[arg(
            long = "endpoint",
            value_name = "ADDR:PORT",
            help = "Extra address to announce, such as a public one behind a port forward"
        )]
        endpoints: Vec<SocketAddr>,
        #[arg(
            long,
            value_name = "IP:PORT",
            help = "Discover this socket's public IPv4 endpoint through the chosen STUN server"
        )]
        stun: Option<SocketAddr>,
        #[arg(
            long,
            help = "Also configure IPv6 inside the VPN (IPv4 is always enabled)"
        )]
        ipv6: bool,
        #[arg(long, help = "Name shown to the other nodes [default: the host name]")]
        name: Option<String>,
        #[arg(long, help = "Log handshakes and refused packets")]
        debug: bool,
        #[arg(
            long,
            help = "On Linux, make systemd-resolved send .snout lookups to this node (runs resolvectl)"
        )]
        resolved: bool,
    },
}

// The signals are installed before the command runs, so a failure to install
// them ends the run before the command writes anything. `install` is
// `Signals::install`, a parameter so that the failure can be driven.
pub fn run_command(
    command: Command,
    install: fn() -> Result<Signals, AppError>,
    out: &mut dyn Write,
) -> Result<(), AppError> {
    let signals = install()?;
    execute(command, &signals, out)
}

pub fn execute(command: Command, signals: &Signals, out: &mut dyn Write) -> Result<(), AppError> {
    execute_with_input(command, signals, out, &mut std::io::stdin().lock())
}

/// The command dispatcher with an explicit input stream for embedding and tests.
pub fn execute_with_input(
    command: Command,
    signals: &Signals,
    out: &mut dyn Write,
    input: &mut dyn std::io::Read,
) -> Result<(), AppError> {
    match command {
        Command::IpfsWorker {
            parent,
            repo,
            exclude,
            bootstrap,
        } => ipfs_worker(
            &worker_config(repo, exclude, bootstrap),
            parent,
            snoutwire_ipfs::sandbox::confine,
            // `main` holds the lock of `Stdout`, so the worker uses its own handles.
            own(&std::io::stdin()),
            own(&std::io::stdout()),
        ),
        Command::Hub {
            dir,
            port,
            bootstrap,
        } => snoutwire_ipfs::hub(
            &snoutwire_ipfs::Config {
                repo: dir,
                bootstrap,
                policy: Policy::default(),
                hub: true,
                mdns: false,
                port: Some(port),
            },
            &signals.stop,
            out,
        )
        .map_err(AppError::from),
        Command::Run { config } => runtime::run(&Config::load(&config)?, &config, signals, out),
        Command::CheckConfig { config } => check_config(&config, out),
        Command::ExampleConfig => out
            .write_all(Config::example().as_bytes())
            .map_err(AppError::from),
        Command::Cores {
            workers,
            rounds,
            matrix,
        } => cores_cmd::cores(workers, rounds, matrix, out),
        Command::Monitor { snapshot, follow } => {
            monitor_cmd::monitor(&snapshot, follow, &signals.stop, out)
        }
        Command::Init { dir, join } => {
            if join.as_deref() == Some("-") {
                vpn::state::init_from_reader(&dir, input, out)
            } else {
                vpn::init(&dir, join.as_deref(), out)
            }
        }
        Command::Identity { dir } => vpn::state::identity(&dir, out),
        Command::Revoke { dir, key } => vpn::state::revoke(&dir, &key, out),
        Command::Up {
            dir,
            tun,
            port,
            bootstrap,
            endpoints,
            stun,
            ipv6,
            name,
            debug,
            resolved,
        } => {
            let resolved = if resolved {
                Some(snoutwire_nic_hal::default_resolver_program().map_err(AppError::from)?)
            } else {
                None
            };
            vpn::up(
                &vpn::Up {
                    dir,
                    tun,
                    port,
                    bootstrap,
                    worker: None,
                    endpoints,
                    stun,
                    ipv6,
                    name,
                    debug,
                    resolved,
                },
                signals,
                out,
            )
        }
    }
}

// The worker confines itself before it starts any thread, then serves the VPN
// that started it over stdin and stdout.
fn ipfs_worker(
    config: &snoutwire_ipfs::Config,
    parent: u32,
    confine: fn(&Path, u32) -> std::io::Result<()>,
    input: std::io::Result<std::fs::File>,
    output: std::io::Result<std::fs::File>,
) -> Result<(), AppError> {
    confine(&config.repo, parent)?;
    snoutwire_ipfs::serve(config, input?, output?).map_err(AppError::from)
}

fn worker_config(
    repo: PathBuf,
    excluded: Vec<Net>,
    bootstrap: Vec<Multiaddr>,
) -> snoutwire_ipfs::Config {
    snoutwire_ipfs::Config {
        repo,
        bootstrap: if bootstrap.is_empty() {
            snoutwire_ipfs::default_bootstrap()
        } else {
            bootstrap
        },
        policy: Policy {
            excluded,
            loopback: false,
        },
        hub: false,
        mdns: true,
        port: None,
    }
}

fn own(stream: &impl std::os::fd::AsFd) -> std::io::Result<std::fs::File> {
    stream.as_fd().try_clone_to_owned().map(std::fs::File::from)
}

fn check_config(path: &Path, out: &mut dyn Write) -> Result<(), AppError> {
    let config = Config::load(path)?;
    runtime::validate_config(&config)?;
    config.encrypt.key_bytes()?;
    writeln!(out, "{}: ok", path.display())?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use snoutwire_ipfs::wire::{self, Reply};
    use std::fs::File;
    use std::io;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::DirBuilderExt;

    fn unconfined(_: &Path, _: u32) -> io::Result<()> {
        Ok(())
    }

    fn refused(_: &Path, _: u32) -> io::Result<()> {
        Err(io::Error::other("no Landlock"))
    }

    fn file(fd: impl Into<OwnedFd>) -> File {
        File::from(fd.into())
    }

    fn closed() -> io::Result<File> {
        Err(io::Error::other("closed"))
    }

    // A closed loopback port keeps the worker off the public network.
    fn nowhere() -> Vec<Multiaddr> {
        vec!["/ip4/127.0.0.1/tcp/9".parse().expect("address")]
    }

    #[test]
    fn the_worker_defaults_to_the_public_bootstrap() {
        let config = worker_config("/r".into(), Vec::new(), Vec::new());
        assert_eq!(config.bootstrap, snoutwire_ipfs::default_bootstrap());
        let config = worker_config("/r".into(), Vec::new(), nowhere());
        assert_eq!(config.bootstrap, nowhere());
    }

    #[test]
    fn the_worker_serves_only_once_confined() {
        let repo = std::env::temp_dir().join(format!("snout-cli-worker-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&repo)
            .expect("repository");
        let config = worker_config(repo.clone(), Vec::new(), nowhere());
        assert!(ipfs_worker(&config, 1, refused, closed(), closed()).is_err());
        let (reader, writer) = io::pipe().expect("pipe");
        assert!(ipfs_worker(&config, 1, unconfined, closed(), Ok(file(writer))).is_err());
        assert!(ipfs_worker(&config, 1, unconfined, Ok(file(reader)), closed()).is_err());
        let (requests, to_worker) = io::pipe().expect("pipe");
        let (mut from_worker, replies) = io::pipe().expect("pipe");
        let serving = std::thread::spawn(move || {
            ipfs_worker(
                &config,
                1,
                unconfined,
                Ok(file(requests)),
                Ok(file(replies)),
            )
        });
        let frame = wire::read_frame(&mut from_worker)
            .expect("read")
            .expect("frame");
        assert!(matches!(
            Reply::decode(&frame).expect("reply"),
            (0, Reply::Ready { .. })
        ));
        drop(to_worker);
        serving
            .join()
            .expect("worker")
            .expect("ends with its input");
        std::fs::remove_dir_all(repo).expect("cleanup");
    }
}
