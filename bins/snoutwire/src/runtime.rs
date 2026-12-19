// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use crate::{AppError, Signals, build, log::Logger, reconfigure::Reloader};
use snoutwire_config::Config;
use snoutwire_core::{Clock, MonotonicClock, NS_PER_MS};
use snoutwire_monitor::{Snapshot, SnapshotWriter};
use snoutwire_nic_hal::DatagramEndpoint;
use std::{io::Write, path::Path, sync::atomic::Ordering, thread, time::Duration};
pub const SUPERVISOR_TICK: Duration = Duration::from_millis(1);

pub fn validate_config(config: &Config) -> Result<(), AppError> {
    let problems = config.validate();
    if problems.is_empty() {
        return Ok(());
    }
    Err(AppError::Config(
        problems
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
    ))
}
pub fn run(
    config: &Config,
    source: &Path,
    signals: &Signals,
    out: &mut dyn Write,
) -> Result<(), AppError> {
    validate_config(config)?;
    let tunnel = build::build(config)?;
    run_with_tunnel(config, source, signals, tunnel, out)
}

fn run_with_tunnel<I: DatagramEndpoint, O: DatagramEndpoint>(
    config: &Config,
    source: &Path,
    signals: &Signals,
    mut tunnel: build::Tunnel<I, O>,
    out: &mut dyn Write,
) -> Result<(), AppError> {
    let mut log = Logger::open(&config.log, &config.general.instance, out)?;
    let writer = SnapshotWriter::new(&config.monitor.snapshot_path);
    let clock = MonotonicClock::new();
    let mut reloader = Reloader::new(source, config.clone());
    // Verify the mandatory live snapshot destination before forwarding traffic.
    publish_snapshot(&tunnel, config, &writer, 0)?;
    log.info(format_args!(
        "TUN {} <-> UDP {}; encryption and QC-LDPC mandatory; live snapshots at {}",
        config.tunnel.name,
        config.tunnel.peer,
        config.monitor.snapshot_path.display()
    ));
    supervise(
        &mut tunnel,
        config,
        signals,
        &mut log,
        &writer,
        &clock,
        &mut reloader,
    )
}

fn supervise<I: DatagramEndpoint, O: DatagramEndpoint>(
    tunnel: &mut build::Tunnel<I, O>,
    config: &Config,
    signals: &Signals,
    log: &mut Logger<'_>,
    writer: &SnapshotWriter,
    clock: &MonotonicClock,
    reloader: &mut Reloader,
) -> Result<(), AppError> {
    let mut next_snapshot = 0;
    while !signals.stop.load(Ordering::Relaxed) {
        if signals.reload.swap(false, Ordering::Relaxed) {
            match reloader.reload() {
                Ok(change) => {
                    if let Some((_, level)) = change.level {
                        log.set_level(level);
                    }
                    if !change.restart_needed.is_empty() {
                        log.warn(format_args!(
                            "restart required for {:?}; active transport and key unchanged",
                            change.restart_needed
                        ));
                    }
                }
                Err(error) => log.error(format_args!("reload failed: {error}")),
            }
        }
        let now = clock.now_ns();
        tunnel.step(now)?;
        if now >= next_snapshot {
            publish_snapshot(tunnel, config, writer, now)?;
            log.info(format_args!(
                "peer {}; live tunnel stats updated",
                tunnel.peer(now)
            ));
            next_snapshot = now.saturating_add(u64::from(config.monitor.interval_ms) * NS_PER_MS);
        }
        thread::sleep(SUPERVISOR_TICK);
    }
    publish_snapshot(tunnel, config, writer, clock.now_ns())?;
    log.info(format_args!("tunnel stopped"));
    Ok(())
}

fn publish_snapshot<I: DatagramEndpoint, O: DatagramEndpoint>(
    tunnel: &build::Tunnel<I, O>,
    config: &Config,
    writer: &SnapshotWriter,
    now: u64,
) -> Result<(), AppError> {
    writer.write(&Snapshot {
        hlc: tunnel
            .process_clock
            .try_now()
            .map_err(|error| AppError::Core(error.to_string()))?,
        instance: config.general.instance.clone(),
        peer: tunnel.peer(now).into(),
        rtt_ns: tunnel.rtt_ns(),
        nodes: tunnel.stats(),
    })?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use snoutwire_config::{Config, LogSink};
    use snoutwire_core::{Hlc, HybridClock, SharedClock};
    use snoutwire_nic_hal::DatagramEndpoint;
    use std::{
        fs, io,
        path::{Path, PathBuf},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let unique = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("snoutwire-runtime-{}-{unique}", std::process::id()));
            fs::create_dir_all(&path).expect("create temporary directory");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Endpoint {
        error: Option<io::ErrorKind>,
        stop: Option<Arc<std::sync::atomic::AtomicBool>>,
        stop_after: usize,
        receives: usize,
    }

    impl Endpoint {
        fn idle() -> Self {
            Self {
                error: None,
                stop: None,
                stop_after: usize::MAX,
                receives: 0,
            }
        }

        fn stop_after(stop: Arc<std::sync::atomic::AtomicBool>, count: usize) -> Self {
            Self {
                error: None,
                stop: Some(stop),
                stop_after: count,
                receives: 0,
            }
        }
    }

    impl DatagramEndpoint for Endpoint {
        fn receive(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.receives += 1;
            if let Some(error) = self.error {
                return Err(error.into());
            }
            if self.receives >= self.stop_after
                && let Some(stop) = &self.stop
            {
                stop.store(true, Ordering::Relaxed);
            }
            Err(io::ErrorKind::WouldBlock.into())
        }

        fn send(&mut self, _: &[u8]) -> io::Result<()> {
            Ok(())
        }
    }

    fn config(dir: &TempDir) -> Config {
        let key = dir.path().join("key.bin");
        fs::write(&key, [0; 32]).expect("write test key");
        let mut config = Config::default();
        config.encrypt.key_file = key;
        config.monitor.snapshot_path = dir.path().join("snapshot.json");
        config
    }

    fn make_tunnel(
        config: &Config,
        inner: Endpoint,
        clock: SharedClock,
    ) -> build::Tunnel<Endpoint, Endpoint> {
        build::Tunnel::with_endpoints(config, inner, Endpoint::idle(), clock).expect("tunnel")
    }

    fn config_file(path: &Path, config: &Config) {
        fs::write(
            path,
            toml::to_string(config).expect("serialize test config"),
        )
        .expect("write test config");
    }

    #[test]
    fn run_propagates_validation_and_build_errors() {
        let dir = TempDir::new();
        let mut out = Vec::new();
        let signals = Signals::default();
        let mut invalid = config(&dir);
        invalid.fragmenter.max_datagram = 65536;
        let validation_error = validate_config(&invalid).expect_err("invalid datagram limit");
        assert_eq!(
            run(&invalid, Path::new("unused"), &signals, &mut out),
            Err(validation_error)
        );

        let mut valid = config(&dir);
        valid.encrypt.key_file = dir.path().join("missing-key.bin");
        assert!(matches!(
            run(&valid, Path::new("unused"), &signals, &mut out),
            Err(AppError::Config(_))
        ));
    }

    #[test]
    fn endpoint_receive_reports_would_block_and_triggers_stop_threshold() {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut endpoint = Endpoint::stop_after(Arc::clone(&stop), 1);

        assert_eq!(
            endpoint
                .receive(&mut [0; 1])
                .expect_err("idle endpoint is nonblocking")
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(stop.load(Ordering::Relaxed));

        let mut endpoint = Endpoint {
            error: None,
            stop: None,
            stop_after: 1,
            receives: 0,
        };
        assert_eq!(
            endpoint
                .receive(&mut [0; 1])
                .expect_err("idle endpoint is nonblocking")
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(endpoint.receives, 1);
    }

    #[test]
    fn run_with_tunnel_propagates_logger_and_snapshot_failures() {
        let dir = TempDir::new();
        let mut config = config(&dir);
        let signals = Signals::default();
        let source = dir.path().join("config.toml");
        let mut out = Vec::new();

        config.log.sink = LogSink::File;
        config.log.path = dir.path().join("missing-directory/log.txt");
        let tunnel = make_tunnel(&config, Endpoint::idle(), SharedClock::default());
        assert!(matches!(
            run_with_tunnel(&config, &source, &signals, tunnel, &mut out),
            Err(AppError::Log(_))
        ));

        config.log.sink = LogSink::Stdout;
        config.monitor.snapshot_path = dir.path().join("missing-directory/snapshot.json");
        let tunnel = make_tunnel(&config, Endpoint::idle(), SharedClock::default());
        assert!(matches!(
            run_with_tunnel(&config, &source, &signals, tunnel, &mut out),
            Err(AppError::Monitor(_))
        ));
    }

    #[test]
    fn snapshot_hlc_exhaustion_is_reported_before_writing() {
        let dir = TempDir::new();
        let config = config(&dir);
        let mut clock = HybridClock::default();
        let terminal = clock
            .try_observe(Hlc::new(u64::MAX, u64::MAX - 1), 0)
            .expect("advance raw clock to its terminal stamp");
        assert_eq!(terminal, Hlc::new(u64::MAX, u64::MAX));
        let tunnel = make_tunnel(&config, Endpoint::idle(), SharedClock::from(clock));
        let source = dir.path().join("config.toml");
        let mut out = Vec::new();

        assert!(matches!(
            run_with_tunnel(&config, &source, &Signals::default(), tunnel, &mut out),
            Err(AppError::Core(_))
        ));
    }

    #[test]
    fn supervision_applies_reload_and_skips_intermediate_snapshot() {
        let dir = TempDir::new();
        let config = config(&dir);
        let source = dir.path().join("config.toml");
        let mut changed = config.clone();
        changed.log.level = snoutwire_config::LogLevel::Debug;
        changed.fragmenter.padding ^= 1;
        config_file(&source, &changed);
        let signals = Signals::default();
        signals.reload.store(true, Ordering::Relaxed);
        let tunnel = make_tunnel(
            &config,
            Endpoint::stop_after(Arc::clone(&signals.stop), 2),
            SharedClock::default(),
        );
        let mut out = Vec::new();

        run_with_tunnel(&config, &source, &signals, tunnel, &mut out).expect("supervision");

        let output = String::from_utf8_lossy(&out);
        assert!(output.contains("restart required"));
        assert!(output.contains("live tunnel stats updated"));
        assert!(output.contains("tunnel stopped"));
        assert!(!signals.reload.load(Ordering::Relaxed));
    }

    #[test]
    fn supervision_handles_unchanged_and_invalid_reloads() {
        for invalid in [false, true] {
            let dir = TempDir::new();
            let config = config(&dir);
            let source = dir.path().join("config.toml");
            if invalid {
                fs::write(&source, "not = [valid").expect("write invalid config");
            } else {
                config_file(&source, &config);
            }
            let signals = Signals::default();
            signals.reload.store(true, Ordering::Relaxed);
            let tunnel = make_tunnel(
                &config,
                Endpoint::stop_after(Arc::clone(&signals.stop), 1),
                SharedClock::default(),
            );
            let mut out = Vec::new();

            run_with_tunnel(&config, &source, &signals, tunnel, &mut out)
                .expect("supervision continues after reload result");

            let output = String::from_utf8_lossy(&out);
            assert!(output.contains("tunnel stopped"));
            assert_eq!(output.contains("reload failed:"), invalid);
            assert!(!output.contains("restart required"));
        }
    }

    #[test]
    fn supervision_propagates_periodic_snapshot_failure() {
        let dir = TempDir::new();
        let mut config = config(&dir);
        config.monitor.snapshot_path = dir.path().join("missing-directory/snapshot.json");
        let signals = Signals::default();
        let mut tunnel = make_tunnel(
            &config,
            Endpoint::stop_after(Arc::clone(&signals.stop), 1),
            SharedClock::default(),
        );
        let mut out = Vec::new();
        let mut log = Logger::new(&mut out, config.log.level, &config.general.instance);
        let writer = SnapshotWriter::new(&config.monitor.snapshot_path);
        let clock = MonotonicClock::new();
        let mut reloader = Reloader::new(&dir.path().join("config.toml"), config.clone());

        assert!(matches!(
            supervise(
                &mut tunnel,
                &config,
                &signals,
                &mut log,
                &writer,
                &clock,
                &mut reloader,
            ),
            Err(AppError::Monitor(_))
        ));
    }

    #[test]
    fn supervision_propagates_final_snapshot_failure() {
        let dir = TempDir::new();
        let mut config = config(&dir);
        config.monitor.snapshot_path = dir.path().join("missing-directory/snapshot.json");
        let signals = Signals::default();
        signals.stop.store(true, Ordering::Relaxed);
        let mut tunnel = make_tunnel(&config, Endpoint::idle(), SharedClock::default());
        let mut out = Vec::new();
        let mut log = Logger::new(&mut out, config.log.level, &config.general.instance);
        let writer = SnapshotWriter::new(&config.monitor.snapshot_path);
        let clock = MonotonicClock::new();
        let mut reloader = Reloader::new(&dir.path().join("config.toml"), config.clone());

        assert!(matches!(
            supervise(
                &mut tunnel,
                &config,
                &signals,
                &mut log,
                &writer,
                &clock,
                &mut reloader,
            ),
            Err(AppError::Monitor(_))
        ));
    }

    #[test]
    fn supervision_propagates_tunnel_step_errors() {
        let dir = TempDir::new();
        let config = config(&dir);
        let source = dir.path().join("config.toml");
        let mut inner = Endpoint::idle();
        inner.error = Some(io::ErrorKind::BrokenPipe);
        let tunnel = make_tunnel(&config, inner, SharedClock::default());
        let mut out = Vec::new();

        assert!(matches!(
            run_with_tunnel(&config, &source, &Signals::default(), tunnel, &mut out),
            Err(AppError::Io(_))
        ));
    }
}
