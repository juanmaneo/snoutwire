# snoutwire-config

Loads and validates the TOML configuration of `snout run`. Keys, defaults, ranges and reload rules are in [Configuration](../../doc/configuration.md).

**Exposes:** `Config` (`load(path)`, `FromStr` for TOML text, `validate`, `example`), `Encrypt::key_bytes`, the section structs (`General`, `Tunnel`, `Fragmenter`, `Encrypt`, `Heartbeat`, `Monitor`, `Log`), the enums (`LogLevel`, `LogSink`, `Facility`, with `Facility::code` for the syslog number), `KEY_LEN` (32) and `ConfigError`.

**Types.** `Config` has one public field per section. Every section struct implements `Default` with the documented defaults and is deserialized with serde `default` and `deny_unknown_fields`, so a missing key or section takes its default and an unknown one fails to parse.

**Loading.** `Config::load(path)` reads a file and parses it; `str::parse` parses TOML text. `Config::example()` returns the bundled `example.toml`, which `snout example-config` prints.

**Validation.** `Config::validate` returns every problem as a `Vec<ConfigError>`, empty when the file is valid, so the binary never builds a half-valid tunnel. It does not read the key file: `Encrypt::key_bytes` does, with a bounded read, and returns exactly `KEY_LEN` bytes or an error.

**Errors.** `ConfigError` is `Parse` (TOML), `Io` (reading the file or the key) or `Invalid { key, reason }`, built with `ConfigError::invalid`.

```rust
use snoutwire_config::Config;

let config = Config::load("snoutwire.toml")?;
let problems = config.validate();
if !problems.is_empty() {
    // report every problem, then stop
}
let key = config.encrypt.key_bytes()?;
```

**Used by:** the `snout` binary. `snout run` and `snout check-config` load, validate and read the key; a SIGHUP reload loads and validates again; `snout example-config` prints `Config::example()`.
