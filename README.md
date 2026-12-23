# Tesla CLI

<p align="center">
  <img src="assets/tesla-cli-banner.png" alt="Tesla CLI — a sleek Tesla parked on a glowing command-line shell" width="820" />
</p>

<p align="center">
  <strong>Drive your Tesla's telemetry, climate, locks, and charging straight from your shell — written and formally verified in <a href="https://github.com/anthropics/rattle">Rattle</a>.</strong>
</p>

---

Why tap through three phone screens at 4:30 AM when you can preheat your cabin from a terminal one-liner backed by mathematical proofs?

**Tesla CLI** (`tesla`) is a lightweight, zero-bloat Linux command-line client for the Tesla Owner API (`HTTP/2` over `TLS 1.3`), built in Anthropic's dependently-typed, Rust-like **Rattle** language (`x86_64-linux`). Core unit conversions and safety bounds (charge limits, cabin temperature clamping, TPMS bar-to-PSI math, duration math) carry formal `#[total]` AnTT contracts verified at compile time, paired with a minimal, memory-scrubbing C FFI transport shim.

## What It Looks Like

```console
$ tesla status
============================================================
Starhopper — Model X 75D [SteelGrey] (online)
VIN: 5YJXCBE20JF000001   ID: 1234567890123456
============================================================
Battery:    90%  (180.0 mi rated / 224.5 mi ideal)
Charging:   Complete  (limit 90%, charge port open)
Climate:    ON | Inside 74.0F (23.3C) | Outside 40.1F (4.5C) | Set 82.4F
Security:   Locked | Sentry: Off | Valet: Off (all doors/trunks/windows closed)
Odometer:   42195.0 mi
Tires:      FL 41.0 psi | FR 42.1 psi | RL 41.7 psi | RR 41.7 psi
Software:   2026.44.3.2 (update 2026.44.25.2 — available, 100% downloaded)

$ tesla climate on --hi
Climate ON for Starhopper at HI (28.0C / 82.4F)
```

## Commands

| Command | What it does |
|---|---|
| `tesla` / `tesla status [vehicle] [--json]` | Live vehicle telemetry (battery, charging, climate, locks/doors/windows, TPMS, software) |
| `tesla list [--json]` | List vehicles on your account without waking sleeping cars |
| `tesla raw [vehicle]` | Dump raw `vehicle_data` JSON |
| `tesla wake [vehicle] [--wait]` | Wake a sleeping car (`--wait` polls until `online`) |
| `tesla climate on [--hi\|--lo\|--temp <T>] [--defrost]` | Auto-wake car, set cabin temp, and turn climate on |
| `tesla climate off` | Stop cabin climate |
| `tesla climate temp <hi\|lo\|72f\|22c>` | Set driver & passenger temperature |
| `tesla lock` / `tesla unlock` | Lock or unlock doors |
| `tesla charge start\|stop\|limit <50-100>` | Control charging or update charge limit |
| `tesla seat <driver\|passenger> <0-3>` | Control front seat heaters |
| `tesla cmd <endpoint> [json_body]` | Invoke any `/api/1/vehicles/{id}/command/<endpoint>` directly |
| `tesla refresh` | Force OAuth2 token refresh and persist updated credentials |

## Formally Verified Architecture

```text
├── src/
│   ├── units.rt      # Plain Rattle (#![dialect(Rattle)]) with #[total] + AnTT requires/ensures contracts
│   ├── json.rt       # Zero-dependency recursive-descent JSON parser (Rust dialect)
│   ├── format.rt     # Human-readable vehicle telemetry & TPMS formatter (Rust dialect)
│   ├── main.rt       # CLI subcommands, auto-wake loop, and FFI bindings
│   └── transport.c   # Hardened C FFI transport (HTTP/2 + TLS 1.3 via curl -K -, explicit_bzero scrubbing)
├── proofs/
│   └── Lib.antt      # AnTT default tactic configuration
├── BUILD.bazel       # `:tesla` (proved verdict w/ FFI axioms) and `:tesla_dev` (unproved fast build)
└── MODULE.bazel      # Bazel module wiring @rattle, rules_cc, and rules_rust
```

### Verified Guarantees (`bazel build :tesla`)

* **`src/units.rt`** is verified in plain Rattle (`#![dialect(Rattle)]`) with AnTT checking every contract:
  * `split_hours_minutes`: proves Euclidean reconstruction `h * 60 + m == total_minutes` and `m < 60`.
  * `clamp_percent`: proves result `<= 100`.
  * `clamp_charge_limit`: proves result in `50..=100`.
  * `clamp_temp_c_x10`: proves setpoint in Tesla's valid `15.0°C..=28.0°C` (`150..=280`) bounds.
  * `mbar_to_psi_x10`: proves overflow-free fixed-point bar-to-PSI conversion.
* **`tesla.verdict.axioms`** explicitly enumerates the only two FFI axioms (`tesla_api_request` and `tesla_refresh_token`) assumed outside Rattle's proof boundary.
* **No secrets in source, binaries, or `argv`**: OAuth tokens are read strictly at runtime, sent to `curl` over stdin (`-K -`) so bearer tokens never appear in process arguments, auto-refreshed on expiry or HTTP 401, and wiped with `explicit_bzero`.

## Credentials Setup

Tesla CLI supports two runtime credential backends (neither stores anything inside the repo or binary):

### Option 1: Plain JSON token file (`TESLA_TOKEN_FILE`)

Export `TESLA_TOKEN_FILE` pointing to a `0600` JSON file containing your Tesla Owner API OAuth2 PKCE token bundle:

```json
{
  "email": "you@example.com",
  "sso_base_url": "https://auth.tesla.com/",
  "token": {
    "access_token": "...",
    "refresh_token": "...",
    "token_type": "Bearer",
    "expires_in": 28800,
    "expires_at": 1798000000
  }
}
```

```bash
export TESLA_TOKEN_FILE="$HOME/.config/tesla/token.json"
chmod 600 "$TESLA_TOKEN_FILE"
tesla status
```

### Option 2: TPM2-sealed `systemd-creds` (default)

If `TESLA_TOKEN_FILE` is unset, `tesla` decrypts a TPM2-sealed `systemd-creds` file in-process via `sudo systemd-creds decrypt` and re-seals refreshed tokens automatically:

* `TESLA_CRED_PATH` (default: `$HOME/.config/blue/credentials/tesla-oauth-token.cred`)
* `TESLA_CRED_NAME` (default: `tesla-oauth-token.cred`)

## Building from Source

### Prerequisites

* `x86_64-linux` with AVX2
* [Bazelisk](https://bazel.build/install/bazelisk) (`bazel`)
* `curl` with HTTP/2 (`nghttp2`) and TLS 1.3 support
* Bootstrapped [Anthropic Rattle](https://github.com/anthropics/rattle) checked out as a sibling directory (`../rattle/rattle`, or update `local_path_override` in `MODULE.bazel`)

### Build & Install

```bash
# Formally verified build (checks all Rattle/AnTT proofs and generates verdict)
bazel build :tesla
install -m 755 bazel-bin/tesla ~/.local/bin/tesla

# Fast unproved dev build (skips proof checking during iteration)
bazel build :tesla_dev
./bazel-bin/tesla_dev status
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
