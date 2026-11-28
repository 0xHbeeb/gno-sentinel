# gno-sentinel

**Static Security & Inter-Realm Vulnerability Analyzer + On-Chain Audit Registry for Gno.land (`onyx-1`)**

Built for the **Gnome Tavern Hackathon** on DoraHacks.

`gno-sentinel` complements `gno lint` and `tlin` by focusing specifically on **security vulnerabilities and modern Gno Inter-Realm (`cur realm` / `cross()`) safety patterns** in `.gno` smart contracts (Realms), paired with a live **On-Chain Audit Registry Realm** (`sentinel_registry`) for publishing verifiable audit attestations on Gno.land.

---

## Why `gno-sentinel`?

Existing Gno linters (`gno lint`, `tlin`) focus on formatting, complexity, and general Go/Gno style. `gno-sentinel` targets **security & runtime pitfalls specific to Gno Realms**:

| Rule ID | Severity | What It Detects | Remediation |
| :--- | :--- | :--- | :--- |
| `GNO-001` | **HIGH** | `OriginCaller()` usage (`std.OriginCaller`, `runtime.OriginCaller`, `unsafe.OriginCaller`) in auth/logic | Use `cur.Previous().Address()` to prevent intermediate-realm phishing |
| `GNO-002` | **MEDIUM** | Legacy `std` context helpers (`std.PreviousRealm`, `std.CurrentRealm`, `std.AssertOriginCall`) or `chain/runtime/unsafe` | Migrate to `cur realm`, `chain/runtime`, and `cross(...)` |
| `GNO-003` | **HIGH** | Exported mutating functions (modifying package state or calling `SendCoins`) without `cur realm` parameter | Add `cur realm` first parameter and enforce `cur.Previous()` |
| `GNO-004` | **MEDIUM** | `panic(...)` inside `Render(path string)` | Return graceful error/fallback markdown so `gnoweb` never DoS-crashes |
| `GNO-005` | **HIGH** | Checks-Effects-Interactions (CEI) violation: mutating package state *after* `cross(...)` or `SendCoins(...)` | Apply all state updates before external cross-realm or coin transfers |
| `GNO-006` | **LOW** | Hardcoded Gno bech32 addresses (`g1...`) in non-test files, or `fmt.Sprintf` inside `Render()` loops | Store configurable addresses in state; use `strings.Builder` + `strconv` |

---

## Project Structure

```text
gno-sentinel/
├── cmd/gno-sentinel/        # CLI entrypoint (`scan` command, strict CI gate, gnokey attestation generator)
├── pkg/analyzer/            # Pure Go AST security scanner, deterministic SourceSHA256, scoring & grading
├── realm/sentinel_registry/ # Companion Gno Realm (`gno.land/r/sentinel/registry`) with gnoweb UI
└── examples/                # Contrast demos: vulnerable_vault.gno (0/100 F) vs safe_vault.gno (100/100 A)
```

---

## Quick Start

### 1. Run the Security Analyzer CLI

```bash
# Run Go unit tests
go test -v ./...

# Scan a vulnerable example (strict mode exits with code 2 on HIGH/CRITICAL findings)
go run ./cmd/gno-sentinel scan --strict examples/vulnerable_vault.gno

# Scan the safe example
go run ./cmd/gno-sentinel scan --strict examples/safe_vault.gno

# Scan the companion registry realm and generate an onyx-1 attestation command
go run ./cmd/gno-sentinel scan --strict --registry gno.land/r/sentinel/registry ./realm/sentinel_registry
```

Output formats supported: `--format text` (default), `--format json`, `--format markdown`.

### 2. Test & Lint the Companion Realm (`sentinel_registry`)

Requires `gno` CLI (`github.com/gnolang/gno`):

```bash
cd realm/sentinel_registry
gno test -v .
gno lint .
```

### 3. Live Deployment on `onyx-1` Testnet

- **Realm Path:** `gno.land/r/g1keqt8z9gg50p72328a3phljpyegnwg4xaqs9vq/sentinel_registry`
- **Live `gnoweb` UI:** https://onyx.testnets.gno.land/r/g1keqt8z9gg50p72328a3phljpyegnwg4xaqs9vq/sentinel_registry
- **Deploy Tx Hash (`addpkg`, block `1479344`):** `aEZ24/M8SHsTnFZY6v/qfPKwRRrhiKk+a4XBHje3ceg=`
- **Initial Audit Tx Hash (`PublishAudit`, block `1479393`):** `/PreGJCpqUqrIKJmuF92mXYbKJ2JWWq5PQ9FVzDcD/E=`

To deploy your own instance on `onyx-1`:

1. Create/fund a key on `https://faucet.gno.land` (`chain-id: onyx-1`, `remote: https://rpc.latest.testnets.gno.land:443`).
2. Update `module` in `realm/sentinel_registry/gnomod.toml` to your namespace (e.g. `gno.land/r/<your_namespace>/sentinel_registry`).
3. Deploy the realm:
   ```bash
   gnokey maketx addpkg \
     --pkgpath "gno.land/r/<your_namespace>/sentinel_registry" \
     --pkgdir ./realm/sentinel_registry \
     --gas-fee 1000000ugnot \
     --gas-wanted 5000000 \
     --chainid onyx-1 \
     --remote https://rpc.latest.testnets.gno.land:443 \
     --broadcast \
     <your_key>
   ```
4. Scan any `.gno` realm with `--registry gno.land/r/<your_namespace>/sentinel_registry` to print the ready-to-run `gnokey maketx call` command for `PublishAudit(...)`.

---

## License

MIT
