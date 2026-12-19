# Qovenant Stellar — Account Exposure Checker

**Who it is for:** anyone who holds a Stellar account and wants to know, in
plain language, *who can actually move the money or change the signers* —
before a leaked key or a forgotten extra signer does it for them.

Qovenant is a non-custodial wallet-firewall / exposure-monitor concept. This
Stellar edition is a small, honest, read-only prototype built for
**Stellar Hacks: Full Orbit**: it reads one account from a public Horizon API
and explains its signer, threshold, trustline, flag, and home-domain
exposure with an explainable risk score.

## Safety first

- **Read-only.** The tool only sends HTTP `GET` requests to Horizon.
- **No secret keys, ever.** It takes a public account ID (`G...`) only and
  actively refuses anything that looks like a secret key (`S...`).
- **No custody, no transactions, no signing.**
- It is an exposure report, **not** a security audit, and it makes **no**
  "quantum-proof" claim. Your account is exactly as safe as its signers.

## How to run

Requirements: Python 3.10+ (standard library only — nothing to install).

```bash
# Check an account on Stellar testnet (default)
python3 qovenant_stellar.py GDPOMBWEZEXKALNMEK276KQS6DE5HMS2XDO267GHHLOQ7LHMY3ODYLIZ

# Mainnet (public network)
python3 qovenant_stellar.py G... --network public

# Machine-readable output
python3 qovenant_stellar.py G... --json

# Offline unit tests (no network)
python3 tests/test_scoring.py
```

> The example address is this project's disposable testnet account
> (19 Dec 2026). Testnet resets periodically; if it no longer exists, the
> tool will say so — that path is tested too. See
> `examples/example-output.txt` for captured real output.

## Testnet proof (19 Dec 2026)

- Project testnet account: `GDPOMBWEZEXKALNMEK276KQS6DE5HMS2XDO267GHHLOQ7LHMY3ODYLIZ`
- Friendbot funding tx: `06de2016c379564d74628f593d3bd2c86dc4472a65e42d46af84e80804d32241`
- `set_options` tx (thresholds 1/2/2 + second signer weight 1): `aa99ee9481307c8d33a3e532a45d9481076cde1e8e6dee17951f5fb67298e5a5` (ledger 6333687)
- Checker score before hardening: **20/100 (medium)** — single key, default 0/0/0 thresholds.
- Checker score after hardening: **2/100 (low)** — no single key meets the high threshold.
- Testnet only. No real funds, no user seed phrase. The disposable testnet
  keys are never committed to this repository.

## What it checks

| Area | Examples |
|---|---|
| Existence | Account found / not funded on that network |
| Balances | XLM balance, trustline count, per-asset balance/limit/authorization |
| Signers | Master key weight, extra signers and their weights/types |
| Thresholds | Low/medium/high; can one key alone meet medium or high? |
| Trustline risk | Near-maximum limits, unauthorized trustlines, trustline sprawl |
| Issuer flags | `auth_clawback_enabled`, revocable-without-required |
| Identity | `home_domain` presence, on-chain data entries (public forever) |

Every finding carries a severity, points, a stable code, and a sentence a
non-expert can act on. A critical finding (e.g. an extra signer that alone
meets the high threshold) always scores at least "high" overall.

## Example finding

```
[CRITICAL +35] extra_signer_alone_meets_high: Extra signer GAXQ... (weight 2)
alone meets the high threshold (2): that one key can change signers and
take over the account.
```

That account *looks* like multisig — two signers, thresholds 1/1/2 — but one
extra key quietly controls everything. Catching exactly this kind of
"multisig in name only" is the point of Qovenant.

## Honest status / limitations

- Working: Horizon testnet + mainnet reads, scoring, text/JSON CLI, tests.
- Not yet: Soroban contract-account inspection, operation-history analysis,
  web UI, alerts/watchlists, SEP-10/anchor identity verification.
- Scores are a transparent heuristic, not a probability of loss.

## Roadmap

1. Watchlist mode: re-check saved public addresses and diff signer sets.
2. History signals: recent `set_options` / signer changes from Horizon.
3. Soroban smart-account signer inspection.
4. Plain-language remediation guides per finding code.

## License

MIT. See `LICENSE`.
