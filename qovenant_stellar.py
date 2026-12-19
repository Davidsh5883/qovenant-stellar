#!/usr/bin/env python3
"""
Qovenant Stellar Exposure Checker (read-only prototype).

Checks a Stellar account through a public Horizon API and explains
signer / threshold / trustline exposure in plain language.

Safety properties:
- Read-only: only HTTP GET requests to Horizon.
- Never asks for, accepts, or stores a secret key / seed phrase.
- Python standard library only.

This is an exposure report, not a security audit and not a
"quantum-proof" claim. Stellar accounts still rely on their
configured signers; review every finding before changing an account.
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import urllib.error
import urllib.request
from decimal import Decimal, InvalidOperation

HORIZON = {
    "testnet": "https://horizon-testnet.stellar.org",
    "public": "https://horizon.stellar.org",
}
ADDRESS_RE = re.compile(r"^G[A-Z2-7]{55}$")


def _crc16_xmodem(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def valid_account_id(address: str) -> bool:
    """Validate a Stellar ed25519 public key StrKey (G...), incl. checksum."""
    if not ADDRESS_RE.match(address):
        return False
    try:
        raw = base64.b32decode(address)
    except Exception:
        return False
    if len(raw) != 35 or raw[0] != 0x30:  # version byte for ed25519 public key
        return False
    payload, checksum = raw[:-2], raw[-2:]
    return _crc16_xmodem(payload).to_bytes(2, "little") == checksum


def fetch_account(address: str, horizon: str, timeout: float = 15.0) -> dict | None:
    """Return Horizon account JSON, or None if the account does not exist."""
    url = f"{horizon.rstrip('/')}/accounts/{address}"
    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                                "User-Agent": "qovenant-stellar/0.1 (read-only)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise RuntimeError(f"Horizon returned HTTP {exc.code} for {url}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Could not reach Horizon ({exc.reason}). Check network and retry.") from exc


def _dec(value) -> Decimal:
    try:
        return Decimal(str(value))
    except (InvalidOperation, TypeError):
        return Decimal(0)


def analyse(account: dict | None, address: str, network: str) -> dict:
    findings: list[dict] = []

    def add(severity: str, points: int, code: str, message: str) -> None:
        findings.append({"severity": severity, "points": points,
                         "code": code, "message": message})

    if account is None:
        add("info", 0, "account_not_found",
            "Account does not exist on this network (never funded, or wrong network). "
            "No balance or signer exposure can be checked yet.")
        return {"address": address, "network": network, "exists": False,
                "risk_score": 0, "risk_band": "unknown", "findings": findings,
                "summary": {}}

    balances = account.get("balances", []) or []
    native = next((b for b in balances if b.get("asset_type") == "native"), {})
    trustlines = [b for b in balances if b.get("asset_type") != "native"]
    signers = account.get("signers", []) or []
    thresholds = account.get("thresholds", {}) or {}
    low = int(thresholds.get("low_threshold", 0) or 0)
    med = int(thresholds.get("med_threshold", 0) or 0)
    high = int(thresholds.get("high_threshold", 0) or 0)
    master = next((s for s in signers if s.get("key") == address), None)
    master_weight = int(master.get("weight", 0)) if master else 0
    extra_signers = [s for s in signers if s.get("key") != address]
    flags = account.get("flags", {}) or {}
    home_domain = account.get("home_domain") or None
    data_entries = account.get("data", {}) or {}

    # --- Signer / threshold exposure (the core of this checker) ---
    if high == 0 and extra_signers:
        add("critical", 40, "high_threshold_zero_with_extra_signers",
            "High threshold is 0 while extra signers exist: signer-change operations "
            "need no meaningful signature weight beyond a listed signer. Raise thresholds.")
    elif high == 0:
        add("low", 5, "default_thresholds_zero",
            "Thresholds are the default 0/0/0. With one master key this is normal for a "
            "new account, but it gives no separation between payment and signer-change "
            "authority; set explicit thresholds before adding signers or holding value.")
    if master is None:
        add("high", 20, "master_signer_missing",
            "Master key is not listed as a signer; control depends entirely on other signers.")
    elif master_weight == 0:
        add("info", 0, "master_key_disabled",
            "Master key weight is 0 (disabled). Good for multisig vaults, but recovery "
            "depends entirely on the remaining signers.")
    elif not extra_signers and master_weight > 0 and master_weight >= high:
        add("medium", 15, "single_key_controls_account",
            f"Single master key (weight {master_weight}, high threshold {high}) controls "
            "this account alone. One leaked secret key = full account takeover. Consider a "
            "hardware-backed signer or multisig for accounts holding real value.")
    elif high and master_weight >= high:
        add("high", 25, "master_key_alone_meets_high",
            f"Master key weight {master_weight} alone meets the high threshold ({high}) "
            "even though extra signers exist, so multisig does not protect signer changes.")

    for signer in extra_signers:
        weight = int(signer.get("weight", 0) or 0)
        key = signer.get("key", "?")
        if high and weight >= high:
            add("critical", 35, "extra_signer_alone_meets_high",
                f"Extra signer {key} (weight {weight}) alone meets the high threshold "
                f"({high}): that one key can change signers and take over the account.")
        elif med and weight >= med:
            add("medium", 10, "extra_signer_meets_medium",
                f"Extra signer {key} (weight {weight}) alone meets the medium threshold "
                f"({med}), which typically covers payments.")
        else:
            add("info", 2, "extra_signer_present",
                f"Extra signer {key} (weight {weight}, type {signer.get('type', '?')}) "
                "is configured. Confirm you still control / trust this signer.")
    if len(extra_signers) >= 4:
        add("medium", 8, "many_signers",
            f"{len(extra_signers)} extra signers widen the attack surface; audit each one.")

    if (0 < low <= med <= high and extra_signers and master_weight and master_weight < high
            and all(int(s.get("weight", 0) or 0) < high for s in extra_signers)):
        add("info", 0, "multisig_thresholds_sane",
            "Thresholds increase low <= medium <= high and no single master key "
            "meets the high threshold: multisig shape looks sane.")

    # --- Trustlines / balances ---
    if len(trustlines) > 10:
        add("medium", 8, "many_trustlines",
            f"{len(trustlines)} trustlines: each issuer is a counterparty you trust. "
            "Remove trustlines you no longer use (they also lock reserve XLM).")
    for line in trustlines:
        code = line.get("asset_code", "?")
        issuer = line.get("asset_issuer", "?")
        if line.get("is_authorized") is False:
            add("low", 4, "trustline_not_authorized",
                f"Trustline {code} ({issuer}) is not authorized by its issuer; "
                "funds of this asset may be frozen or unusable.")
        limit = _dec(line.get("limit", "0"))
        if limit >= Decimal("922337203685.4775807") / 2:
            add("low", 3, "trustline_huge_limit",
                f"Trustline {code} has a near-maximum limit; a compromised issuer "
                "could flood the account. Prefer a limit close to what you hold.")

    # --- Issuer flags / identity ---
    if flags.get("auth_clawback_enabled"):
        add("medium", 8, "clawback_enabled",
            "auth_clawback_enabled is set: if this account issues assets, it can claw "
            "them back from holders. Holders should know; issuers should document it.")
    if flags.get("auth_revocable") and not flags.get("auth_required"):
        add("low", 3, "auth_revocable_without_required",
            "auth_revocable is set without auth_required; review issuer flag combination.")
    if trustlines and not home_domain:
        add("info", 1, "no_home_domain",
            "No home_domain set. For issuers/anchors a home_domain links the account "
            "to a stellar.toml identity file; for personal accounts this is optional.")
    if data_entries:
        add("info", 1, "data_entries_present",
            f"{len(data_entries)} data entr{'y' if len(data_entries)==1 else 'ies'} on-chain "
            f"({', '.join(sorted(data_entries)[:5])}). Data entries are public forever; "
            "never store secrets in them.")
    if account.get("inflation_destination"):
        add("info", 1, "inflation_destination_set",
            f"Inflation destination is set to {account['inflation_destination']} "
            "(legacy setting; confirm it is intentional).")

    xlm = _dec(native.get("balance", "0"))
    if network == "public" and xlm > 0 and master_weight and master_weight >= high and not extra_signers:
        add("medium", 10, "funded_single_key_mainnet",
            "Funded mainnet account controlled by one key. The balance at risk is "
            "whatever this account holds; multisig/hardware signing reduces that risk.")

    score = min(100, sum(f["points"] for f in findings))
    if any(f["severity"] == "critical" for f in findings):
        score = max(score, 45)  # a critical exposure is never merely "medium"
    band = ("low" if score < 20 else "medium" if score < 45
            else "high" if score < 70 else "critical")
    return {
        "address": address, "network": network, "exists": True,
        "risk_score": score, "risk_band": band, "findings": findings,
        "summary": {
            "xlm_balance": str(xlm),
            "trustline_count": len(trustlines),
            "trustlines": [
                {"asset_code": t.get("asset_code"), "asset_issuer": t.get("asset_issuer"),
                 "balance": t.get("balance"), "limit": t.get("limit"),
                 "is_authorized": t.get("is_authorized")}
                for t in trustlines],
            "master_key_weight": master_weight,
            "signers": signers,
            "thresholds": {"low": low, "medium": med, "high": high},
            "home_domain": home_domain,
            "flags": flags,
            "sequence": account.get("sequence"),
            "num_subentries": account.get("num_subentries"),
            "last_modified_ledger": account.get("last_modified_ledger"),
        },
    }


def render_text(report: dict) -> str:
    lines = [
        "Qovenant Stellar Exposure Checker (read-only)",
        f"Network : {report['network']}",
        f"Account : {report['address']}",
        f"Exists  : {'yes' if report['exists'] else 'no'}",
    ]
    if report["exists"]:
        s = report["summary"]
        lines += [
            f"XLM balance        : {s['xlm_balance']}",
            f"Trustlines         : {s['trustline_count']}",
            f"Master key weight  : {s['master_key_weight']}",
            f"Thresholds L/M/H   : {s['thresholds']['low']}/{s['thresholds']['medium']}/{s['thresholds']['high']}",
            f"Signers            : {len(s['signers'])}",
            f"Home domain        : {s['home_domain'] or '(none)'}",
            f"Flags              : {s['flags']}",
        ]
        for t in s["trustlines"]:
            lines.append(f"  - {t['asset_code']} issuer={t['asset_issuer']} "
                         f"balance={t['balance']} limit={t['limit']} authorized={t['is_authorized']}")
    lines += [f"Risk score: {report['risk_score']}/100 ({report['risk_band']})", "Findings:"]
    if report["findings"]:
        for f in sorted(report["findings"], key=lambda x: -x["points"]):
            lines.append(f"  [{f['severity'].upper():8s} +{f['points']:2d}] {f['code']}: {f['message']}")
    else:
        lines.append("  (none)")
    lines.append("Note: exposure report only, not an audit. Never enter a secret key anywhere to 'fix' a finding.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only Stellar account exposure checker (Horizon).")
    parser.add_argument("address", help="Stellar public account ID (G...). Never a secret key.")
    parser.add_argument("--network", choices=sorted(HORIZON), default="testnet")
    parser.add_argument("--horizon", help="Override Horizon base URL")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of text")
    args = parser.parse_args(argv)

    if args.address.startswith("S") and len(args.address) == 56:
        parser.error("That looks like a SECRET key. Never share it. Pass the public G... address instead.")
    if not valid_account_id(args.address):
        parser.error("Invalid Stellar account ID (expected a checksummed G... address).")

    horizon = args.horizon or HORIZON[args.network]
    try:
        account = fetch_account(args.address, horizon)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    report = analyse(account, args.address, args.network)
    print(json.dumps(report, indent=2) if args.json else render_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
