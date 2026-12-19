"""Offline unit tests (synthetic Horizon-shaped fixtures, no network)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from qovenant_stellar import analyse, valid_account_id  # noqa: E402

ADDR = "GASYKQXV47TPTB6HKXWZNB6IRVPMTQ6M6B27IM5L2LYMNYBX2O53YJAL"
OTHER = "GDVDKQFP665JAO7A2LSHNLQIUNYNAAIGJ6FYJVMG4DT3YJQQJSRBLQDG"


def base_account(**over):
    acct = {
        "balances": [{"asset_type": "native", "balance": "100.0000000"}],
        "signers": [{"key": ADDR, "weight": 1, "type": "ed25519_public_key"}],
        "thresholds": {"low_threshold": 0, "med_threshold": 0, "high_threshold": 0},
        "flags": {}, "data": {}, "sequence": "1", "num_subentries": 0,
    }
    acct.update(over)
    return acct


def codes(report):
    return {f["code"] for f in report["findings"]}


def test_valid_account_id():
    assert valid_account_id(ADDR)
    assert not valid_account_id(ADDR[:-1] + "A")  # broken checksum/length-safe
    assert not valid_account_id("not-an-address")


def test_missing_account():
    report = analyse(None, ADDR, "testnet")
    assert report["exists"] is False and report["risk_band"] == "unknown"


def test_single_key_default_thresholds_flagged():
    # Fresh Friendbot-style account: weight 1, thresholds 0/0/0.
    report = analyse(base_account(), ADDR, "testnet")
    assert "default_thresholds_zero" in codes(report)
    assert "single_key_controls_account" in codes(report)
    assert report["risk_band"] == "medium"


def test_extra_signer_alone_meets_high_is_critical():
    acct = base_account(
        signers=[{"key": ADDR, "weight": 1, "type": "ed25519_public_key"},
                 {"key": OTHER, "weight": 3, "type": "ed25519_public_key"}],
        thresholds={"low_threshold": 1, "med_threshold": 2, "high_threshold": 3},
    )
    report = analyse(acct, ADDR, "testnet")
    assert "extra_signer_alone_meets_high" in codes(report)
    assert report["risk_band"] in {"high", "critical"}


def test_sane_multisig_scores_low():
    acct = base_account(
        signers=[{"key": ADDR, "weight": 1, "type": "ed25519_public_key"},
                 {"key": OTHER, "weight": 1, "type": "ed25519_public_key"}],
        thresholds={"low_threshold": 1, "med_threshold": 2, "high_threshold": 2},
        home_domain="example.org",
    )
    report = analyse(acct, ADDR, "testnet")
    assert "multisig_thresholds_sane" in codes(report)
    assert report["risk_band"] == "low"


if __name__ == "__main__":
    for name, fn in sorted(dict(globals()).items()):
        if name.startswith("test_"):
            fn()
            print(f"PASS {name}")
    print("All offline tests passed.")
