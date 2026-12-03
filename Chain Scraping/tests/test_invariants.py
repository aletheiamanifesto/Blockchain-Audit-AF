"""Invariant generator (2e): classe/capability -> invarianti + ponte regola->PoC."""

from __future__ import annotations

from scout.fastpath.classify import Classification
from scout.fastpath.invariants import invariants_confirming, invariants_for


def test_vault_invariants():
    invs = invariants_for("erc4626_vault")
    ids = {i.id for i in invs}
    assert "INV-4626-SHARE-PRICE-MONOTONE" in ids
    assert all(i.applies_to == "erc4626_vault" for i in invs)


def test_capabilities_add_invariants():
    c = Classification(primary="erc4626_vault", tags=["erc4626_vault", "erc20"],
                       capabilities=["upgradeable", "mintable"])
    ids = {i.id for i in invariants_for(c)}
    assert "INV-UPGRADE-GATED" in ids and "INV-MINT-GATED" in ids
    assert "INV-4626-SHARE-PRICE-MONOTONE" in ids
    assert "INV-ERC20-SUPPLY-CONSERVED" in ids  # dal tag erc20


def test_no_duplicates_across_tags():
    c = Classification(primary="erc4626_vault", tags=["erc4626_vault", "erc4626_vault", "erc20"])
    invs = invariants_for(c)
    assert len(invs) == len({i.id for i in invs})


def test_unknown_class_only_capabilities():
    c = Classification(primary="unknown", tags=[], capabilities=["upgradeable"])
    ids = {i.id for i in invariants_for(c)}
    assert ids == {"INV-UPGRADE-GATED"}


def test_bridge_to_rule():
    # R11 e' confermata dagli invarianti di share-price (vault) e rate (ctoken)
    ids = {i.id for i in invariants_confirming("R11_DONATION_MANIPULABLE_RATE")}
    assert "INV-4626-SHARE-PRICE-MONOTONE" in ids
    assert "INV-CTOKEN-RATE-MONOTONE" in ids


def test_bridge_mint_rules():
    ids = {i.id for i in invariants_confirming("R10_UNPROTECTED_MINT")}
    assert "INV-ERC20-SUPPLY-CONSERVED" in ids and "INV-MINT-GATED" in ids


def test_upgrade_rule_bridges_to_gate_invariant():
    ids = {i.id for i in invariants_confirming("R06_UNPROTECTED_UPGRADE")}
    assert "INV-UPGRADE-GATED" in ids


def test_reentrancy_rule_bridges_to_invariant():
    ids = {i.id for i in invariants_confirming("R14_CALLBACK_REENTRANCY_MINT")}
    assert "INV-721-NO-REENTRANT-MINT" in ids
