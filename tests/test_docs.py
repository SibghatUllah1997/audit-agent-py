from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
ROADMAP = ROOT / "ROADMAP.md"


def test_readme_documents_new_rule_codes() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A016 | MEDIUM" in text
    assert "| A017 | LOW" in text


def test_roadmap_marks_zero_address_and_magic_numbers_done() -> None:
    text = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 24: Add rule for missing zero-address checks" in text
    assert "- [x] Day 25: Add rule for magic numbers without constants" in text


def test_constructor_call_rule_is_documented_and_marked_done() -> None:
    assert "| A018 | MEDIUM" in README.read_text(encoding="utf-8")
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 26: Add rule for external calls in constructors" in roadmap


def test_payable_and_only_owner_rules_are_documented_and_marked_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A019 | MEDIUM" in text
    assert "| A020 | HIGH" in text
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 27: Add rule for payable functions w/o withdraw paths" in roadmap
    assert "- [x] Day 28: Add rule for incorrect `onlyOwner` patterns" in roadmap


def test_rules_reference_is_generated_from_the_catalog() -> None:
    from sibaudit.rules import render_markdown

    rules_doc = ROOT / "docs" / "RULES.md"
    assert rules_doc.read_text(encoding="utf-8") == render_markdown(), (
        "docs/RULES.md is stale; run `python -m sibaudit.rules > docs/RULES.md`"
    )


def test_rule_examples_are_documented_and_marked_done() -> None:
    assert "sibaudit --explain" in README.read_text(encoding="utf-8")
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 29: Add doc examples for each rule with rationale" in roadmap


def test_ecrecover_and_stipend_rules_are_documented_and_days_34_35_are_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A021 | HIGH" in text
    assert "| A022 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-16" in changelog
    assert "A021" in changelog
    assert "A022" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 34: Add rule A021: `ecrecover` without a zero-address / "
        "identity check on the recovered signer"
    ) in roadmap
    assert (
        "- [x] Day 35: Add rule A022: ether `transfer`/`send` (2300-gas stipend) "
        "used instead of `call`"
    ) in roadmap


def test_floating_pragma_rule_is_documented_and_day_36_is_done() -> None:
    assert "| A023 | LOW" in README.read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A023" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 36: Add rule A023: floating Solidity pragma (`^` / `>=`) in production sources"
    ) in roadmap


def test_encode_packed_and_initializer_rules_are_documented_and_days_37_38_are_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A024 | HIGH" in text
    assert "| A025 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-17" in changelog
    assert "A024" in changelog
    assert "A025" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 37: Add rule A024: hash collisions from `abi.encodePacked` of dynamic types"
    ) in roadmap
    assert (
        "- [x] Day 38: Add rule A025: upgradeable initializer left public, or "
        "`_disableInitializers` missing in the constructor"
    ) in roadmap



def test_signature_replay_rule_is_documented_and_day_39_is_done() -> None:
    assert "| A026 | HIGH" in README.read_text(encoding="utf-8")
    assert "A026" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 39: Add rule A026: signature-replay risk "
        "(signed data missing nonce, deadline, or chain id)"
    ) in roadmap


def test_extcodesize_and_layout_discovery_are_documented_and_days_40_41_are_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A027 | HIGH" in text
    assert "foundry.toml" in text
    assert "hardhat.config.js" in text
    assert "src/" in text and "contracts/" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-18" in changelog
    assert "A027" in changelog
    assert "Foundry" in changelog
    assert "Hardhat" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 40: Add rule A027: `extcodesize == 0` used as an EOA check "
        "(breaks under constructor and EIP-7702)"
    ) in roadmap
    assert (
        "- [x] Day 41: Discover Foundry and Hardhat layouts (`src/`, `contracts/`) "
        "when a directory is scanned with no paths"
    ) in roadmap


def test_baseline_update_and_v0_2_catalog_are_documented_and_days_43_44_are_done() -> None:
    readme = README.read_text(encoding="utf-8")
    assert "--update-baseline" in readme
    assert "docs/catalog-v0.2.md" in readme
    assert "examples/catalog/" in readme
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-19" in changelog
    assert "--update-baseline" in changelog
    assert "A021" in changelog and "A027" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 43: Add a baseline auto-update command that records current "
        "findings without hiding new ones later"
    ) in roadmap
    assert (
        "- [x] Day 44: Tag v0.2.0 and publish a rule catalog with examples for A021–A027"
    ) in roadmap


def test_fail_on_and_html_report_are_documented_and_day_42_is_done() -> None:
    readme = README.read_text(encoding="utf-8")
    assert "--fail-on" in readme
    assert "--html-report" in readme
    assert "SIBAUDIT_FAIL_ON" in readme
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "--fail-on" in changelog
    assert "--html-report" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 42: Add an HTML summary report and a `--fail-on` exit policy"
    ) in roadmap


def test_config_and_filters_are_documented_and_days_31_32_are_done() -> None:
    from sibaudit.config import load_config

    text = README.read_text(encoding="utf-8")
    assert "sibaudit.toml" in text
    assert "[tool.sibaudit]" in text
    assert "--min-severity" in text
    assert "--only" in text
    assert "--except" in text
    assert "SIBAUDIT_MIN_SEVERITY" in text
    assert "SIBAUDIT_ONLY" in text
    assert "SIBAUDIT_EXCEPT" in text
    assert "examples/sibaudit.toml" in text
    sample = load_config(ROOT / "examples" / "sibaudit.toml")
    assert sample.rules["A017"].enabled is False
    assert sample.rules["A006"].severity == "LOW"
    assert sample.rules["A001"].severity == "HIGH"
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-13" in changelog
    assert "sibaudit.toml" in changelog
    assert "--min-severity" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 31: Add `sibaudit.toml` / `pyproject` config for enabling, "
        "disabling, and setting severity of rules"
    ) in roadmap
    assert (
        "- [x] Day 32: Add `--min-severity` and `--only` / `--except` CLI filters, "
        "honored by the existing GitHub Action too"
    ) in roadmap


def test_suggest_is_documented_and_days_one_and_thirty_are_done() -> None:
    from sibaudit.suggest import hint_for

    text = README.read_text(encoding="utf-8")
    assert "--suggest" in text
    assert "--suggest-catalog" in text
    assert "--suggest-cmd" in text
    assert "examples/suggest/" in text
    assert f"hint: {hint_for('A001')}" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-12" in changelog
    assert "--suggest" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 1: Minimal CLI + 2 rules (tx.origin, unchecked call)" in roadmap
    assert "- [x] Day 30: Optional LLM-assisted suggestions (offline/local first)" in roadmap


def test_erc20_return_rule_is_documented_and_day_46_is_done() -> None:
    assert "| A028 | MEDIUM" in README.read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-20 (day 46)" in changelog
    assert "A028" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "# Phase 3" in roadmap
    assert (
        "- [x] Day 46: Add rule A028: ERC-20 `transfer` / `transferFrom` / `approve` "
        "return value ignored (no SafeERC20 or check)"
    ) in roadmap


def test_unbounded_loop_and_changed_since_are_documented_and_days_47_48_are_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A029 | HIGH" in text
    assert "--changed-since" in text
    assert "SIBAUDIT_CHANGED_SINCE" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-20" in changelog
    assert "A029" in changelog
    assert "--changed-since" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 47: Add rule A029: loop over an unbounded storage array in a "
        "state-changing function (gas DoS)"
    ) in roadmap
    assert (
        "- [x] Day 48: Add `--changed-since REF` to scan only Solidity files "
        "changed against a git ref"
    ) in roadmap


def test_unlimited_approve_and_output_file_are_documented_and_days_50_51_are_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A030 | MEDIUM" in text
    assert "--output" in text
    assert "SIBAUDIT_OUTPUT" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-21" in changelog
    assert "A030" in changelog
    assert "--output" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 50: Add rule A030: ERC-20 `approve` of `type(uint256).max` "
        "(unlimited allowance)"
    ) in roadmap
    assert (
        "- [x] Day 51: Add `--output FILE` to write the chosen `--format` to a "
        "file (CI artifact)"
    ) in roadmap


def test_prevrandao_rule_is_documented_and_day_52_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A031 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-23" in changelog
    assert "A031" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "# Phase 4" in roadmap
    assert (
        "- [x] Day 52: Add rule A031: `block.prevrandao` / `block.difficulty` used as "
        "randomness (proposer can bias it)"
    ) in roadmap
    assert "Day 55: Cache per-file findings" in roadmap


def test_latest_round_and_junit_are_documented_and_days_53_54_are_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A032 | HIGH" in text
    assert "--format junit" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-23" in changelog
    assert "A032" in changelog
    assert "junit" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 53: Add rule A032: Chainlink `latestRoundData` used without a "
        "staleness or `answer > 0` check"
    ) in roadmap
    assert (
        "- [x] Day 54: Add `--format junit` so CI dashboards can show findings as "
        "failed test cases"
    ) in roadmap


def test_scan_cache_is_documented_and_day_55_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "--cache .sibaudit-cache.json" in text
    assert "SIBAUDIT_CACHE" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-24" in changelog
    assert "--cache FILE" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 55: Cache per-file findings by content hash" in roadmap


def test_latest_answer_and_zero_slippage_are_documented_and_days_56_57_are_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A033 | HIGH" in text
    assert "| A034 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-24" in changelog
    assert "A033" in changelog
    assert "A034" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "# Phase 5" in roadmap
    assert (
        "- [x] Day 56: Add rule A033: Chainlink `latestAnswer` used without an "
        "`answer > 0` check"
    ) in roadmap
    assert (
        "- [x] Day 57: Add rule A034: Uniswap-style swap with `amountOutMin` / "
        "`amountOutMinimum` of 0 (no slippage)"
    ) in roadmap


def test_zero_deadline_permit_is_documented_and_day_58_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A035 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-25" in changelog
    assert "A035" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 58: Add rule A035: EIP-2612 `permit` called with a zero deadline" in roadmap


def test_spot_oracle_and_msg_value_loop_are_documented_and_days_60_61_are_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A036 | HIGH" in text
    assert "| A037 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-25" in changelog
    assert "A036" in changelog
    assert "A037" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "# Phase 6" in roadmap
    assert (
        "- [x] Day 60: Add rule A036: AMM `getReserves` / `slot0` used as a "
        "spot-price oracle"
    ) in roadmap
    assert "- [x] Day 61: Add rule A037: `msg.value` read inside a loop" in roadmap


def test_zero_deadline_swap_is_documented_and_day_62_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A038 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-26" in changelog
    assert "A038" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 62: Add rule A038: Uniswap-style swap with `deadline` of 0" in roadmap


def test_balance_of_this_is_documented_and_day_63_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A039 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-26" in changelog
    assert "A039" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 63: Add rule A039: `balanceOf(address(this))` used as the "
        "amount received after a transfer"
    ) in roadmap


def test_quoted_min_swap_is_documented_and_day_64_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A040 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-30" in changelog
    assert "A040" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "# Phase 7" in roadmap
    assert (
        "- [x] Day 64: Add rule A040: Uniswap-style swap uses a same-transaction "
        "`getAmountsOut` / `quote` as `amountOutMin`"
    ) in roadmap


def test_ignored_erc4626_is_documented_and_day_65_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A041 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-11-30" in changelog
    assert "A041" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 65: Add rule A041: ERC-4626 `deposit` / `mint` / `withdraw` / "
        "`redeem` return ignored (no slippage check)"
    ) in roadmap


def test_approve_zero_reset_is_documented_and_day_66_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A042 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A042" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "# Phase 8" in roadmap
    assert (
        "- [x] Day 66: Add rule A042: ERC-20 `approve` to a non-zero amount without "
        "resetting to 0 first (USDT-style tokens revert)"
    ) in roadmap


def test_unsafe_erc721_is_documented_and_days_67_69_are_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A043 | HIGH" in text
    assert "--format gitlab" in text
    assert "--timings" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-12-01" in changelog
    assert "A043" in changelog
    assert "gitlab" in changelog
    assert "--timings" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 67: Add rule A043: ERC-721 `_mint` / `transferFrom` to an "
        "arbitrary receiver instead of `_safeMint` / `safeTransferFrom`"
    ) in roadmap
    assert (
        "- [x] Day 68: Add `--format gitlab` (Code Quality JSON) so findings "
        "show up in GitLab merge request widgets"
    ) in roadmap
    assert (
        "- [x] Day 69: Add `--timings` to print per-rule detector time to "
        "stderr, to spot slow rules on large repos"
    ) in roadmap


def test_arbitrary_from_is_documented_and_day_70_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A044 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A044" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "# Phase 9" in roadmap
    assert (
        "- [x] Day 70: Add rule A044: ERC-20 `transferFrom` / `safeTransferFrom` "
        "pulling from a caller-supplied `from` address"
    ) in roadmap


def test_arbitrary_delegatecall_is_documented_and_day_71_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A045 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A045" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 71: Add rule A045: `delegatecall` to a target address taken "
        "from a function argument"
    ) in roadmap


def test_sonarqube_format_is_documented_and_day_73_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "--format sonarqube" in text
    assert "sonar.externalIssuesReportPaths" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-12-07" in changelog
    assert "sonarqube" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 73: Add `--format sonarqube` (generic issue import JSON) for "
        "SonarQube dashboards"
    ) in roadmap
    assert "# Phase 10" in roadmap


def test_unguarded_permit_is_documented_and_day_74_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A046 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A046" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 74: Add rule A046: ERC-20 `permit` called without a `try` / "
        "`catch` or allowance fallback (front-run griefing)"
    ) in roadmap


def test_unchecked_param_subtraction_is_documented_and_day_75_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A047 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A047" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 75: Add rule A047" in roadmap



def test_csv_format_is_documented_and_day_76_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "--format csv" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "`--format csv`" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 76: Add `--format csv` for spreadsheet triage of findings" in roadmap


def test_division_before_multiplication_is_documented_and_day_77_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A048 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A048" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 77: Add rule A048" in roadmap


def test_summary_flag_is_documented_and_day_78_is_done() -> None:
    assert "`--summary`" in README.read_text(encoding="utf-8")
    assert "SIBAUDIT_SUMMARY" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Day 78: Add `--summary` to print a per-severity and per-rule count table "
        "after the findings"
    ) in roadmap


def test_timestamp_deadline_is_documented_and_day_79_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A049 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A049" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 79: Add rule A049" in roadmap


def test_ndjson_format_is_documented_and_day_80_is_done() -> None:
    assert "`--format ndjson`" in README.read_text(encoding="utf-8")
    assert "`--format ndjson`" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 80: Add `--format ndjson`" in roadmap


def test_fee_on_transfer_rule_is_documented_and_day_81_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A050 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A050" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 81: Add rule A050" in roadmap
    assert "# Phase 12" in roadmap


def test_checkstyle_format_is_documented_and_day_82_is_done() -> None:
    assert "`--format checkstyle`" in README.read_text(encoding="utf-8")
    assert "`--format checkstyle`" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 82: Add `--format checkstyle`" in roadmap


def test_fixed_gas_call_rule_is_documented_and_day_83_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A051 | LOW" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A051" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 83: Add rule A051" in roadmap
    assert "# Phase 12" in roadmap


def test_sort_flag_is_documented_and_day_84_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "`--sort severity|path|rule`" in text
    assert "SIBAUDIT_SORT" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "`--sort severity|path|rule`" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 84: Add `--sort severity|path|rule`" in roadmap
    assert "# Phase 12" in roadmap


def test_unsafe_downcast_rule_is_documented_and_day_85_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A052 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A052" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 85: Add rule A052" in roadmap
    assert "# Phase 13" in roadmap


def test_hardcoded_decimals_rule_is_documented_and_day_86_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A053 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A053" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 86: Add rule A053" in roadmap
    assert "# Phase 13" in roadmap


def test_group_by_flag_is_documented_and_day_87_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "`--group-by rule|file`" in text
    assert "SIBAUDIT_GROUP_BY" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "`--group-by rule|file`" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 87: Add `--group-by rule|file`" in roadmap
    assert "# Phase 13" in roadmap


def test_erc2771_sender_rule_is_documented_and_day_88_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A054 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A054" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 88: Add rule A054" in roadmap
    phase13 = roadmap.split("# Phase 13", 1)[1]
    if "# Phase 14" in phase13:
        phase13 = phase13.split("# Phase 14", 1)[0]
    assert "- [ ] Day" not in phase13


def test_delete_mapping_rules_are_documented_and_days_89_90_are_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A055 | MEDIUM" in text
    assert "| A056 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A055" in changelog
    assert "A056" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 89: Add rule A055" in roadmap
    assert "- [x] Day 90: Add rule A056" in roadmap
    assert "# Phase 14" in roadmap


def test_first_deposit_rule_is_documented_and_day_91_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A057 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A057" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 91: Add rule A057" in roadmap


def test_max_findings_flag_is_documented_and_day_92_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "`--max-findings N`" in text
    assert "SIBAUDIT_MAX_FINDINGS" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "`--max-findings N`" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 92: Add `--max-findings N`" in roadmap
    phase14 = roadmap.split("# Phase 14", 1)[1]
    if "# Phase 15" in phase14:
        phase14 = phase14.split("# Phase 15", 1)[0]
    assert "- [ ] Day" not in phase14


def test_authorize_upgrade_rule_is_documented_and_day_93_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A058 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A058" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 93: Add rule A058" in roadmap
    assert "# Phase 15" in roadmap


def test_empty_catch_rule_is_documented_and_day_94_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A059 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A059" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 94: Add rule A059" in roadmap


def test_quiet_flag_is_documented_and_day_95_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "`--quiet`" in text
    assert "SIBAUDIT_QUIET" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "`--quiet`" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 95: Add `--quiet`" in roadmap


def test_predictable_create2_rule_is_documented_and_day_96_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A060 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A060" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 96: Add rule A060" in roadmap


def test_constant_create2_rule_is_documented_and_day_97_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A061 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A061" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 97: Add rule A061" in roadmap


def test_cached_domain_separator_rule_is_documented_and_day_98_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A062 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A062" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 98: Add rule A062" in roadmap


def test_eip712_domain_fields_rule_is_documented_and_day_99_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A063 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A063" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 99: Add rule A063" in roadmap


def test_missing_eip712_prefix_rule_is_documented_and_day_100_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A064 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A064" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 100: Add rule A064" in roadmap


def test_stale_signature_nonce_rule_is_documented_and_day_101_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A065 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A065" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 101: Add rule A065" in roadmap


def test_unauthenticated_flash_callback_rule_is_documented_and_day_102_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A066 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A066" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 102: Add rule A066" in roadmap


def test_unchecked_flash_initiator_rule_is_documented_and_day_103_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A067 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A067" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 103: Add rule A067" in roadmap


def test_arbitrary_eth_send_rule_is_documented_and_day_104_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A068 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A068" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 104: Add rule A068" in roadmap


def test_this_balance_as_received_rule_is_documented_and_day_105_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A069 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A069" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 105: Add rule A069" in roadmap


def test_payable_multicall_rule_is_documented_and_day_106_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A070 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A070" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 106: Add rule A070" in roadmap


def test_double_msg_value_rule_is_documented_and_day_107_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A071 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A071" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 107: Add rule A071" in roadmap


def test_unsafe_erc1155_rule_is_documented_and_day_108_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A072 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A072" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 108: Add rule A072" in roadmap


def test_unchecked_receiver_callback_rule_is_documented_and_day_109_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A073 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A073" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 109: Add rule A073" in roadmap


def test_signature_malleability_rule_is_documented_and_day_110_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A074 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A074" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 110: Add rule A074" in roadmap


def test_unchecked_tokens_received_rule_is_documented_and_day_111_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A075 | HIGH" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A075" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 111: Add rule A075" in roadmap


def test_strict_balance_rule_is_documented_and_day_112_is_done() -> None:
    text = README.read_text(encoding="utf-8")
    assert "| A076 | MEDIUM" in text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "A076" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert "- [x] Day 112: Add rule A076" in roadmap


def test_shared_comment_free_source_is_documented() -> None:
    readme = README.read_text(encoding="utf-8")
    assert "Comments are stripped once per file" in readme
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## 2026-12-30" in changelog
    roadmap = ROADMAP.read_text(encoding="utf-8")
    assert (
        "- [x] Drop the line-by-line comment handling: every rule reads the same "
        "comment-free source"
    ) in roadmap
