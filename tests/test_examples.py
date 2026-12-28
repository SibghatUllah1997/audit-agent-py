from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "Vulnerable.sol"


def test_sample_contract_flags_reentrancy_and_access_control() -> None:
    findings = scan_paths([str(EXAMPLES)])
    codes = {f.code for f in findings}
    assert {"A008", "A009"} <= codes
    assert any(f.code == "A008" and ".call" in f.line_text for f in findings)
    assert any(f.code == "A009" and "mint" in f.line_text for f in findings)


def test_sample_contract_flags_event_params_and_blockhash() -> None:
    findings = scan_paths([str(EXAMPLES)])
    codes = {f.code for f in findings}
    assert {"A012", "A013"} <= codes
    assert any(f.code == "A012" and "Transfer" in f.line_text for f in findings)
    assert any(f.code == "A013" and "blockhash" in f.line_text for f in findings)


def test_sample_contract_flags_zero_address_and_magic_numbers() -> None:
    findings = scan_paths([str(EXAMPLES)])
    codes = {f.code for f in findings}
    assert {"A016", "A017"} <= codes
    assert any(f.code == "A016" and "treasury = newTreasury" in f.line_text for f in findings)
    assert any(
        f.code == "A017" and "25" in f.line_text and "10000" in f.line_text for f in findings
    )


def test_sample_contract_flags_constructor_external_call() -> None:
    findings = scan_paths([str(EXAMPLES)])
    assert any(f.code == "A018" and "registry.call" in f.line_text for f in findings)


def test_sample_contract_flags_payable_without_withdraw() -> None:
    findings = scan_paths([str(EXAMPLES)])
    locked = [f for f in findings if f.code == "A019"]
    assert locked
    assert any("donate" in f.message or "donate" in f.line_text for f in locked)
    assert any("receive" in f.message.lower() or "receive()" in f.line_text for f in locked)
    # The main sample already sends ether in withdraw(), so it must stay quiet.
    assert not any("function withdraw()" in f.line_text for f in locked)


def test_sample_contract_flags_broken_only_owner() -> None:
    findings = scan_paths([str(EXAMPLES)])
    broken = [f for f in findings if f.code == "A020"]
    assert broken
    assert any("onlyOwner" in f.line_text for f in broken)
    assert any("never checks the caller" in f.message for f in broken)


def test_sample_contract_flags_unchecked_ecrecover() -> None:
    findings = scan_paths([str(EXAMPLES)])
    recovered = [f for f in findings if f.code == "A021"]
    assert recovered
    assert any("ecrecover" in f.line_text for f in recovered)
    assert any("zero-address" in f.message or "identity" in f.message for f in recovered)


def test_sample_contract_flags_stipend_ether_send() -> None:
    findings = scan_paths([str(EXAMPLES)])
    stipend = [f for f in findings if f.code == "A022"]
    assert stipend
    assert any(".transfer(" in f.line_text for f in stipend)
    assert any("2300" in f.message for f in stipend)


def test_sample_contract_flags_floating_pragma() -> None:
    findings = scan_paths([str(EXAMPLES)])
    floating = [f for f in findings if f.code == "A023"]
    assert len(floating) == 1
    assert floating[0].line_number == 2
    assert "^0.7.6" in floating[0].message


def test_sample_contract_flags_encode_packed_collision() -> None:
    findings = scan_paths([str(EXAMPLES)])
    packed = [f for f in findings if f.code == "A024"]
    assert packed
    assert any("encodePacked" in f.line_text for f in packed)
    assert any("dynamic" in f.message for f in packed)


def test_sample_contract_flags_upgradeable_initializer() -> None:
    findings = scan_paths([str(EXAMPLES)])
    inits = [f for f in findings if f.code == "A025"]
    assert inits
    assert any("initialize" in f.line_text for f in inits)
    assert any("without an initializer lock" in f.message for f in inits)
    assert any("_disableInitializers" in f.message for f in inits)


def test_sample_contract_flags_signature_replay() -> None:
    findings = scan_paths([str(EXAMPLES)])
    replay = [f for f in findings if f.code == "A026"]
    assert len(replay) == 1
    assert "ecrecover" in replay[0].line_text
    assert "no nonce, deadline, chain id" in replay[0].message


def test_sample_contract_flags_extcodesize_eoa_check() -> None:
    findings = scan_paths([str(EXAMPLES)])
    eoa = [f for f in findings if f.code == "A027"]
    assert len(eoa) == 1
    assert "code.length" in eoa[0].line_text
    assert "EOA" in eoa[0].message
    assert eoa[0].severity == "HIGH"


def test_sample_contract_flags_unchecked_erc20_return() -> None:
    findings = scan_paths([str(EXAMPLES)])
    dropped = [f for f in findings if f.code == "A028"]
    assert len(dropped) == 1
    assert "token.transfer(to, amount)" in dropped[0].line_text
    assert dropped[0].severity == "MEDIUM"


def test_sample_contract_flags_unbounded_storage_loop() -> None:
    findings = scan_paths([str(EXAMPLES)])
    loops = [f for f in findings if f.code == "A029"]
    assert len(loops) == 1
    assert "recipients.length" in loops[0].line_text
    assert "run out of gas" in loops[0].message
    assert loops[0].severity == "HIGH"


def test_sample_contract_flags_unlimited_approve() -> None:
    findings = scan_paths([str(EXAMPLES)])
    unlimited = [f for f in findings if f.code == "A030"]
    assert len(unlimited) == 1
    assert "type(uint256).max" in unlimited[0].line_text
    assert "unlimited allowance" in unlimited[0].message
    assert unlimited[0].severity == "MEDIUM"


def test_sample_contract_flags_prevrandao_randomness() -> None:
    findings = scan_paths([str(EXAMPLES)])
    weak = [f for f in findings if f.code == "A031"]
    assert len(weak) == 1
    assert "block.prevrandao" in weak[0].line_text
    assert "VRF" in weak[0].message
    assert weak[0].severity == "MEDIUM"


def test_sample_contract_flags_unchecked_latest_round() -> None:
    findings = scan_paths([str(EXAMPLES)])
    stale = [f for f in findings if f.code == "A032"]
    assert len(stale) == 1
    assert "latestRoundData()" in stale[0].line_text
    assert "staleness" in stale[0].message
    assert stale[0].severity == "HIGH"


def test_sample_contract_flags_unchecked_latest_answer() -> None:
    findings = scan_paths([str(EXAMPLES)])
    stale = [f for f in findings if f.code == "A033"]
    assert len(stale) == 1
    assert "latestAnswer()" in stale[0].line_text
    assert "answer > 0" in stale[0].message
    assert stale[0].severity == "HIGH"


def test_sample_contract_flags_zero_slippage_swap() -> None:
    findings = scan_paths([str(EXAMPLES)])
    swaps = [f for f in findings if f.code == "A034"]
    assert len(swaps) == 1
    assert "swapExactTokensForTokens" in swaps[0].line_text
    assert "amountOutMin 0" in swaps[0].message
    assert swaps[0].severity == "HIGH"


def test_sample_contract_flags_zero_deadline_permit() -> None:
    findings = scan_paths([str(EXAMPLES)])
    permits = [f for f in findings if f.code == "A035"]
    assert len(permits) == 1
    assert "token.permit(" in permits[0].line_text
    assert "deadline 0" in permits[0].message
    assert permits[0].severity == "MEDIUM"


def test_sample_contract_flags_amm_spot_oracle() -> None:
    findings = scan_paths([str(EXAMPLES)])
    spots = [f for f in findings if f.code == "A036"]
    assert len(spots) == 1
    assert "pair.getReserves()" in spots[0].line_text
    assert "flash loan" in spots[0].message
    assert spots[0].severity == "HIGH"


def test_sample_contract_flags_msg_value_in_loop() -> None:
    findings = scan_paths([str(EXAMPLES)])
    loops = [f for f in findings if f.code == "A037"]
    assert len(loops) == 1
    assert "msg.value" in loops[0].line_text
    assert "inside a loop" in loops[0].message
    assert loops[0].severity == "HIGH"


def test_sample_contract_flags_zero_deadline_swap() -> None:
    findings = scan_paths([str(EXAMPLES)])
    swaps = [f for f in findings if f.code == "A038"]
    assert len(swaps) == 1
    assert "minOut, path, msg.sender, 0)" in swaps[0].line_text
    assert "deadline 0" in swaps[0].message
    assert swaps[0].severity == "MEDIUM"


def test_sample_contract_flags_balance_of_this_as_received() -> None:
    findings = scan_paths([str(EXAMPLES)])
    pulls = [f for f in findings if f.code == "A039"]
    assert len(pulls) == 1
    assert "balanceOf(address(this))" in pulls[0].line_text
    assert "donation" in pulls[0].message
    assert pulls[0].severity == "HIGH"


def test_sample_contract_flags_quoted_min_swap() -> None:
    findings = scan_paths([str(EXAMPLES)])
    swaps = [f for f in findings if f.code == "A040"]
    assert len(swaps) == 1
    assert "swapExactTokensForTokens" in swaps[0].line_text
    assert "amountOutMin" in swaps[0].message
    assert swaps[0].severity == "HIGH"


def test_sample_contract_flags_ignored_erc4626_deposit() -> None:
    findings = scan_paths([str(EXAMPLES)])
    vaults = [f for f in findings if f.code == "A041"]
    assert len(vaults) == 1
    assert "vault.deposit(assets, msg.sender)" in vaults[0].line_text
    assert "deposit()" in vaults[0].message
    assert vaults[0].severity == "HIGH"


def test_sample_contract_flags_approve_without_zero_reset() -> None:
    findings = scan_paths([str(EXAMPLES)])
    approves = [f for f in findings if f.code == "A042"]
    assert len(approves) == 1
    assert "token.approve(address(router), amountIn)" in approves[0].line_text
    assert approves[0].severity == "MEDIUM"


def test_sample_contract_flags_unsafe_erc721_mint() -> None:
    findings = scan_paths([str(EXAMPLES)])
    mints = [f for f in findings if f.code == "A043"]
    assert len(mints) == 1
    assert "_mint(to, id);" in mints[0].line_text
    assert mints[0].severity == "HIGH"


def test_sample_contract_flags_arbitrary_from_transfer() -> None:
    findings = scan_paths([str(EXAMPLES)])
    pulls = [f for f in findings if f.code == "A044"]
    assert len(pulls) == 1
    assert "token.transferFrom(from, address(this), amount)" in pulls[0].line_text
    assert pulls[0].severity == "HIGH"


def test_sample_contract_flags_arbitrary_delegatecall() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A045"]
    assert len(hits) == 1
    assert "target.delegatecall(data)" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_unguarded_permit() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A046"]
    assert len(hits) == 1
    assert "token.permit(" in hits[0].line_text
    assert hits[0].severity == "MEDIUM"


def test_sample_contract_flags_unchecked_param_subtraction() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A047"]
    assert len(hits) == 1
    assert "balances[msg.sender] - amount" in hits[0].line_text
    assert hits[0].severity == "MEDIUM"


def test_sample_contract_flags_division_before_multiplication() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A048"]
    assert len(hits) == 1
    assert "amount / scale * price" in hits[0].line_text
    assert hits[0].severity == "MEDIUM"


def test_sample_contract_flags_timestamp_deadline() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A049"]
    assert len(hits) == 1
    assert "block.timestamp" in hits[0].line_text
    assert hits[0].severity == "MEDIUM"


def test_sample_contract_flags_fee_on_transfer_credit() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A050"]
    assert len(hits) == 1
    assert "transferFrom" in hits[0].line_text
    assert hits[0].severity == "MEDIUM"


def test_sample_contract_flags_fixed_gas_call() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A051"]
    assert len(hits) == 1
    assert "gas: 50000" in hits[0].line_text
    assert hits[0].severity == "LOW"


def test_sample_contract_flags_unsafe_downcast() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A052"]
    assert len(hits) == 1
    assert "uint128(amount)" in hits[0].line_text
    assert hits[0].severity == "MEDIUM"


def test_sample_contract_flags_hardcoded_token_decimals() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A053"]
    assert len(hits) == 1
    assert "1e18" in hits[0].line_text
    assert hits[0].severity == "MEDIUM"


def test_sample_contract_flags_erc2771_raw_sender() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A054"]
    assert len(hits) == 1
    assert "points[msg.sender]" in hits[0].line_text
    assert hits[0].severity == "MEDIUM"


def test_sample_contract_flags_delete_whole_mapping() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A055"]
    assert len(hits) == 1
    assert "delete balances" in hits[0].line_text
    assert hits[0].severity == "MEDIUM"


def test_sample_contract_flags_delete_struct_with_mapping() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A056"]
    assert len(hits) == 1
    assert "delete accounts[user]" in hits[0].line_text
    assert hits[0].severity == "MEDIUM"


def test_sample_contract_flags_first_deposit_one_to_one() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A057"]
    assert len(hits) == 1
    assert "return assets" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_unguarded_authorize_upgrade() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A058"]
    assert len(hits) == 1
    assert "function _authorizeUpgrade(address) internal" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_empty_catch() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A059"]
    assert len(hits) == 1
    assert "catch" in hits[0].line_text
    assert hits[0].severity == "MEDIUM"


def test_sample_contract_flags_predictable_create2_salt() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A060"]
    assert len(hits) == 1
    assert "new PredictableClone{salt:" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_constant_create2_salt() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A061"]
    assert len(hits) == 1
    assert "new ConstantClone{salt: bytes32(0)}" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_cached_domain_separator() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A062"]
    assert len(hits) == 1
    assert "bytes32 public immutable DOMAIN_SEPARATOR" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_eip712_domain_fields() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A063"]
    assert len(hits) == 1
    assert "keccak256" in hits[0].line_text
    assert "EIP712Domain" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_missing_eip712_prefix() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A064"]
    assert len(hits) == 1
    assert "keccak256" in hits[0].line_text or "encodePacked" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_stale_signature_nonce() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A065"]
    assert len(hits) == 1
    assert "ecrecover" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_unauthenticated_flash_callback() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A066"]
    assert len(hits) == 1
    assert "uniswapV3FlashCallback" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_unchecked_flash_initiator() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A067"]
    assert len(hits) == 1
    assert "uniswapV2Call" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_arbitrary_eth_send() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A068"]
    assert len(hits) == 1
    assert "to.call{value: amount}" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_this_balance_as_received() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A069"]
    assert len(hits) == 1
    assert "address(this).balance" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_payable_multicall() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A070"]
    assert len(hits) == 1
    assert "function multicall" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_double_msg_value_forward() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A071"]
    assert len(hits) == 1
    assert "rewards.call{value: msg.value}" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_unsafe_erc1155_mint() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A072"]
    assert len(hits) == 1
    assert "_mint(to, id, amount, \"\")" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_unchecked_receiver_callback() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A073"]
    assert len(hits) == 1
    assert "function onERC721Received" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_signature_keyed_replay_guard() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A074"]
    assert len(hits) == 1
    assert "usedSignatures[signature] = true;" in hits[0].line_text
    assert hits[0].severity == "MEDIUM"


def test_sample_contract_flags_unchecked_tokens_received() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A075"]
    assert len(hits) == 1
    assert "function tokensReceived" in hits[0].line_text
    assert hits[0].severity == "HIGH"


def test_sample_contract_flags_strict_balance_equality() -> None:
    findings = scan_paths([str(EXAMPLES)])
    hits = [f for f in findings if f.code == "A076"]
    assert len(hits) == 1
    assert "address(this).balance == GOAL" in hits[0].line_text
    assert hits[0].severity == "MEDIUM"
