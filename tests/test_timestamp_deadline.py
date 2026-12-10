from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, body: str) -> list:
    source = f"pragma solidity 0.8.20;\ncontract C {{\n{body}\n}}\n"
    (tmp_path / "C.sol").write_text(source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A049"]


def test_flags_block_timestamp_as_a_v2_deadline(tmp_path: Path) -> None:
    body = """
    function swap(uint256 amountIn, address[] calldata path) external {
        router.swapExactTokensForTokens(amountIn, 1, path, msg.sender, block.timestamp);
    }
"""
    findings = _scan(tmp_path, body)
    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert findings[0].line_number == 5
    assert "block.timestamp" in findings[0].line_text


def test_flags_a_timestamp_plus_an_offset(tmp_path: Path) -> None:
    body = """
    function swap(uint256 amountIn, address[] calldata path) external {
        router.swapExactTokensForTokens(
            amountIn, 1, path, msg.sender, block.timestamp + 15 minutes
        );
    }
    function swapMore(uint256 amountIn, address[] calldata path) external {
        router.swapTokensForExactTokens(amountIn, 1, path, msg.sender, block.timestamp+grace);
    }
"""
    assert [f.line_number for f in _scan(tmp_path, body)] == [5, 10]


def test_flags_the_four_argument_eth_swap(tmp_path: Path) -> None:
    body = """
    function buy(address[] calldata path) external payable {
        router.swapExactETHForTokens{value: msg.value}(1, path, msg.sender, block.timestamp);
    }
"""
    assert len(_scan(tmp_path, body)) == 1


def test_flags_a_call_that_spans_several_lines(tmp_path: Path) -> None:
    body = """
    function swap(uint256 amountIn, address[] calldata path) external {
        router.swapExactTokensForTokens(
            amountIn,
            1,
            path,
            msg.sender,
            block.timestamp
        );
    }
"""
    findings = _scan(tmp_path, body)
    assert len(findings) == 1
    assert findings[0].line_number == 5


def test_flags_a_v3_params_struct_with_a_timestamp_deadline(tmp_path: Path) -> None:
    body = """
    function swap(uint256 amountIn) external returns (uint256) {
        return router.exactInputSingle(
            ISwapRouter.ExactInputSingleParams({
                tokenIn: tokenA,
                tokenOut: tokenB,
                fee: 3000,
                recipient: msg.sender,
                deadline: block.timestamp,
                amountIn: amountIn,
                amountOutMinimum: 1,
                sqrtPriceLimitX96: 0
            })
        );
    }
"""
    findings = _scan(tmp_path, body)
    assert len(findings) == 1


def test_flags_a_v3_params_struct_built_before_the_call(tmp_path: Path) -> None:
    body = """
    function swap(uint256 amountIn) external returns (uint256) {
        ISwapRouter.ExactInputSingleParams memory params = ISwapRouter.ExactInputSingleParams({
            tokenIn: tokenA,
            tokenOut: tokenB,
            fee: 3000,
            recipient: msg.sender,
            deadline: block.timestamp,
            amountIn: amountIn,
            amountOutMinimum: 1,
            sqrtPriceLimitX96: 0
        });
        return router.exactInputSingle(params);
    }
"""
    assert len(_scan(tmp_path, body)) == 1


def test_quiet_when_the_deadline_comes_from_the_caller(tmp_path: Path) -> None:
    body = """
    function swap(uint256 amountIn, address[] calldata path, uint256 deadline) external {
        router.swapExactTokensForTokens(amountIn, 1, path, msg.sender, deadline);
    }
    function swapV3(uint256 amountIn, uint256 deadline) external returns (uint256) {
        return router.exactInputSingle(
            ISwapRouter.ExactInputSingleParams({
                tokenIn: tokenA,
                tokenOut: tokenB,
                fee: 3000,
                recipient: msg.sender,
                deadline: deadline,
                amountIn: amountIn,
                amountOutMinimum: 1,
                sqrtPriceLimitX96: 0
            })
        );
    }
"""
    assert _scan(tmp_path, body) == []


def test_quiet_when_the_timestamp_is_not_the_deadline(tmp_path: Path) -> None:
    body = """
    function swap(uint256 amountIn, address[] calldata path, uint256 deadline) external {
        lastSwapAt = block.timestamp;
        router.swapExactTokensForTokens(amountIn, 1, path, msg.sender, deadline);
        emit Swapped(msg.sender, block.timestamp);
    }
"""
    assert _scan(tmp_path, body) == []


def test_quiet_for_a_timestamp_derived_from_a_caller_value(tmp_path: Path) -> None:
    body = """
    function swap(uint256 amountIn, address[] calldata path, uint256 ttl) external {
        router.swapExactTokensForTokens(amountIn, 1, path, msg.sender, block.timestamp + ttl * 2);
    }
"""
    assert _scan(tmp_path, body) == []


def test_quiet_in_comments_and_with_an_ignore_directive(tmp_path: Path) -> None:
    body = """
    function swap(uint256 amountIn, address[] calldata path, uint256 deadline) external {
        // router.swapExactTokensForTokens(amountIn, 1, path, msg.sender, block.timestamp);
        /* router.swapExactTokensForTokens(amountIn, 1, path, msg.sender, block.timestamp); */
        router.swapExactTokensForTokens(amountIn, 1, path, msg.sender, deadline);
    }
    function legacy(uint256 amountIn, address[] calldata path) external {
        // sibaudit:ignore-next-line
        router.swapExactTokensForTokens(amountIn, 1, path, msg.sender, block.timestamp);
    }
"""
    assert _scan(tmp_path, body) == []


def test_has_a_fix_hint() -> None:
    assert "deadline" in hint_for("A049")
    assert "caller" in hint_for("A049")


def test_flags_the_fee_on_transfer_swap_variant(tmp_path: Path) -> None:
    body = """
    function swap(uint256 amountIn, address[] calldata path) external {
        router.swapExactTokensForTokensSupportingFeeOnTransferTokens(
            amountIn, 1, path, msg.sender, block.timestamp
        );
    }
"""
    assert len(_scan(tmp_path, body)) == 1


def test_flags_v3_exact_output_with_a_timestamp_deadline(tmp_path: Path) -> None:
    body = """
    function buy(uint256 amountOut, uint256 amountInMax) external returns (uint256) {
        return router.exactOutputSingle(
            ISwapRouter.ExactOutputSingleParams({
                tokenIn: tokenA,
                tokenOut: tokenB,
                fee: 3000,
                recipient: msg.sender,
                deadline: block.timestamp + 10 minutes,
                amountOut: amountOut,
                amountInMaximum: amountInMax,
                sqrtPriceLimitX96: 0
            })
        );
    }
"""
    assert len(_scan(tmp_path, body)) == 1


def test_quiet_for_a_stored_deadline_and_for_a_bare_pair_swap(tmp_path: Path) -> None:
    body = """
    uint256 public swapDeadline;
    function swap(uint256 amountIn, address[] calldata path) external {
        router.swapExactTokensForTokens(amountIn, 1, path, msg.sender, swapDeadline);
        IPair(pair).swap(0, 100, msg.sender, new bytes(0));
    }
"""
    assert _scan(tmp_path, body) == []


def test_zero_deadline_is_left_to_the_zero_deadline_rule(tmp_path: Path) -> None:
    body = """
    function swap(uint256 amountIn, address[] calldata path) external {
        router.swapExactTokensForTokens(amountIn, 1, path, msg.sender, 0);
    }
"""
    assert _scan(tmp_path, body) == []


def test_cli_explain_describes_a049() -> None:
    import subprocess
    import sys

    proc = subprocess.run(
        [sys.executable, "-m", "sibaudit", "--explain", "A049"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    assert proc.stdout.startswith("A049 (MEDIUM): block.timestamp used as a swap deadline")
    assert "Take the deadline from the caller" in proc.stdout
