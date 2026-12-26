from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A070"]


def test_flags_payable_multicall_delegatecall_loop(tmp_path: Path) -> None:
    source = """
contract Batcher {
    mapping(address => uint256) public credit;
    function deposit() external payable {
        credit[msg.sender] += msg.value;
    }
    function multicall(bytes[] calldata data) external payable {
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = address(this).delegatecall(data[i]);
            require(ok);
        }
    }
    function withdraw() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 8
    assert '"multicall"' in finding.message
    assert "msg.value" in finding.message
    assert "shared" in finding.message
    assert "function multicall(bytes[] calldata data) external payable" in finding.line_text
    hint = hint_for("A070", finding.message)
    assert "payable" in hint
    assert "msg.value == 0" in hint


def test_flags_function_delegate_call_and_while_and_batch_names(tmp_path: Path) -> None:
    source = """
library Address {
    function functionDelegateCall(address, bytes memory) internal returns (bytes memory) {
        return "";
    }
}
contract Batcher {
    function aggregate(bytes[] calldata data) public payable {
        for (uint256 i = 0; i < data.length; i++) {
            Address.functionDelegateCall(address(this), data[i]);
        }
    }
    function batch(bytes[] memory calls) external payable {
        uint256 i = 0;
        while (i < calls.length) {
            (bool ok, ) = address(this).delegatecall(calls[i]);
            require(ok);
            i++;
        }
    }
    function executeBatch(bytes[] calldata data) external payable {
        for (uint256 i = 0; i < data.length; ++i)
            address(this).delegatecall(data[i]);
    }
}
"""
    findings = _scan(tmp_path, source)
    names = {f.message.split('"')[1] for f in findings}
    assert names == {"aggregate", "batch", "executeBatch"}
    assert all(f.severity == "HIGH" for f in findings)


def test_flags_helper_and_multiline_delegatecall(tmp_path: Path) -> None:
    source = """
contract Batcher {
    function multicall(bytes[] calldata data) external payable {
        _run(data);
    }
    function _run(bytes[] calldata data) internal {
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = address(this)
                .delegatecall(data[i]);
            require(ok);
        }
    }
    function runAll(bytes[] calldata data) external payable {
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = address(this)
                .delegatecall{gas: 100000}(data[i]);
            require(ok);
        }
    }
}
"""
    findings = _scan(tmp_path, source)
    names = {f.message.split('"')[1] for f in findings}
    assert names == {"multicall", "runAll"}


def test_non_payable_multicall_is_quiet(tmp_path: Path) -> None:
    source = """
contract Batcher {
    function multicall(bytes[] calldata data) external {
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = address(this).delegatecall(data[i]);
            require(ok);
        }
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_msg_value_zero_require_is_quiet(tmp_path: Path) -> None:
    source = """
contract Batcher {
    function multicall(bytes[] calldata data) external payable {
        require(msg.value == 0, "no value");
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = address(this).delegatecall(data[i]);
            require(ok);
        }
    }
    function other(bytes[] calldata data) external payable {
        require(0 == msg.value);
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = address(this).delegatecall(data[i]);
            require(ok);
        }
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_if_nonzero_value_reverts_is_quiet(tmp_path: Path) -> None:
    source = """
contract Batcher {
    function multicall(bytes[] calldata data) external payable {
        if (msg.value != 0) revert();
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = address(this).delegatecall(data[i]);
            require(ok);
        }
    }
    function batch(bytes[] calldata data) external payable {
        if (msg.value > 0) {
            revert("no value");
        }
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = address(this).delegatecall(data[i]);
            require(ok);
        }
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_call_instead_of_delegatecall_is_quiet(tmp_path: Path) -> None:
    source = """
contract Batcher {
    function multicall(bytes[] calldata data) external payable {
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = address(this).call(data[i]);
            require(ok);
        }
    }
    function aggregate3Value(bytes[] calldata data) external payable {
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = address(this).call{value: 0}(data[i]);
            require(ok);
        }
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_single_proxy_delegatecall_is_quiet(tmp_path: Path) -> None:
    source = """
contract Proxy {
    address public implementation;
    fallback() external payable {
        implementation.delegatecall(msg.data);
    }
    receive() external payable {
        implementation.delegatecall(msg.data);
    }
    function run(bytes memory data) external payable {
        implementation.delegatecall(data);
    }
    function deposit() external payable {
        (bool ok, ) = implementation.delegatecall(msg.data);
        require(ok);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_internal_private_and_view_are_quiet(tmp_path: Path) -> None:
    source = """
contract Batcher {
    function _multicall(bytes[] calldata data) internal payable {
        for (uint256 i = 0; i < data.length; i++) {
            address(this).delegatecall(data[i]);
        }
    }
    function hidden(bytes[] calldata data) private payable {
        for (uint256 i = 0; i < data.length; i++) {
            address(this).delegatecall(data[i]);
        }
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_comments_and_strings_are_not_a_delegatecall(tmp_path: Path) -> None:
    source = """
contract Batcher {
    function multicall(bytes[] calldata data) external payable {
        // address(this).delegatecall(data[0]);
        /* functionDelegateCall */
        string memory note = "address(this).delegatecall";
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = address(this).call(data[i]);
            require(ok);
        }
        note;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_ignore_next_line_is_honored(tmp_path: Path) -> None:
    source = """
contract Batcher {
    // sibaudit:ignore-next-line
    function multicall(bytes[] calldata data) external payable {
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = address(this).delegatecall(data[i]);
            require(ok);
        }
    }
}
"""
    assert _scan(tmp_path, source) == []
