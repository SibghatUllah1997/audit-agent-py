from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths

HEADER = """
pragma solidity 0.8.20;
"""


def _scan(tmp_path: Path, body: str) -> list:
    (tmp_path / "C.sol").write_text(HEADER + body)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A045"]


def test_flags_delegatecall_to_a_parameter(tmp_path: Path) -> None:
    body = """
contract Proxy {
    function run(address target, bytes memory data) external {
        target.delegatecall(data);
    }
}
"""
    findings = _scan(tmp_path, body)
    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert "target.delegatecall(data)" in findings[0].line_text
    assert '"target"' in findings[0].message


def test_flags_wrapped_and_gas_forms(tmp_path: Path) -> None:
    body = """
contract Proxy {
    function a(address impl, bytes memory data) public {
        (bool ok, ) = address(impl).delegatecall(data);
        require(ok);
    }
    function b(address to, bytes memory data) external {
        (to).delegatecall{gas: 100000}(data);
    }
}
"""
    findings = _scan(tmp_path, body)
    assert [f.line_text.strip()[:24] for f in findings] == [
        "(bool ok, ) = address(im",
        "(to).delegatecall{gas: 1",
    ]


def test_stored_implementation_stays_quiet(tmp_path: Path) -> None:
    body = """
contract Proxy {
    address public implementation;
    function fallback() external {
        implementation.delegatecall(msg.data);
    }
    function upgrade(address next) external {
        implementation = next;
    }
}
"""
    assert _scan(tmp_path, body) == []


def test_checked_or_restricted_targets_stay_quiet(tmp_path: Path) -> None:
    body = """
contract Proxy {
    address public implementation;
    mapping(address => bool) public allowed;
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner); _; }

    function viaEq(address target, bytes memory data) external {
        require(target == implementation, "bad");
        target.delegatecall(data);
    }
    function viaList(address target, bytes memory data) external {
        require(allowed[target], "bad");
        target.delegatecall(data);
    }
    function viaOwner(address target, bytes memory data) external onlyOwner {
        target.delegatecall(data);
    }
    function viaSender(address target, bytes memory data) external {
        require(msg.sender == owner, "not owner");
        target.delegatecall(data);
    }
    function _run(address target, bytes memory data) internal {
        target.delegatecall(data);
    }
}
"""
    assert _scan(tmp_path, body) == []
