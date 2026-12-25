from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A068"]


def test_flags_call_value_to_a_parameter(tmp_path: Path) -> None:
    source = """
contract Payout {
    function pay(address to, uint256 amount) external {
        (bool ok, ) = to.call{value: amount}("");
        require(ok);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 5
    assert '"to"' in finding.message
    assert "caller-supplied" in finding.message
    assert "to.call{value: amount}" in finding.line_text
    hint = hint_for("A068", finding.message)
    assert "msg.sender" in hint


def test_flags_payable_wrap_transfer_send_and_old_value_syntax(tmp_path: Path) -> None:
    source = """
contract Payout {
    function a(address payable to, uint256 amount) public {
        to.transfer(amount);
    }
    function b(address payable user, uint256 amount) external {
        user.send(amount);
    }
    function c(address dest, uint256 amount) external {
        (bool ok, ) = dest.call.value(amount)("");
        require(ok);
    }
    function d(address who, uint256 amount) external {
        (bool ok, ) = payable(address(who)).call{gas: 50000, value: amount}("");
        require(ok);
    }
}
"""
    findings = _scan(tmp_path, source)
    names = " ".join(f.message for f in findings)
    assert len(findings) == 4
    assert '"to"' in names
    assert '"user"' in names
    assert '"dest"' in names
    assert '"who"' in names


def test_flags_multiline_call_on_the_dot_line(tmp_path: Path) -> None:
    source = """
contract Payout {
    function pay(address to, uint256 amount) external {
        (bool ok, ) = to
            .call{value: amount}("");
        require(ok);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert findings[0].line_number == 6
    assert ".call{value: amount}" in findings[0].line_text


def test_msg_sender_recipient_is_quiet(tmp_path: Path) -> None:
    source = """
contract Payout {
    function pay(address to, uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        to;
    }
    function pull(uint256 amount) external {
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok);
    }
    function viaHelper(uint256 amount) external {
        (bool ok, ) = _msgSender().call{value: amount}("");
        require(ok);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_recipient_equals_sender_is_quiet(tmp_path: Path) -> None:
    source = """
contract Payout {
    function pay(address to, uint256 amount) external {
        require(to == msg.sender, "self");
        (bool ok, ) = to.call{value: amount}("");
        require(ok);
    }
    function other(address user, uint256 amount) external {
        if (msg.sender != user) revert();
        (bool ok, ) = user.call{value: amount}("");
        require(ok);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_stored_or_allowlisted_recipient_is_quiet(tmp_path: Path) -> None:
    source = """
contract Payout {
    address public immutable treasury;
    mapping(address => bool) public allowed;
    constructor(address who) {
        require(who != address(0), "zero");
        treasury = who;
    }
    function toTreasury(uint256 amount) external {
        (bool ok, ) = treasury.call{value: amount}("");
        require(ok);
    }
    function toListed(address to, uint256 amount) external {
        require(allowed[to], "list");
        (bool ok, ) = to.call{value: amount}("");
        require(ok);
    }
    function toNamed(address to, uint256 amount) external {
        require(to == treasury, "treasury");
        (bool ok, ) = to.call{value: amount}("");
        require(ok);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_only_owner_and_role_and_helper_are_quiet(tmp_path: Path) -> None:
    source = """
contract Payout {
    address public owner;
    modifier onlyOwner() {
        require(msg.sender == owner);
        _;
    }
    function a(address to, uint256 amount) external onlyOwner {
        (bool ok, ) = to.call{value: amount}("");
        require(ok);
    }
    function b(address to, uint256 amount) external onlyRole(PAYER_ROLE) {
        (bool ok, ) = to.call{value: amount}("");
        require(ok);
    }
    function c(address to, uint256 amount) external {
        require(msg.sender == owner, "owner");
        (bool ok, ) = to.call{value: amount}("");
        require(ok);
    }
    function d(address to, uint256 amount) external {
        _checkOwner();
        (bool ok, ) = to.call{value: amount}("");
        require(ok);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_internal_private_view_and_erc20_transfer_are_quiet(tmp_path: Path) -> None:
    source = """
interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}
contract Payout {
    IERC20 public token;
    function _pay(address to, uint256 amount) internal {
        (bool ok, ) = to.call{value: amount}("");
        require(ok);
    }
    function hidden(address to, uint256 amount) private {
        to.transfer(amount);
    }
    function peek(address to) external view returns (address) {
        return to;
    }
    function erc20(address to, uint256 amount) external {
        require(token.transfer(to, amount), "erc20");
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_zero_address_check_is_not_a_recipient_bind(tmp_path: Path) -> None:
    source = """
contract Payout {
    function pay(address to, uint256 amount) external {
        require(to != address(0), "zero");
        (bool ok, ) = to.call{value: amount}("");
        require(ok);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert '"to"' in findings[0].message


def test_comments_and_strings_are_not_a_send_or_a_bind(tmp_path: Path) -> None:
    source = """
contract Payout {
    function pay(address to, uint256 amount) external {
        // to.call{value: amount}("");
        /* require(to == msg.sender); */
        string memory note = "to.call{value: amount}";
        (bool ok, ) = to.call{value: amount}("");
        require(ok);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1


def test_ignore_next_line_is_honored(tmp_path: Path) -> None:
    source = """
contract Payout {
    function pay(address to, uint256 amount) external {
        // sibaudit:ignore-next-line
        (bool ok, ) = to.call{value: amount}("");
        require(ok);
    }
}
"""
    assert _scan(tmp_path, source) == []
