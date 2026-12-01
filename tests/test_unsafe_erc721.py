from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths


def _scan(tmp_path: Path, body: str) -> list:
    (tmp_path / "C.sol").write_text(body)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A043"]


def test_flags_mint_and_transfer_from_in_erc721(tmp_path: Path) -> None:
    body = """
pragma solidity 0.8.20;
contract Nft {
    function tokenURI(uint256) external view returns (string memory);
    function mint(address to, uint256 id) external {
        _mint(to, id);
    }
    function move(address from, address to, uint256 id) external {
        transferFrom(from, to, id);
    }
}
"""
    findings = _scan(tmp_path, body)
    assert len(findings) == 2
    assert all(f.severity == "HIGH" for f in findings)
    assert "_mint(to, id);" in findings[0].line_text
    assert "transferFrom(from, to, id);" in findings[1].line_text
    assert "_safeMint" in findings[0].message


def test_safe_helpers_and_function_headers_stay_quiet(tmp_path: Path) -> None:
    body = """
pragma solidity 0.8.20;
contract Nft {
    function tokenURI(uint256) external view returns (string memory);
    function _mint(address to, uint256 id) internall virtual {}
    function transferFrom(address from, address to, uint256 id) public {}
    function mint(address to, uint256 id) external {
        _safeMint(to, id);
    }
    function move(address from, address to, uint256 id) external {
        safeTransferFrom(from, to, id);
    }
}
"""
    assert _scan(tmp_path, body) == []


def test_erc20_mint_stays_quiet(tmp_path: Path) -> None:
    body = """
pragma solidity 0.8.20;
contract Token {
    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
"""
    assert _scan(tmp_path, body) == []


def test_comment_and_ignore_next_line_stay_quiet(tmp_path: Path) -> None:
    body = """
pragma solidity 0.8.20;
contract Nft {
    function ownerOf(uint256) external view returns (address);
    function mint(address to, uint256 id) external {
        // _mint(to, id);
        // sibaudit:ignore-next-line
        _mint(to, id);
    }
}
"""
    assert _scan(tmp_path, body) == []


def test_erc20_transfer_in_same_file_stays_quiet(tmp_path: Path) -> None:
    body = """
pragma solidity 0.8.20;
interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}
contract Vault {
    IERC20 public token;
    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount));
    }
}
contract Nft {
    function tokenURI(uint256) external view returns (string memory);
    function mint(address to, uint256 id) external { _mint(to, id); }
}
"""
    findings = _scan(tmp_path, body)
    assert len(findings) == 1
    assert "_mint(to, id);" in findings[0].line_text
