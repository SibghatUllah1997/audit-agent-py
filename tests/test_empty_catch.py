from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A059"]


def test_flags_empty_catch(tmp_path: Path) -> None:
    source = """
interface ITarget { function pong() external; }
contract Pinger {
    function ping(ITarget target) external {
        try target.pong() {} catch {}
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "MEDIUM"
    assert finding.line_number == 6
    assert "empty catch" in finding.message
    assert "swallows a revert" in finding.message
    assert "catch {}" in finding.line_text
    hint = hint_for("A059", finding.message)
    assert "catch" in hint
    assert "revert" in hint


def test_flags_named_catch_clauses_and_bytes_catch(tmp_path: Path) -> None:
    source = """
interface ITarget { function pong() external; }
contract Pinger {
    function a(ITarget target) external {
        try target.pong() {} catch Error(string memory reason) {}
    }
    function b(ITarget target) external {
        try target.pong() {} catch Panic(uint256 code) {}
    }
    function c(ITarget target) external {
        try target.pong() {} catch (bytes memory lowLevelData) {}
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [6, 9, 12]
    assert "catch Error(string memory reason) {}" in findings[0].line_text
    assert "catch Panic(uint256 code) {}" in findings[1].line_text
    assert "catch (bytes memory lowLevelData) {}" in findings[2].line_text


def test_flags_multiline_and_comment_only_catch(tmp_path: Path) -> None:
    source = """
interface ITarget { function pong() external; }
contract Pinger {
    function a(ITarget target) external {
        try target.pong()
        {
        }
        catch
        {
        }
    }
    function b(ITarget target) external {
        try target.pong() {
        } catch {
            // swallow
            /* still empty */
        }
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [9, 15]


def test_flags_create_this_and_call_options(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    function spawn() external {
        try new Widget() {} catch {}
    }
    function spawnSalted(bytes32 salt) external {
        try new Widget{salt: salt}() {} catch {}
    }
    function ping() external {
        try this.spawn() {} catch {}
    }
    function pay(address target) external payable {
        try ISink(target).take{value: msg.value}() {} catch {}
    }
}
interface ISink { function take() external payable; }
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 4
    assert "new Widget()" in findings[0].line_text
    assert "salt:" in findings[1].line_text
    assert "this.spawn()" in findings[2].line_text
    assert "value: msg.value" in findings[3].line_text


def test_flags_only_the_empty_clause_when_mixed(tmp_path: Path) -> None:
    source = """
interface ITarget { function pong() external; }
contract Pinger {
    event Failed();
    function ping(ITarget target) external {
        try target.pong() {} catch Error(string memory reason) {
            revert(reason);
        } catch {
        }
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert findings[0].line_number == 9
    assert "revert(reason)" not in findings[0].line_text


def test_handled_catch_is_quiet(tmp_path: Path) -> None:
    source = """
interface ITarget { function pong() external; }
contract Pinger {
    event Failed(string reason);
    bool public failed;
    function a(ITarget target) external {
        try target.pong() {} catch {
            revert("pong failed");
        }
    }
    function b(ITarget target) external {
        try target.pong() {} catch Error(string memory reason) {
            emit Failed(reason);
        }
    }
    function c(ITarget target) external {
        try target.pong() {} catch {
            failed = true;
        }
    }
    function d(ITarget target) external returns (bool) {
        try target.pong() {
            return true;
        } catch {
            return false;
        }
    }
    function e(ITarget target) external {
        try target.pong() {} catch {
            require(false, "pong");
        }
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_comments_and_strings_are_not_a_catch(tmp_path: Path) -> None:
    source = """
interface ITarget { function pong() external; }
contract Pinger {
    function ping(ITarget target) external {
        // try target.pong() {} catch {}
        /* try target.pong() {} catch {} */
        string memory note = "try target.pong() {} catch {}";
        try target.pong() {} catch {
            revert(note);
        }
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_ignore_next_line_is_honored(tmp_path: Path) -> None:
    source = """
interface ITarget { function pong() external; }
contract Pinger {
    function ping(ITarget target) external {
        try target.pong() {}
        // sibaudit:ignore-next-line
        catch {}
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_nested_try_flags_inner_empty_catch(tmp_path: Path) -> None:
    source = """
interface ITarget { function pong() external; function ping() external; }
contract Pinger {
    function run(ITarget target) external {
        try target.ping() {
            try target.pong() {} catch {}
        } catch {
            revert("ping failed");
        }
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert "try target.pong() {} catch {}" in findings[0].line_text
