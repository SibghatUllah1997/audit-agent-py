# Roadmap (30 tiny daily steps)

- [x] Day 1: Minimal CLI + 2 rules (tx.origin, unchecked call)
- [x] Day 2: Add rule for `delegatecall` usage with comments
- [x] Day 3: Add rule for `selfdestruct`/`suicide`
- [x] Day 4: Support JSON output format
- [x] Day 5: Add file-level ignores via `// sibaudit:ignore-next-line`
- [x] Day 6: Add severity levels and codes documentation
- [x] Day 7: Add rule for state variable shadowing
- [x] Day 8: Add rule for `block.timestamp` time manipulation checks
- [x] Day 9: Add rule for numeric underflow/overflow patterns (pre-0.8)
- [x] Day 10: Add rule for reentrancy-prone external calls (heuristic)
- [x] Day 11: Add rule for missing access control on sensitive funcs
- [x] Day 12: Add rule for `tx.gasprice` reliance
- [x] Day 13: Add rule for `assert` misuse (business logic)
- [x] Day 14: Add rule for events missing critical parameters
- [x] Day 15: Add rule for `blockhash` misuse
- [x] Day 16: Configurable include/exclude globs
- [x] Day 17: Baseline suppression file
- [x] Day 18: Rich summary report with counts per rule
- [x] Day 19: VS Code task snippet examples
- [x] Day 20: Add `pre-commit` sample config
- [x] Day 21: Add GitHub Action to annotate findings
- [x] Day 22: Add rule for dangerous `tx.origin` comparisons depth
- [x] Day 23: Add rule for uninitialized `address` variables
- [x] Day 24: Add rule for missing zero-address checks
- [x] Day 25: Add rule for magic numbers without constants
- [x] Day 26: Add rule for external calls in constructors
- [x] Day 27: Add rule for payable functions w/o withdraw paths
- [x] Day 28: Add rule for incorrect `onlyOwner` patterns
- [x] Day 29: Add doc examples for each rule with rationale
- [x] Day 30: Optional LLM-assisted suggestions (offline/local first)

# Phase 2

More rules and scanner UX, still one small shippable step per day. Keep the analyzer heuristic and dependency-free unless a step explicitly adds a library.

- [x] Day 31: Add `sibaudit.toml` / `pyproject` config for enabling, disabling, and setting severity of rules
- [x] Day 32: Add `--min-severity` and `--only` / `--except` CLI filters, honored by the existing GitHub Action too
- [x] Day 33: Add a file-level `// sibaudit:ignore-file` directive and honor it in the scanner
- [x] Day 34: Add rule A021: `ecrecover` without a zero-address / identity check on the recovered signer
- [x] Day 35: Add rule A022: ether `transfer`/`send` (2300-gas stipend) used instead of `call`
- [x] Day 36: Add rule A023: floating Solidity pragma (`^` / `>=`) in production sources
- [x] Day 37: Add rule A024: hash collisions from `abi.encodePacked` of dynamic types
- [x] Day 38: Add rule A025: upgradeable initializer left public, or `_disableInitializers` missing in the constructor
- [x] Day 39: Add rule A026: signature-replay risk (signed data missing nonce, deadline, or chain id)
- [x] Day 40: Add rule A027: `extcodesize == 0` used as an EOA check (breaks under constructor and EIP-7702)
- [x] Day 41: Discover Foundry and Hardhat layouts (`src/`, `contracts/`) when a directory is scanned with no paths
- [x] Day 42: Add an HTML summary report and a `--fail-on` exit policy (for example, fail only on high)
- [x] Day 43: Add a baseline auto-update command that records current findings without hiding new ones later
- [x] Day 44: Tag v0.2.0 and publish a rule catalog with examples for A021–A027
- [x] Day 45: Add `--format sarif` (SARIF 2.1.0) with stable fingerprints and a code scanning upload example

# Phase 3

Token-handling rules and CI-facing output. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 46: Add rule A028: ERC-20 `transfer` / `transferFrom` / `approve` return value ignored (no SafeERC20 or check)
- [x] Day 47: Add rule A029: loop over an unbounded storage array in a state-changing function (gas DoS)
- [x] Day 48: Add `--changed-since REF` to scan only Solidity files changed against a git ref
- [x] Day 49: Add `--format markdown` for PR comments and `$GITHUB_STEP_SUMMARY`, grouped by severity
- [x] Day 50: Add rule A030: ERC-20 `approve` of `type(uint256).max` (unlimited allowance)
- [x] Day 51: Add `--output FILE` to write the chosen `--format` to a file (CI artifact)

# Phase 4

Randomness and oracle rules, plus faster repeat scans. Still one shippable step per day.

- [x] Day 52: Add rule A031: `block.prevrandao` / `block.difficulty` used as randomness (proposer can bias it)
- [x] Day 53: Add rule A032: Chainlink `latestRoundData` used without a staleness or `answer > 0` check
- [x] Day 54: Add `--format junit` so CI dashboards can show findings as failed test cases
- [x] Day 55: Cache per-file findings by content hash so repeat scans of large repos skip unchanged files

# Phase 5

Leftover oracle checks and DeFi swap guards. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 56: Add rule A033: Chainlink `latestAnswer` used without an `answer > 0` check
- [x] Day 57: Add rule A034: Uniswap-style swap with `amountOutMin` / `amountOutMinimum` of 0 (no slippage)
- [x] Day 58: Add rule A035: EIP-2612 `permit` called with a zero deadline
- [x] Day 59: Print cache hit/miss counts to stderr when `--cache` is set

# Phase 6

Spot-price oracles and payable-loop bugs. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 60: Add rule A036: AMM `getReserves` / `slot0` used as a spot-price oracle
- [x] Day 61: Add rule A037: `msg.value` read inside a loop
- [x] Day 62: Add rule A038: Uniswap-style swap with `deadline` of 0
- [x] Day 63: Add rule A039: `balanceOf(address(this))` used as the amount received after a transfer

# Phase 7

Quoted-min swaps and vault slippage. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 64: Add rule A040: Uniswap-style swap uses a same-transaction `getAmountsOut` / `quote` as `amountOutMin`
- [x] Day 65: Add rule A041: ERC-4626 `deposit` / `mint` / `withdraw` / `redeem` return ignored (no slippage check)

# Phase 8

Token quirks and faster CI feedback. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 66: Add rule A042: ERC-20 `approve` to a non-zero amount without resetting to 0 first (USDT-style tokens revert)
- [x] Day 67: Add rule A043: ERC-721 `_mint` / `transferFrom` to an arbitrary receiver instead of `_safeMint` / `safeTransferFrom`
- [x] Day 68: Add `--format gitlab` (Code Quality JSON) so findings show up in GitLab merge request widgets
- [x] Day 69: Add `--timings` to print per-rule detector time to stderr, to spot slow rules on large repos

# Phase 9

Approval-draining bugs and faster scans on big repos. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 70: Add rule A044: ERC-20 `transferFrom` / `safeTransferFrom` pulling from a caller-supplied `from` address
- [x] Day 71: Add rule A045: `delegatecall` to a target address taken from a function argument
- [x] Day 72: Add `--jobs N` to run detectors on files in parallel worker processes
- [x] Day 73: Add `--format sonarqube` (generic issue import JSON) for SonarQube dashboards

# Phase 10

Safer defaults for permit and unchecked math, plus one more report format. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 74: Add rule A046: ERC-20 `permit` called without a `try` / `catch` or allowance fallback (front-run griefing)
- [x] Day 75: Add rule A047: user-controlled subtraction inside an `unchecked` block with no prior bound check
- [x] Day 76: Add `--format csv` for spreadsheet triage of findings

# Phase 11

Precision and deadline bugs, plus two reporting helpers. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 77: Add rule A048: division before multiplication (`a / b * c`) loses precision
- [x] Day 78: Add `--summary` to print a per-severity and per-rule count table after the findings
- [x] Day 79: Add rule A049: `block.timestamp` passed as a swap or order `deadline`
- [x] Day 80: Add `--format ndjson` (one JSON finding per line) for log pipelines

# Phase 12

Fee-on-transfer accounting and two more reporting helpers. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 81: Add rule A050: a deposit credits the `amount` argument after `transferFrom` instead of the balance actually received (fee-on-transfer tokens)
- [x] Day 82: Add `--format checkstyle` (Checkstyle XML) so Jenkins and other XML-based CI tools can show findings
- [x] Day 83: Add rule A051: low-level `call` with a hardcoded `gas:` value
- [x] Day 84: Add `--sort severity|path|rule` to choose the order findings are reported in

# Phase 13

Integer truncation, decimals assumptions and meta-tx sender bugs, plus a group-by view for long reports. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 85: Add rule A052: caller-supplied integer cast to a smaller type (`uint128(amount)`) with no bound check before it
- [x] Day 86: Add rule A053: token amounts scaled with a hardcoded `1e18` / `10**18` instead of the token's `decimals()`
- [x] Day 87: Add `--group-by rule|file` so text output prints one heading per rule or file
- [x] Day 88: Add rule A054: `msg.sender` read directly in a contract that inherits `ERC2771Context` (should use `_msgSender()`)

# Phase 14

`delete` does not clear mappings. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 89: Add rule A055: `delete` of a mapping-typed variable (keys and values stay)
- [x] Day 90: Add rule A056: `delete` of a struct that contains a mapping (nested mapping is not cleared)
- [x] Day 91: Add rule A057: ERC-4626 first deposit mints shares 1:1 when `totalSupply()` is 0 (inflation attack)
- [x] Day 92: Add `--max-findings N` to cap how many findings are printed (CI logs)

# Phase 15

Upgradeable-proxy caller checks. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 93: Add rule A058: UUPS `_authorizeUpgrade` with no caller check (anyone can replace the implementation)
- [x] Day 94: Add rule A059: empty `catch` that swallows a revert on an external call
- [x] Day 95: Add `--quiet` to suppress the text summary footer (machine formats stay as they are)
- [x] Day 96: Add rule A060: `create2` salt derived only from `msg.sender` / `block.timestamp` (front-runnable)
- [x] Day 97: Add rule A061: `create2` salt is a constant / `bytes32(0)` (address is known before the tx)

# Phase 16

EIP-712 domain separators. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 98: Add rule A062: EIP-712 `DOMAIN_SEPARATOR` cached as `immutable` / `constant` (stale chain id after a fork)
- [x] Day 99: Add rule A063: EIP-712 domain typehash missing `chainId` or `verifyingContract`

# Phase 17

EIP-712 digest prefix and nonce consumption. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 100: Add rule A064: EIP-712 typed-data hash missing the `\x19\x01` prefix
- [x] Day 101: Add rule A065: signature nonce is read but never incremented (replay)

# Phase 18

Flash-loan callback authentication. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 102: Add rule A066: flash-loan / AMM callback without checking `msg.sender` is the pool
- [x] Day 103: Add rule A067: flash-loan callback that does not require the initiator is this contract

# Phase 19

Native ETH sends and accounting. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 104: Add rule A068: ETH `call{value:}` / `transfer` / `send` to a caller-supplied address
- [x] Day 105: Add rule A069: `address(this).balance` used as the ETH amount just received
- [x] Day 106: Add rule A070: payable `multicall` that `delegatecall`s (`msg.value` is shared across subcalls)
- [x] Day 107: Add rule A071: `call{value: msg.value}` made more than once in one function (the same payment is forwarded twice)

# Phase 20

Token receiver callbacks. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 108: Add rule A072: ERC-1155 `_mint` / `safeTransferFrom` to an arbitrary receiver instead of checking `onERC1155Received`
- [x] Day 109: Add rule A073: ERC-721 / ERC-1155 receiver callback that does not require the operator is this contract

# Phase 21

Signature malleability and token hooks. Same pace: one shippable step per day, heuristic and dependency-free.

- [x] Day 110: Add rule A074: replay guard keyed by the signature bytes, with no check that `s` is in the lower half of the curve
- [x] Day 111: Add rule A075: ERC-777 `tokensReceived` hook that does not check `msg.sender` is the token
- [x] Day 112: Add rule A076: strict `==` against `token.balanceOf(address(this))` or `address(this).balance` that a donation can break

# Phase 22

Accuracy before more rules. The list stops at A076 until the rules already here can be trusted: a scanner that misses `call.value(x)()` does not need a 77th check.

- [x] Day 113: Parse low-level calls as expressions (options, old `.value().gas()` form, several lines) and follow the success flag through the function (A002)
- [x] Day 114: Rebuild A008 on read, call, write order for each storage variable, through internal functions, and score both rules on smartbugs-curated in CI
- [x] Drop the line-by-line comment handling: every rule reads the same comment-free source
- [x] A009: resolve modifiers and inherited checks instead of matching names
- [ ] A007: only arithmetic on values a caller can choose
- [ ] Give each finding a confidence, and keep style rules (A006, A017, A023) out of the default run
- [ ] Follow imports, so a base contract in another file counts

Later: A077, a low-level call that copies all returndata with no size cap (returndata bomb).
