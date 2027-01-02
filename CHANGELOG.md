# Changelog

## 2027-01-02
- **Changed:** A007 reports arithmetic that a caller can make wrap, not every line with a `+`. It follows the numbers a caller passes in through the function, and into internal functions of the same file, and reports `+`, `-` and `*` on one that nothing holds back. `+=`, `-=` and `*=` count now; they used to be missed.
- A check before (`require(balance >= amount)`) or after (`require(sum >= amount)`, `assert(c / a == b)`), an early return, SafeMath, a token transfer of the same amount, a type too small to fill the result, and a function only the owner can call keep A007 quiet. The check has to be about the right two values, and a balance that changed in between needs a new one.
- On smartbugs-curated A007 finds 21 of the 23 labelled overflows instead of 6, with 35 findings in all instead of 288. On Uniswap v2 and v3 it went from 200 findings to 17, of which 15 are in contracts under `test/`. CI now scores it with the other two rules.
- Rules see the code of a base contract in another file. Imports are followed by relative path, `remappings.txt`, `foundry.toml`, `node_modules` and `lib`, with `{A as B}` and `as lib` names. An `onlyOwner` in `Owned.sol` that checks nothing is found in the contract that relies on it, and a withdraw function, reentrancy guard or helper in a base counts. A file in the cache is scanned again when one of its bases changes, or when a missing import turns up.
- A009 understands the `initializer` of OpenZeppelin, which keeps its flag in namespaced storage, and a modifier that asks another contract about the caller (`AccessManaged`).
- A005 no longer takes a named mapping key (`mapping(address owner => ...)`), or a parameter in an event or a function written over several lines, for a state variable, and it looks only at variables the contract can see. All 286 findings it had on OpenZeppelin and solmate were one of these. It reports nothing there now.
- Added a small parser for function bodies (`sibaudit/syntax.py`) for rules that need to know which branch or which side of an operator a value is on.

## 2027-01-01
- **Changed:** every rule has a confidence next to its severity, and findings below MEDIUM are hidden by default. That is A006 (`block.timestamp`), A017 (unnamed numbers), and A023 (floating pragma), which were 2,944 of the 3,967 findings on OpenZeppelin, solmate, and Uniswap v2 and v3. A note on stderr says how many were hidden. `--min-confidence LOW` or `SIBAUDIT_MIN_CONFIDENCE=LOW` brings them back, and naming a rule in `--only` or the config file always shows it. Hidden findings do not fail the run.
- JSON and NDJSON records have a `confidence` field, SARIF rules have `precision`, and `--list-rules`, `--explain`, and the rule reference show it.
- A009 reads what a modifier does instead of trusting its name. An `onlyOwner` that checks nothing, compares `msg.sender` with itself or rejects the owner is reported, with the modifier named in the message. `onlymanyowners`, `onlywizard` and any other name are fine when the code checks the caller. Checks in helpers, base contracts in the same file, OpenZeppelin's `_checkRole(role, _msgSender())` style, recovered signers and `caller()` in assembly are followed too.
- A009 finds the variable that guards a contract by how it is used, so the left-over constructor of Rubixi (`creator = msg.sender`) and Parity's `initWallet`, which sets the owners through a helper, are now reported.
- A009 no longer reports old-style constructors, `constant` functions, a local named `owner`, burning your own tokens, a mint the caller pays for, or a function that can run only once. On OpenZeppelin, solmate, and Uniswap v2 and v3 it went from 59 findings to 30, and all but one of those are in mocks and tests. On smartbugs-curated it went from 57 to 26, and it finds 12 of the 21 labelled access control bugs instead of 9.

## 2026-12-30
- Comments are stripped once before any rule runs, so a `tx.origin` or `delegatecall` that lives only in a `//` or `/* */` comment is no longer flagged. A `//` inside a string (a URL, for example) is left alone, and the report still prints the original line.
- Rules no longer each skip comments on their own. That had missed block comments and skipped real code that shared a line with `/* ... */`.
- Marked the shared comment-free source step complete on the roadmap.
- Text inside a string is no longer read as code. Words like `selfdestruct` or `block.timestamp` in a revert message, and version numbers in an import path, used to be findings. That was 71 of the 2,046 findings on the contracts of OpenZeppelin, solmate, and Uniswap v2 and v3, counting the A005 fix below, and nothing new shows up. Only the rules that check a literal, such as an EIP-712 type string, still see it.
- A005 no longer takes the type of an unnamed parameter for its name.
- A comment between two words now leaves a space, so `uint/* wei */x` is not read as `uintx`.

## 2026-12-29
- Added rule A076 to flag `==` / `!=` against `address(this).balance` or `balanceOf(address(this))`, directly or through a local. Anyone can donate a wei, so the check can be broken for good. `>=`, a comparison with zero, tracked accounting, and a before/after comparison stay quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint. Marked day 112 complete.
- A002 now parses the call instead of matching one line. It sees `call{value: x}("")`, `call.value(x).gas(y)(data)`, calls split over lines and an ignored `send`, and it follows the success flag to the end of the function instead of three lines ahead. Returning the flag, passing it to a helper or reading it in assembly counts as a check; only emitting it in an event does not. Calls in comments and strings are no longer reported.
- A008 now looks for a storage variable that is read, then a call that can hand over control, then the first write to that variable. It understands storage pointers, `delete`, `push` / `pop` and tuple assignments, and follows internal functions in the same file. Locals, writes in a branch the call never reaches, reentrancy guards, inline locks and `address.transfer` / `send` (2300 gas) stay quiet.
- Added `benchmarks/smartbugs.py`, which scores both rules on the labelled lines of smartbugs-curated. Reentrancy went from 2 to 30 of 32 lines, unchecked calls from 16 to 72 of 75. CI fails if either drops below 90%.
- The README no longer says the package is on PyPI. It is not published there.

## 2026-12-28
- Added rule A074 to flag a replay guard keyed by the signature bytes (`usedSignatures[sig]`, `used[keccak256(signature)]`, or a key packed from `r`, `s`, `v`) when the function recovers with `ecrecover` and never bounds `s`. `ecrecover` also accepts `n - s`, so the twin signature gets a fresh key and can be replayed. A guard keyed by the digest, a check that `s` is at most `n / 2`, comments, strings and `// sibaudit:ignore-next-line` stay quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Started phase 21 on the roadmap (days 110 to 113) and marked day 110 complete.
- Added rule A075 to flag ERC-777 `tokensReceived` that writes state or calls out without requiring `msg.sender` is the token, so a fake token can credit a deposit. `require(msg.sender == token)`, `onlyToken`, and a hook that only returns stay quiet. Added a sample and a fix hint. Marked day 111 complete.

## 2026-12-27
- Added rule A071 to flag a function that forwards `msg.value` more than once with `call{value: msg.value}`, `transfer` or `send`, so the same ETH can be paid out twice. Sends in opposite `if` / `else` arms, in a branch that returns before the next send, and split amounts stay quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Marked day 107 complete on the roadmap.
- Added rule A072 to flag ERC-1155 `_mint` / `_mintBatch` (and a non-safe `transferFrom`) without `onERC1155Received`, so a contract receiver can be stuck with the token. An acceptance check, minting to `address(this)`, `safeTransferFrom`, and ERC-20 / ERC-721 `_mint` stay quiet. Added a sample and a fix hint.
- Added rule A073 to flag `onERC721Received` / `onERC1155Received` that write state or call out without requiring `operator == address(this)` (or that `msg.sender` is the token), so anyone can transfer a token in and hijack the hook. A callback that only returns the magic selector stays quiet. Added a sample and a fix hint.
- Started phase 20 on the roadmap (days 108 and 109) and marked both complete.

## 2026-12-26
- Added rule A070 to flag a payable `multicall` that `delegatecall`s each subcall, so `msg.value` is shared and a batched deposit can be credited twice. Non-payable multicalls, `require(msg.value == 0)`, and `.call` stay quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Marked day 106 complete on the roadmap and sketched days 107 to 109.

## 2026-12-25
- Added rule A068 to flag ETH sent with `call{value:}` / `transfer` / `send` to a caller-supplied address, so anyone can drain the contract. `msg.sender`, `require(to == msg.sender)`, an allowlist, and `onlyOwner` stay quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Added rule A069 to flag a payable function that credits `address(this).balance` as the amount just received, so a donation can inflate the next depositor's credit. `msg.value`, a before/after snapshot, a sweep, and comparisons stay quiet. Added a sample and a fix hint.
- Started phase 19 on the roadmap (days 104 and 105) and marked both complete.

## 2026-12-24
- Added rule A066 to flag a Uniswap / Pancake / Aave / Balancer / ERC-3156 flash-loan or swap callback that never checks `msg.sender` is the pool, so anyone can call it and steal borrowed funds. `require(msg.sender == pair)`, `verifyCallback`, and `onlyPool` stay quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Added rule A067 to flag a flash-loan callback that never checks the `sender` / `initiator` argument is this contract, so a third party can start the flash and hijack the callback. A pool check alone is not enough; `require(initiator == address(this))` stays quiet. Added a sample and a fix hint.
- Started phase 18 on the roadmap (days 102 and 103) and marked both complete.

## 2026-12-23
- Added rule A064 to flag an EIP-712 typed-data hash that packs the domain separator without the `\x19\x01` prefix, so the digest does not match wallets. Hashing with that prefix, `hex"1901"` / `bytes2(0x1901)`, or `_hashTypedDataV4` stays quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Added rule A065 to flag a signature check that reads `nonces[owner]` but never increments it, so the same signature can be submitted again. `nonces[owner]++`, `_useNonce`, or `used[hash] = true` stays quiet. Added a sample and a fix hint.
- Started phase 17 on the roadmap (days 100 and 101) and marked both complete.

## 2026-12-22
- Added rule A062 to flag an EIP-712 `DOMAIN_SEPARATOR` stored as `immutable` or `constant`, or assigned once in a constructor / `initialize`. After a fork the cached chain id is stale, so signatures from the old chain still verify. Hashing it on every call, or rebuilding when `block.chainid` changes, stays quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Added rule A063 to flag an `EIP712Domain` typehash that omits `chainId` or `verifyingContract`, and a domain `abi.encode` that never passes `block.chainid` or `address(this)`. Signatures can then be replayed on another chain or at another address. Added a sample and a fix hint.
- Marked days 98 and 99 complete on the roadmap.

## 2026-12-21
- Added rule A060 to flag a CREATE2 salt derived only from `msg.sender`, `tx.origin`, `block.timestamp`, or `block.number`. Hashing those fields together still counts; a caller-supplied nonce or a stored counter stays quiet. High-level `new Foo{salt: ...}`, assembly `create2`, and `Create2.deploy` are all checked. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Added rule A061 to flag a CREATE2 salt that is a constant (`0`, `bytes32(0)`, a hex literal, or a named `constant` / `immutable`). The address is known at compile time, so a frontrunner can claim it. Added a sample and a fix hint.
- Marked days 96 and 97 complete on the roadmap.

## 2026-12-18
- Added rule A059 to flag an empty `catch` that swallows a revert from an external call or `new`. Comment-only catches count too; a catch that reverts, logs, or returns stays quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Added `--quiet` (and `SIBAUDIT_QUIET=1`) to skip the counts table at the end of the text report. JSON, SARIF and the other machine formats are unchanged; `--format summary` still prints the table.
- Marked days 94 and 95 complete on the roadmap.

## 2026-12-17
- Added rule A057 to flag an ERC-4626 style vault that mints the first deposit 1:1 when `totalSupply()` is 0 (`if (totalSupply() == 0) shares = assets`, an early `return assets`, the `else` of a `!= 0` check, or a ternary, including a local copy of `totalSupply()`). An attacker can then donate assets to inflate the share price so the next depositor gets fewer shares, possibly none. The virtual shares/assets formula, a first deposit that locks dead shares (`_mint(address(0), ...)`), a scaled first deposit, comments, strings and `// sibaudit:ignore-next-line` stay quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Marked day 91 complete on the roadmap.
- Added `--max-findings N` (and `SIBAUDIT_MAX_FINDINGS`) to print at most N findings. The exit code, `--fail-on`, counts, `--html-report` and baseline updates still use every finding, so a truncated CI log cannot hide a failure. Pair it with `--sort severity`; `--format summary` is not capped.
- Added rule A058 to flag a UUPS `_authorizeUpgrade` with no caller check, so anyone can replace the implementation. `onlyOwner` / `onlyRole` / a `msg.sender` check stay quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Marked days 92 and 93 complete on the roadmap (phase 14 done; phase 15 started).

## 2026-12-16
- Added rule A054 to flag `msg.sender` in a contract that inherits `ERC2771Context` (also the upgradeable version, `ERC2771Recipient` and `BaseRelayRecipient`, directly or through a same-file parent). On a relayed call `msg.sender` is the forwarder, not the user who signed, so credits and access checks hit the wrong account. The `_msgSender()` / `_msgData()` overrides, `isTrustedForwarder(msg.sender)` checks, the base contract itself, comments, strings and `// sibaudit:ignore-next-line` stay quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Marked day 88 complete on the roadmap, which finishes phase 13.
- Added rules A055 and A056 for `delete` that does not clear mappings: wiping a mapping (`delete balances`, a mapping field, or an inner mapping after peeling some keys) is a no-op, and deleting a struct still leaves nested mapping keys such as leftover approvals. Deleting a known key, a struct with no mapping, comments, strings and `// sibaudit:ignore-next-line` stay quiet.
- Added samples for both rules to `examples/Vulnerable.sol` and fix hints. Started phase 14 on the roadmap (days 89 to 92) and marked days 89 and 90 complete.

## 2026-12-15
- Started phase 13 on the roadmap (days 85 to 88): an unsafe downcast rule, a hardcoded decimals rule, `--group-by` and an ERC-2771 sender rule.
- Added rule A052 to flag an explicit cast of a function argument to a smaller integer type, like `uint128(amount)` when `amount` is a `uint256`. Solidity 0.8 checks arithmetic but not explicit casts, so a big value is cut down to its low bits with no revert. A `require` / `if` that compares the argument before the cast, SafeCast helpers, same-size or wider casts and `// sibaudit:ignore-next-line` stay quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Marked day 85 complete on the roadmap.
- Added rule A053 to flag a token amount scaled with a hardcoded `1e18` or `10**18` instead of `token.decimals()`. USDC and similar tokens are not 18 decimals, so treating every amount as a WAD is off by orders of magnitude. A function that already calls `decimals()`, ETH units like `1e18 wei`, files with no ERC-20 type, comments and `// sibaudit:ignore-next-line` stay quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Added `--group-by rule|file` (and `SIBAUDIT_GROUP_BY`) so the default text report prints a heading per rule or per file. JSON and the other formats ignore it.
- Marked days 86 and 87 complete on the roadmap.

## 2026-12-14
- Added `--format checkstyle` so Jenkins (Warnings Next Generation), reviewdog and other tools that read Checkstyle XML can show findings. There is one `<file>` per path and one `<error>` per finding; HIGH maps to `error`, MEDIUM to `warning`, LOW to `info`, and `source` is `sibaudit.<rule>`.
- Files and errors are sorted, so the same scan gives the same XML, and a clean scan is an empty `<checkstyle>` root. Control characters in a message are replaced so one odd source line cannot make the report unreadable.
- Marked day 82 complete on the roadmap.
- Added rule A051 to flag a low-level `call`, `delegatecall` or `staticcall` that forwards a hardcoded amount of gas, either as `{gas: 50000}` (also with `value` before or after it) or with the old `.gas(2300)` syntax. A hard fork can change opcode costs, and then the same call runs out of gas and fails. A gas value that comes from a variable or `gasleft()` is left alone, and comments and `// sibaudit:ignore-next-line` are skipped. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Marked day 83 complete on the roadmap.
- Added `--sort severity|path|rule` (and `SIBAUDIT_SORT`) to choose the order findings are printed. Text, JSON and the other formats follow it when the flag is set; without it they keep their usual layout.
- Marked day 84 complete on the roadmap.

## 2026-12-11
- Started phase 12 on the roadmap (days 81 to 84): a fee-on-transfer accounting rule, `--format checkstyle`, a hardcoded gas rule and `--sort`.
- Added rule A050 to flag a deposit that pulls tokens with `transferFrom` / `safeTransferFrom` into this contract and then credits the `amount` argument (`+= amount`, a mint, a mapping assignment or `total + amount`). A fee-on-transfer token delivers less than the amount asked for, so the depositor is credited for tokens that never arrived.
- It stays quiet when the function reads `balanceOf`, which means the balance is being measured, and when the amount is not a function parameter. Updated the fixed example of A039, which credited the argument, to snapshot the balance before the pull and subtract. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Marked day 81 complete on the roadmap.

## 2026-12-10
- Added rule A049 to flag a Uniswap-style swap whose `deadline` is `block.timestamp` (or `block.timestamp` plus a fixed offset). The deadline is read when the call runs, so it is always met and cannot cancel a transaction that waited in the mempool. V2 routers take the deadline as the last argument, and V3 `exactInput` / `exactOutput` calls take it as a field on the params struct.
- A deadline passed in by the caller, a stored deadline, a deadline 0 (A038 covers that), comments and `// sibaudit:ignore-next-line` stay quiet. An inline V3 params struct is reported once. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Marked day 79 complete on the roadmap.
- Added `--format ndjson` for log pipelines: one compact JSON finding per line with fixed keys (`tool`, `version`, `rule`, `severity`, `path`, `line`, `message`, `code`, `fingerprint`, and `suggestion` with `--suggest`). Lines are sorted, and a clean scan prints nothing.
- The `fingerprint` hashes the path, rule, and flagged statement but not the line number, so the same issue keeps its id when code above it moves. `--format json` keeps its old shape.
- Marked day 80 complete on the roadmap, which finishes phase 11.

## 2026-12-09
- Started phase 11 on the roadmap (days 77 to 80): precision and deadline rules, plus `--summary` and `--format ndjson`.
- Added rule A048 to flag a division that is multiplied afterwards (`a / b * c` or `(a / b) * c`). Integer division rounds down, so the lost remainder is scaled up and the result can be far smaller than the exact one. Multiply first and divide last, or use a `mulDiv` helper.
- `x / unit * unit` is an intentional round-down and stays quiet, as do comments. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Marked day 77 complete on the roadmap.
- Added `--summary` (and `SIBAUDIT_SUMMARY=1`) to print the per-severity and per-rule count table to stderr after the report, for any format. JSON, SARIF, CSV and the other machine formats stay clean on stdout or in the `--output` file.
- The table is not printed twice when it is already on stdout (plain text or `--format summary` to the terminal). Counts follow `--min-severity`, `--only`, `--except` and the baseline.
- Marked day 78 complete on the roadmap.

## 2026-12-08
- Added rule A047 to flag a function argument that is subtracted (or used with `-=`) inside an `unchecked` block when no earlier `require`, `assert` or `if` compared it. Solidity 0.8 skips the overflow check there, so a caller can pass a bigger value and the result wraps to a huge number.
- A bound check before the subtraction, a subtraction outside `unchecked`, and decrements stay quiet. Added a sample to `examples/Vulnerable.sol` and a fix hint.
- Marked day 75 complete on the roadmap.
- Added `--format csv` for spreadsheet triage: a header row and one row per finding with severity, rule, relative path, line, message, source line, and the `--suggest` hint. Rows are sorted highest severity first, so the same scan gives the same file.
- Cells that start with `=`, `+`, `-`, or `@` get a leading `'` so a spreadsheet shows them as text and never runs them as a formula.
- Marked day 76 complete on the roadmap.

## 2026-12-07
- Added rule A046 to flag an ERC-20 `permit` that is called bare, with no `try` / `catch` and no `allowance` check. Anyone can copy the signature from the mempool and submit it first, so the contract's own `permit` reverts and the deposit fails even though the allowance is already set.
- `try` / `catch` permits, functions that read `allowance`, Permit2-style calls, and `super.permit` overrides stay quiet. The A035 catalog fix now uses `try` / `catch` too.
- Marked day 74 complete on the roadmap.
- Added `--format sonarqube` to print a SonarQube generic issue import report (`engineId` `sibaudit`, the rule code as `ruleId`, and a relative path with a start line). It works with `--output`, `--only`, and `--min-severity`.
- HIGH maps to `CRITICAL`, MEDIUM to `MAJOR`, and LOW to `MINOR`. Issues are sorted, so the same scan gives the same file.
- Documented the format and the `sonar.externalIssuesReportPaths` setting in the README, and marked day 73 complete on the roadmap.

## 2026-12-02
- Added `--jobs N` (and `SIBAUDIT_JOBS`) to scan files in worker processes; `0` means every CPU. Output order is the same as a serial scan, and cache hits stay in the main process.
- `--timings` still works with `--jobs`; each worker sends back its own per-rule times and they are added up.
- Marked day 72 complete on the roadmap.
- Added rule A045 to flag a public `delegatecall` whose target is a caller-supplied address. Anyone can then run arbitrary code against the contract's storage.
- A stored implementation, a `target == implementation` or allowlist check, an owner or role check, and internal helpers all stay quiet.
- Marked day 71 complete on the roadmap.

## 2026-12-01
- Added rule A044 to flag a public ERC-20 `transferFrom` / `safeTransferFrom` that pulls from an address the caller passes in. Anyone can then point it at a user who approved the contract and take their tokens.
- Pulling from `msg.sender`, a `from == msg.sender` check, a `permit` signed by `from`, an owner or role check, and internal helpers all stay quiet.
- Planned phase 9 on the roadmap (days 70-73) and marked day 70 complete.
- Added rule A043 to flag ERC-721 `_mint` or `transferFrom` to an arbitrary receiver instead of `_safeMint` / `safeTransferFrom`. A contract that cannot implement `onERC721Received` would never recover the token.
- Added `--format gitlab` so findings can show up in GitLab merge request widgets as a Code Quality report.
- Added `--timings` to print per-rule detector time to stderr after a scan.
- Marked days 67, 68, and 69 complete on the roadmap.

## 2026-11-30
- Added rule A042 to flag an ERC-20 `approve` to a non-zero amount that is followed by a call on the spender, with no `approve(spender, 0)` for that token and spender. USDT-style tokens revert while any allowance is left, so one leftover can block that path for good.
- A zero reset before the approve or after the call stays quiet, and so do plain allowance setters and SafeERC20 `forceApprove`.
- Planned phase 8 on the roadmap (days 66-69) and marked day 66 complete.
- Added rule A040 to flag Uniswap-style swaps that pass a same-transaction `getAmountsOut`, `getAmountOut`, or quoter result as `amountOutMin` / `amountInMax`. That quote already matches a price a sandwich can move, so it is not a slippage bound.
- Aliases, V3 params literals, and `quote()` count too; a discounted quote or a caller-chosen minimum stays quiet.
- Planned phase 7 on the roadmap and marked day 64 complete.
- Added rule A041 to flag ERC-4626 `deposit`, `mint`, `withdraw`, and `redeem` calls that ignore the shares or assets returned, so there is no slippage check.
- An assigned result that is never compared to a minimum counts too; a caller-chosen `require(shares >= minShares)` or a returned value stays quiet.
- Marked day 65 complete on the roadmap.

## 2026-11-26
- Added rule A039 to flag `balanceOf(address(this))` used as the amount just received after a token pull, which a donation can inflate.
- `safeTransferFrom` and `balanceOf(this)` count too; a before/after snapshot that is subtracted stays quiet.
- Marked day 63 complete on the roadmap.

## 2026-11-26
- Added rule A038 to flag Uniswap-style swaps that pass a literal 0 as the deadline. V2 routers and the V3 SwapRouter require `deadline >= block.timestamp`, so that swap always reverts. V3 params are checked both inline and when built before the call.
## 2026-11-25
- Added rule A036 to flag Uniswap-style `getReserves` and `slot0` reads used as a spot price, which a flash loan can move in the same transaction.
- Added rule A037 to flag `msg.value` inside a `for`/`while` loop, where one payment is credited on every iteration.
- Planned phase 6 on the roadmap (days 60-63) and marked days 60 and 61 complete.

## 2026-11-25
- Added rule A035 to flag `permit` calls that pass a literal 0 as the deadline. On EIP-2612 that permit is already expired and always reverts; on DAI-style permit, expiry 0 means the signed approval never expires.
- Marked day 58 complete on the roadmap.
- When `--cache` is used, sibaudit now prints a one-line `cache: H hits, M misses` summary to stderr after the scan.

## 2026-11-24
- Added rule A033 to flag Chainlink `latestAnswer` when the price is used without `answer > 0`.
- Added rule A034 to flag Uniswap-style swaps whose `amountOutMin` is 0, so a sandwich can steal the whole output.
- Planned phase 5 on the roadmap (days 56-59) and marked days 56 and 57 complete.

## 2026-11-24
- Added `--cache FILE` (and `SIBAUDIT_CACHE`) so repeat scans reuse findings for files whose SHA-256 has not changed and only run detectors on edited files.
- The cache is tied to the version and the rule code, so an upgrade or a rule change starts it fresh; a corrupt or unwritable cache never fails the scan.
- Marked day 55 complete on the roadmap.

## 2026-11-23
- Added rule A032 to flag Chainlink `latestRoundData` when the price is used without `answer > 0` or a round-freshness check.
- Added `--format junit` so CI can publish each finding as a failed testcase with file and line.
- Marked days 53 and 54 complete on the roadmap.

## 2026-11-23
- Added rule A031 to flag `block.prevrandao` and `block.difficulty` (and their Yul forms inside `assembly`) as a randomness source. The proposer sees the value early and can skip a slot to re-roll it.
- Comments and string literals are skipped, and a regular function named `difficulty()` stays quiet.
- Planned phase 4 on the roadmap (days 52-55) and marked day 52 complete.

## 2026-11-21
- Added rule A030 to flag ERC-20 `approve` of `type(uint256).max` (and the usual aliases such as `~uint256(0)`), which grants an unlimited allowance a compromised spender can drain.
- Added `--output FILE` (and `SIBAUDIT_OUTPUT`) so the chosen `--format` is written to a file instead of stdout, which is handy as a CI artifact without a shell redirect.
- Marked days 50 and 51 complete on the roadmap.

## 2026-11-21
- Added `--format markdown`: a total, counts per rule, and one findings table per severity, ready for a PR comment or `$GITHUB_STEP_SUMMARY`.
- Source text is escaped so it cannot break a table, and rows stop at 200 to stay under GitHub's comment limit while counts stay exact.
- Added `examples/github/job-summary.yml` and marked day 49 complete on the roadmap.

## 2026-11-20
- Added rule A029 to flag a `for`/`while` that walks a storage array's `.length` in a state-changing function, which can run out of gas as the list grows. A batch cap or cursor is enough to stay quiet.
- Added `--changed-since REF` (and `SIBAUDIT_CHANGED_SINCE`) so a scan only looks at Solidity files git reports as changed against that ref, including untracked files.
- Marked days 47 and 48 complete on the roadmap.

## 2026-11-20 (day 46)
- Added rule A028 to flag ERC-20 `transfer`, `transferFrom`, and `approve` calls used as bare statements, so a token that returns `false` instead of reverting cannot fail silently.
- Only receivers typed as an ERC-20 (`IERC20`, `ERC20`, `IERC20Metadata`, ...) or cast with `IERC20(addr)` count, which keeps ether `transfer` (A022) and ERC-721 `transferFrom` out of it.
- Planned phase 3 on the roadmap (days 46-49) and marked day 46 complete.

## 2026-11-19 (day 45)
- Added `--format sarif`, a SARIF 2.1.0 log with one rule entry per reported code, `error`/`warning`/`note` levels, and a `security-severity` score for GitHub code scanning.
- Each result carries a fingerprint from path, rule, and normalized source line, so alerts survive line moves; repeated identical lines get distinct ids.
- Added `examples/github/code-scanning.yml` to upload the log with `upload-sarif`. Marked day 45 complete on the roadmap.

## 2026-11-19
- Added `--update-baseline FILE` to refresh a known-issue snapshot: findings that moved stay suppressed, fixed ones are dropped, and new findings are not recorded so they still show up.
- Snapshots now store the source line text so an update can follow a finding after edits; older files without `text` still load.
- Published a v0.2.0 catalog of rules A021–A027 (markdown, JSON, and flagged/fixed Solidity examples) and marked days 43 and 44 complete on the roadmap.

## 2026-11-18
- Added rule A027 to flag `extcodesize == 0` and `.code.length == 0` used as an EOA check, which breaks for constructors and EIP-7702 accounts.
- When a Foundry or Hardhat directory is scanned, sibaudit now looks in `src/` and `contracts/` instead of walking lib, test, and node_modules.
- Marked days 40 and 41 complete on the roadmap.
- Added `--fail-on LEVEL` (or `never`) so the exit code can fail only on findings at or above a severity; `SIBAUDIT_FAIL_ON` works the same and the sample GitHub Action forwards it.
- Added `--html-report FILE`, a self-contained HTML page with counts by severity and rule and every finding, highest severity first.
- Marked day 42 complete on the roadmap.

## 2026-11-17
- Added rule A024 to flag `abi.encodePacked` of two or more dynamic values (`string`, `bytes`, arrays), which can hash-collide; prefer `abi.encode`.
- Added rule A025 to flag a public upgradeable `initialize` without an initializer lock, and implementations that skip `_disableInitializers()` in the constructor.
- Marked days 37 and 38 complete on the roadmap.
- Added rule A026 to flag a signature check whose signed digest (built in the function or a same-contract caller) has no nonce, deadline, or chain id; EIP-712 typed data counts as chain-bound, and digests passed in already hashed are skipped.
- Marked day 39 complete on the roadmap.

## 2026-11-16
- Added rule A021 to flag `ecrecover` when the recovered signer is never checked against `address(0)` or a known identity.
- Added rule A022 to flag ether `transfer` and `send`, which forward only 2300 gas; prefer `call{value: ...}` and check success.
- Marked days 34 and 35 complete on the roadmap.
- Added rule A023 to flag a floating `pragma solidity` (`^`, `~`, `>=`, ranges, wildcards) in deployable sources; tests (`.t.sol`), scripts (`.s.sol`), mocks and interface-only files are skipped.
- Catalog examples and clean test fixtures now pin `0.8.20`. Marked day 36 complete on the roadmap.

## 2026-11-13
- Added `sibaudit.toml` and `[tool.sibaudit]` config so rules can be turned off or given a new severity.
- Added `--min-severity`, `--only`, and `--except`; the sample GitHub Action forwards the same filters through `SIBAUDIT_*` variables.
- Marked days 31 and 32 complete on the roadmap.
- Added a file-level `// sibaudit:ignore-file` directive; on its own it skips the file, and with rule codes (`// sibaudit:ignore-file A017`) it drops only those rules. It must sit in the file header.
- Marked day 33 complete on the roadmap.

## 2026-11-12
- Added `--suggest` so each finding can carry a local fix hint from a built-in catalog that never talks to the network.
- Hints can be overridden with `--suggest-catalog` or a local `--suggest-cmd`; the catalog is used if the command fails.
- Added an opt-in `--suggest-backend local-llm` that asks a model on this machine (Ollama-compatible API) for a tailored hint; only loopback URLs are allowed and any failure falls back to the catalog hint.
- Marked days 1 and 30 complete on the roadmap.

## 2026-11-11
- Added a rule catalog with a rationale, a flagged snippet, and a fixed snippet for every code, exposed as `sibaudit --explain CODE` and `sibaudit --list-rules`.
- Added `docs/RULES.md`, generated from the catalog; tests scan every snippet so flagged examples must trigger their rule and fixed ones must come back clean.
- Fixed A005 false positives: statements inside functions are no longer read as state variables, and `returns (...)` lists are no longer read as inputs.
- Refreshed the README sample output and marked day 29 on the roadmap.
- Added rule A019 to flag payable functions, `receive`/`fallback`, and payable constructors that take ether when the contract has no way to send it out.
- Added rule A020 to flag `onlyOwner`-style modifiers that never check the caller, check after the body runs, or authenticate with `tx.origin`.
- Documented both codes and marked days 27 and 28 on the roadmap.

## 2026-11-10
- Added rule A018 to flag external calls inside constructors: low-level calls and ether sends, `Interface(addr).fn()` casts, calls on contract-typed variables, and `this.fn()`.
- Added a constructor example to the sample contract, documented the code, and marked day 26 on the roadmap.
- Added rule A016 to flag address parameters written into storage without an `address(0)` check, including constructors.
- Added rule A017 to flag numeric literals that are not named `constant` or `immutable` values.
- Documented both codes and marked days 24 and 25 on the roadmap.

## 2026-11-09
- Added rule A015 to flag `address` variables that are declared without a value and never assigned, so they silently stay `address(0)`.
- State variables count as set if any line in the file assigns them; locals only count assignments inside their own function.
- Documented the code and marked day 23 on the roadmap.
- Added `--format github` and a sample GitHub Action so findings show up as pull request annotations.
- Added rule A014 to flag `tx.origin` used in authorization comparisons, including the phishing-prone `tx.origin == msg.sender` check.
- Marked days 21 and 22 complete on the roadmap.

## 2026-11-06
- Added a `.pre-commit-hooks.yaml` so other repositories can run sibaudit as a pre-commit hook on staged `.sol` files.
- Added a sample `.pre-commit-config.yaml` under `examples/pre-commit/`, plus tests that validate both files with pre-commit's own schema.
- CI now installs pre-commit so those tests run instead of being skipped.
- Removed a stale second copy of the README that had been appended after the license section.
- Documented the pre-commit hook and marked day 20 on the roadmap.

## 2026-11-05
- Added a baseline file so known findings can be snapshotted and hidden on later scans.
- Added a summary report that counts findings by rule and by severity.
- Marked days 17 and 18 complete on the roadmap.
- Added VS Code task examples with a problem matcher so findings show up in the Problems panel, plus a test that keeps the matcher in sync with the CLI output.
- Documented the VS Code tasks and marked day 19 on the roadmap.

## 2026-11-04
- Added repeatable `--include` and `--exclude` glob options to choose which files are scanned.
- Documented the new options and marked day 16 on the roadmap.
- Added rule A012 to flag events that omit amounts, addresses, or other critical parameters.
- Added rule A013 to flag `blockhash` used as randomness or on the current block (always zero).
- Documented both codes and marked days 14 and 15 on the roadmap.
- Added rule A010 to flag contract logic that relies on `tx.gasprice`.
- Added rule A011 to flag `assert` used on caller input or balances, where `require` fits better.
- Documented both codes and marked days 12 and 13 on the roadmap.

## 2026-11-03
- Added a reentrancy heuristic that flags external calls made before state is updated.
- Added a check for sensitive functions that appear to lack access control.
- Documented both rules and marked days 10 and 11 on the roadmap.

## 2026-11-01
- Added rule A006 to flag `block.timestamp`/`now` usage and corresponding tests.
- Added rule A007 to flag unchecked arithmetic in pre-0.8 contracts with tests.
- Updated README and marked Day 8 and Day 9 complete in ROADMAP.

## 2026-10-31
- Added severity levels to findings and documented rule codes.
- Implemented rule A005 for state variable shadowing and extended tests.

## 2026-10-30
- Added `--format json` to emit newline-delimited JSON findings.
- Introduced `// sibaudit:ignore-next-line` directive to skip the next line for all rules.

## 2026-10-29
- Added rule A003 to flag any `delegatecall` usage and accompanying tests.
- Added rule A004 to detect `selfdestruct`/`suicide` usage.
- Updated `ROADMAP.md` to mark Day 2 and Day 3 as completed.

## Day 1
- Initial project scaffolding (pyproject, package).
- Added CLI with two heuristic rules (tx.origin, unchecked low-level call).
- CI (ruff, pytest), docs, and basic tests included.

