// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

contract Vulnerable {
    address public owner;
    mapping(address => uint256) public balances;

    // Unchecked low-level call and origin usage
    function ping(address target) external {
        // A002: unchecked low-level call
        // A001: origin risky usage
        target.call(abi.encodeWithSignature("pong()"));
        address a = tx.origin;
        a; // silence warning
    }

    // tx.origin used as an authorization comparison
    function onlyOrigin() external {
        // A001 + A014
        require(tx.origin == owner);
    }

    // delegatecall without checks
    function run(address target, bytes calldata data) external {
        // A002 + A003 + A045
        target.delegatecall(data);
    }

    // selfdestruct
    function nuke(address payable to) external {
        // A004
        selfdestruct(to);
    }

    // timestamp usage
    function when() external view returns (uint256) {
        // A006
        return block.timestamp;
    }

    // state var shadowing by parameter
    function setOwner(address owner) external {
        // A005
        owner;
    }

    // arithmetic pre-0.8 (unchecked)
    function add(uint256 a, uint256 b) external pure returns (uint256) {
        // A007
        uint256 c = a + b;
        return c;
    }

    // reentrancy: external call then storage write
    function withdraw() external {
        // A008
        payable(msg.sender).call{value: balances[msg.sender]}("");
        balances[msg.sender] = 0;
    }

    // missing access control on a privileged mint
    function mint(address recipient, uint256 qty) external {
        // A009
        balances[recipient] += qty;
    }

    // event missing a critical amount parameter
    event Transfer(address from, address to);

    function logMove(address from, address to) external {
        // A012
        emit Transfer(from, to);
    }

    // blockhash of the current block is always zero
    function raffle() external view returns (uint256) {
        // A013
        return uint256(blockhash(block.number));
    }

    // address parameter stored without an address(0) guard
    address public treasury;

    function setTreasury(address newTreasury) external {
        // A016
        treasury = newTreasury;
    }

    // fee math uses unnamed numeric literals
    function feeOn(uint256 amount) external pure returns (uint256) {
        // A017
        return amount * 25 / 10000;
    }

    // constructor hands control to an outside contract before setup is done
    constructor(address registry) {
        // A018
        (bool ok, ) = registry.call(abi.encodeWithSignature("register()"));
        require(ok, "register failed");
    }
}

// Ether can enter, but nothing in this contract can send it out.
contract LockedVault {
    mapping(address => uint256) public gifts;

    receive() external payable {}

    function donate() external payable {
        // A019
        gifts[msg.sender] += msg.value;
    }
}

// onlyOwner looks like access control but never checks the caller.
contract FakeOwnable {
    uint256 public n;

    modifier onlyOwner() {
        // A020
        _;
    }

    function bump() external onlyOwner {
        n = 1;
    }
}

// ecrecover result is trusted without rejecting address(0) or matching a signer.
contract OpenPermit {
    mapping(address => uint256) public nonces;

    function claim(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external {
        // A021
        address signer = ecrecover(digest, v, r, s);
        nonces[signer] += 1;
    }
}

// 2300-gas stipend sends fail when the recipient does more than log an event.
contract StipendPay {
    function payout() external {
        // A022
        msg.sender.transfer(address(this).balance);
    }
}

// Packed dynamic values can be split more than one way and still hash the same.
contract PackedLeaf {
    function leaf(string memory a, string memory b) external pure returns (bytes32) {
        // A024
        return keccak256(abi.encodePacked(a, b));
    }
}

// Proxy implementation leaves initialize public and never disables initializers.
abstract contract Initializable {
    function _disableInitializers() internal {}
}

contract OpenVault is Initializable {
    address public admin;

    function initialize(address admin_) public {
        // A025
        admin = admin_;
    }
}

// Signed voucher with no nonce, deadline or chain id can be redeemed again and again.
contract ReplayVoucher {
    address public immutable issuer;
    mapping(address => uint256) public credit;

    constructor(address who) {
        require(who != address(0), "zero");
        issuer = who;
    }

    function redeem(uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(msg.sender, amount));
        // A026
        address signer = ecrecover(digest, v, r, s);
        require(signer != address(0) && signer == issuer, "bad sig");
        credit[msg.sender] += amount;
    }
}

// code.length == 0 does not prove the caller is an EOA (constructors, EIP-7702).
contract EoaGate {
    function enter() external {
        // A027
        require(msg.sender.code.length == 0, "no contracts");
    }
}

// Some tokens return false instead of reverting, so a dropped result hides failures.
interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
}

contract TokenPayout {
    IERC20 public token;

    function pay(address to, uint256 amount) external {
        // A028
        token.transfer(to, amount);
    }
}

// An unlimited allowance lets a compromised spender drain current and future tokens.
contract TokenSpender {
    IERC20 public token;

    function allow(address spender) external {
        // A030
        require(token.approve(spender, type(uint256).max), "approve failed");
    }
}

// Looping a storage array in one transaction can run out of gas as the list grows.
contract Airdrop {
    address[] public recipients;
    mapping(address => uint256) public credit;

    function add(address who) external {
        require(who != address(0), "zero");
        recipients.push(who);
    }

    function payout() external {
        // A029
        for (uint256 i = 0; i < recipients.length; i++) {
            credit[recipients[i]] += 1;
        }
    }
}

// The proposer sees prevrandao before publishing and can re-roll it by skipping a slot.
contract Lottery {
    address[] public players;

    function pick() external view returns (address) {
        // A031
        return players[block.prevrandao % players.length];
    }
}

// A frozen or zero Chainlink round can price assets wrong if the answer is trusted as-is.
interface AggregatorV3Interface {
    function latestRoundData()
        external
        view
        returns (uint80, int256, uint256, uint256, uint80);
}

contract OraclePrice {
    AggregatorV3Interface public feed;

    function read() external view returns (int256) {
        // A032
        (, int256 answer, , , ) = feed.latestRoundData();
        return answer;
    }
}

// latestAnswer is a single int256 with no round metadata; a zero figure still prices assets.
interface AggregatorV2Interface {
    function latestAnswer() external view returns (int256);
}

contract SpotPrice {
    AggregatorV2Interface public feed;

    function read() external view returns (int256) {
        // A033
        return feed.latestAnswer();
    }
}

// amountOutMin of 0 lets a sandwich take the whole trade.
interface IUniswapV2Router {
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address[] calldata path,
        address to,
        uint256 deadline
    ) external returns (uint256[] memory amounts);
}

contract Dump {
    IUniswapV2Router public router;

    function dump(uint256 amountIn, address[] calldata path, uint256 deadline) external {
        // A034
        router.swapExactTokensForTokens(amountIn, 0, path, msg.sender, deadline);
    }
}

// A zero deadline is already expired, so this permit always reverts.
interface IERC20Permit {
    function permit(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external;
}

contract PermitPull {
    IERC20Permit public token;

    function pull(uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        // A035 + A046
        token.permit(msg.sender, address(this), amount, 0, v, r, s);
    }
}

// Spot reserves are not an oracle: a flash loan can move them this block.
interface IUniswapV2Pair {
    function getReserves() external view returns (uint112, uint112, uint32);
}

contract SpotOracle {
    IUniswapV2Pair public pair;

    function price() external view returns (uint112, uint112) {
        // A036
        (uint112 r0, uint112 r1,) = pair.getReserves();
        return (r0, r1);
    }
}

// msg.value inside the loop credits the full payment to every user.
contract BatchPay {
    mapping(address => uint256) public credit;

    function depositAll(address[] calldata users) external payable {
        // A037
        for (uint256 i = 0; i < users.length; i++) {
            credit[users[i]] += msg.value;
        }
    }

    function withdraw() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}

// A deadline of 0 is already past, so the router rejects every swap.
contract StaleSwap {
    IUniswapV2Router public router;

    function sell(uint256 amountIn, uint256 minOut, address[] calldata path) external {
        // A038
        router.swapExactTokensForTokens(amountIn, minOut, path, msg.sender, 0);
    }
}

// The whole token balance is not the amount just pulled; a donation inflates it.
interface IERC20Pull {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

contract VaultDeposit {
    IERC20Pull public token;
    mapping(address => uint256) public credit;

    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount), "pull failed");
        // A039
        uint256 received = token.balanceOf(address(this));
        credit[msg.sender] += received;
    }
}

// A same-transaction quote is the current price, not a slippage bound.
interface IUniswapV2QuotedRouter {
    function getAmountsOut(uint256 amountIn, address[] calldata path)
        external
        view
        returns (uint256[] memory amounts);
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address[] calldata path,
        address to,
        uint256 deadline
    ) external returns (uint256[] memory amounts);
}

contract QuotedMinSwap {
    IUniswapV2QuotedRouter public router;

    function dump(uint256 amountIn, address[] calldata path, uint256 deadline) external {
        // A040
        router.swapExactTokensForTokens(
            amountIn,
            router.getAmountsOut(amountIn, path)[path.length - 1],
            path,
            msg.sender,
            deadline
        );
    }
}

// A bare ERC-4626 deposit never checks the shares minted, so there is no slippage bound.
interface IERC4626 {
    function deposit(uint256 assets, address receiver) external returns (uint256 shares);
}

contract IgnoredVaultDeposit {
    IERC4626 public vault;

    function enter(uint256 assets) external {
        // A041
        vault.deposit(assets, msg.sender);
    }
}

// Approving a router and calling it can leave a leftover allowance; USDT then reverts the next approve.
interface IZapRouter {
    function swap(uint256 amountIn, uint256 minOut) external returns (uint256);
}

contract ApproveWithoutReset {
    IERC20 public token;
    IZapRouter public router;

    function zap(uint256 amountIn, uint256 minOut) external {
        // A042
        require(token.approve(address(router), amountIn), "approve failed");
        router.swap(amountIn, minOut);
    }
}

// Unsafe ERC-721 mint can send a token to a contract that cannot recover it.
contract UnsafeMint {
    mapping(uint256 => address) public ownerOf;
    mapping(uint256 => string) private _uris;

    function tokenURI(uint256 id) external view returns (string memory) {
        return _uris[id];
    }

    function mint(address to, uint256 id) external {
        // A043
        _mint(to, id);
    }

    function _mint(address to, uint256 id) internal {
        ownerOf[id] = to;
    }
}


// Pulling from a caller-chosen address drains anyone who approved this contract.
contract OpenPull {
    IERC20 public token;

    function deposit(address from, uint256 amount) external {
        // A044
        require(token.transferFrom(from, address(this), amount), "pull failed");
    }
}

// Subtracting a caller-chosen amount inside unchecked wraps to a huge number.
contract UncheckedWithdraw {
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount) external {
        // A047
        unchecked {
            balances[msg.sender] = balances[msg.sender] - amount;
        }
    }
}

// Dividing first rounds the quotient down, then multiplying scales the loss up.
contract DivideFirstQuote {
    function quote(uint256 amount, uint256 price, uint256 scale) external pure returns (uint256) {
        // A048
        return amount / scale * price;
    }
}

// A deadline built from block.timestamp is always met, so the swap never expires.
contract TimestampDeadlineSwap {
    IUniswapV2Router public router;

    function swap(uint256 amountIn, uint256 minOut, address[] calldata path) external {
        // A049
        router.swapExactTokensForTokens(amountIn, minOut, path, msg.sender, block.timestamp);
    }
}

// A deposit that books its amount argument credits more than a fee-on-transfer token delivers.
contract FeeOnTransferDeposit {
    mapping(address => uint256) public balances;

    function deposit(IERC20 token, uint256 amount) external {
        // A050
        require(token.transferFrom(msg.sender, address(this), amount), "pull");
        balances[msg.sender] += amount;
    }
}

// A hardcoded gas amount on a low-level call can fail after a hard fork changes opcode costs.
contract FixedGasNotify {
    function notify(address target, bytes calldata data) external returns (bool ok) {
        // A051
        (ok, ) = target.call{gas: 50000}(data);
    }
}

// An explicit cast keeps only the low bits, so a huge amount is stored as a small one.
contract PackedStake {
    mapping(address => uint128) public staked;

    function stake(uint256 amount) external {
        // A052
        staked[msg.sender] += uint128(amount);
    }
}

// Assumes every token has 18 decimals, so a 6-decimal deposit is scaled 1e12 too far.
contract HardcodedDecimals {
    IERC20 public token;
    mapping(address => uint256) public shares;

    function deposit(uint256 amount) external {
        // A053
        shares[msg.sender] += amount * 1e18;
    }
}

// Opts into meta-transactions but still credits msg.sender, which is the forwarder on relayed calls.
contract RelayedPoints is ERC2771Context {
    mapping(address => uint256) public points;

    function earn(uint256 amount) external {
        // A054
        points[msg.sender] += amount;
    }
}

// delete on a mapping does not iterate keys, so every balance stays.
contract MappingWipe {
    mapping(address => uint256) public balances;

    function clearAll() external {
        // A055
        delete balances;
    }
}

// delete on a struct skips mapping members, so leftover approvals stay.
contract NestedWipe {
    struct Account {
        uint256 balance;
        mapping(address => bool) approved;
    }

    mapping(address => Account) public accounts;

    function close(address user) external {
        // A056
        delete accounts[user];
    }
}

// the first deposit gets shares 1:1, so a donation can inflate the share price.
contract FirstDepositVault {
    function convertToShares(uint256 assets) public view returns (uint256) {
        if (totalSupply() == 0) {
            // A057
            return assets;
        }
        return (assets * totalSupply()) / totalAssets();
    }
}

// UUPS hook with no caller check, so anyone can replace the implementation.
contract OpenUpgrade is Initializable {
    constructor() {
        _disableInitializers();
    }

    function _authorizeUpgrade(address) internal {
        // A058
    }
}

// empty catch hides a failed external call.
interface IPong {
    function pong() external;
}

contract SilentPing {
    function ping(IPong target) external {
        try target.pong() {
        } catch {
            // A059
        }
    }
}

// CREATE2 salt is only msg.sender, so a frontrunner can take the address.
contract PredictableClone {}

contract PredictableFactory {
    function deploy() external returns (address) {
        return address(
            // A060
            new PredictableClone{salt: keccak256(abi.encodePacked(msg.sender))}()
        );
    }
}

// CREATE2 salt is a constant, so the address is known before the tx lands.
contract ConstantClone {}

contract ConstantFactory {
    function deploy() external returns (address) {
        return address(
            // A061
            new ConstantClone{salt: bytes32(0)}()
        );
    }
}

// EIP-712 domain separator cached at deploy, so a fork keeps the old chain id.
contract CachedMail {
    // A062
    bytes32 public immutable DOMAIN_SEPARATOR;

    constructor() {
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                ),
                keccak256(bytes("Mail")),
                keccak256(bytes("one")),
                block.chainid,
                address(this)
            )
        );
    }
}

// EIP-712 typehash omits chainId and verifyingContract, so a signature can replay.
contract ShortDomain {
    bytes32 public constant TYPEHASH =
        // A063
        keccak256("EIP712Domain(string name,string version)");
}

// EIP-712 digest packs the domain separator without the 0x1901 prefix.
contract BareTypedData {
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                ),
                keccak256(bytes("Mail")),
                keccak256(bytes("one")),
                block.chainid,
                address(this)
            )
        );
    }

    function digest(bytes32 structHash) public view returns (bytes32) {
        return keccak256(
            // A064
            abi.encodePacked(DOMAIN_SEPARATOR(), structHash)
        );
    }
}

// Signature hashes a nonce but never increments it, so it can be replayed.
contract StickyNonce {
    mapping(address => uint256) public nonces;

    function redeem(
        address owner,
        uint256 amount,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        bytes32 digest = keccak256(
            abi.encode(block.chainid, owner, amount, nonces[owner], deadline)
        );
        // A065
        address signer = ecrecover(digest, v, r, s);
        require(signer != address(0) && signer == owner);
    }
}

// Flash callback never checks msg.sender is the pool, so anyone can invoke it.
contract OpenFlash {
    uint256 public fee0;

    function uniswapV3FlashCallback(uint256 fee0_, uint256, bytes calldata) external {
        // A066
        fee0 = fee0_;
    }
}

// Flash callback checks the pool but not the initiator, so a third party can hijack it.
contract HijackableFlash {
    address public immutable pair;
    uint256 public borrowed;

    constructor(address who) {
        require(who != address(0));
        pair = who;
    }

    function uniswapV2Call(address sender, uint256 amount0, uint256, bytes calldata) external {
        require(msg.sender == pair);
        // A067
        borrowed = amount0;
    }
}

// ETH is sent to a caller-supplied address, so anyone can drain the balance.
contract OpenPayout {
    function pay(address to, uint256 amount) external {
        // A068
        (bool ok, ) = to.call{value: amount}("");
        require(ok);
    }
}

// Payable deposit credits the whole ETH balance, so a donation inflates it.
contract InflatedDeposit {
    mapping(address => uint256) public credit;

    function deposit() external payable {
        // A069
        credit[msg.sender] += address(this).balance;
    }

    function withdraw() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}

// Payable multicall delegatecalls each subcall, so msg.value is shared.
contract PayableMulticall {
    function multicall(bytes[] calldata data) external payable {
        for (uint256 i = 0; i < data.length; i++) {
            // A070
            (bool ok, ) = address(this).delegatecall(data[i]);
            require(ok);
        }
    }
}

// Forwarding msg.value twice pays the same ETH out twice if the contract holds it.
contract DoubleForward {
    address payable public treasury;
    address payable public rewards;

    function forwardBoth() external payable {
        (bool okT, ) = treasury.call{value: msg.value}("");
        require(okT);
        // A071
        (bool okR, ) = rewards.call{value: msg.value}("");
        require(okR);
    }
}

// ERC-1155 _mint skips onERC1155Received, so a contract receiver can be stuck.
contract Unsafe1155 {
    mapping(uint256 => mapping(address => uint256)) public balances;

    function balanceOfBatch(address[] calldata accounts, uint256[] calldata ids)
        external
        view
        returns (uint256[] memory)
    {
        uint256[] memory out = new uint256[](accounts.length);
        for (uint256 i = 0; i < accounts.length; i++) {
            out[i] = balances[ids[i]][accounts[i]];
        }
        return out;
    }

    function mint(address to, uint256 id, uint256 amount) external {
        // A072
        _mint(to, id, amount, "");
    }

    function _mint(address to, uint256 id, uint256 amount, bytes memory) internal {
        balances[id][to] += amount;
    }
}

// A receiver hook that credits a deposit without checking the operator.
contract OpenReceiver {
    mapping(address => uint256) public credit;

    function onERC721Received(address, address, uint256, bytes calldata)
        external
        returns (bytes4)
    {
        // A073
        credit[msg.sender] += 1;
        return this.onERC721Received.selector;
    }
}

// A replay guard keyed by the signature bytes; the malleable twin gets a new key.
contract SignatureKeyedReplay {
    mapping(bytes => bool) public usedSignatures;

    function claim(
        bytes32 digest,
        uint8 v,
        bytes32 r,
        bytes32 s,
        bytes calldata signature
    ) external returns (address) {
        // A074
        usedSignatures[signature] = true;
        return ecrecover(digest, v, r, s);
    }
}

// ERC-777 tokensReceived credits a deposit without checking msg.sender is the token.
contract Open777Vault {
    uint256 public deposited;

    function tokensReceived(
        address,
        address,
        address,
        uint256 amount,
        bytes calldata,
        bytes calldata
    ) external {
        // A075
        deposited += amount;
    }
}

// A sale that closes on an exact balance; one donated wei keeps it open for good.
contract ExactGoalSale {
    uint256 public constant GOAL = 100 ether;
    bool public closed;

    function close() external {
        // A076
        require(address(this).balance == GOAL, "goal");
        closed = true;
    }
}
