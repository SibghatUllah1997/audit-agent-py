// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

contract Wallet {
    function pay(address payable to, uint256 amount) external {
        require(to == msg.sender, "self");
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "pay failed");
    }
}
