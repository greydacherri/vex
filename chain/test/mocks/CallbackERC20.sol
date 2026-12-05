// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface ITokenReceiver {
    function onTokenReceived(address token, uint256 amount) external;
}

/// @notice ERC-20 that, like ERC-777 / ERC-1363 hooks, calls a contract recipient back after every transfer
/// (balances already moved), so the recipient can re-enter the sender. `transfer` returns true.
contract CallbackERC20 {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
        emit Transfer(address(0), to, amount);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        if (to.code.length != 0) ITokenReceiver(to).onTokenReceived(address(this), amount);
        return true;
    }
}
