// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title Bank — contratto DELIBERATAMENTE vulnerabile (reentrancy classica).
/// @notice Solo per test del framework / didattica. NON usare in produzione.
contract Bank {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    /// @dev VULNERABILE: interazione esterna PRIMA dell'aggiornamento di stato.
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "no balance");
        (bool ok, ) = msg.sender.call{value: amount}(""); // ← reentrancy
        require(ok, "transfer failed");
        balances[msg.sender] = 0;                          // ← troppo tardi
    }

    receive() external payable {}
}
