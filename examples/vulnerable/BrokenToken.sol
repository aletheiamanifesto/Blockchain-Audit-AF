// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title BrokenToken — token con un bug di contabilità (DIDATTICO).
/// @notice Invariante atteso: somma dei saldi == totalSupply. La funzione
///         claimAirdrop() lo rompe: accredita saldo senza aggiornare totalSupply
///         (coniazione nascosta). È il tipo di bug che il fuzzing/invariant
///         testing scova in automatico, mentre a occhio può sfuggire.
contract BrokenToken {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;           // corretto
    }

    function transfer(address to, uint256 amount) external {
        balanceOf[msg.sender] -= amount; // in 0.8 fa revert su underflow
        balanceOf[to] += amount;         // corretto: conserva la somma
    }

    /// @dev BUG: accredita 100 unità senza toccare totalSupply.
    ///      Rompe l'invariante sum(balanceOf) == totalSupply.
    function claimAirdrop() external {
        balanceOf[msg.sender] += 100;    // ← coniazione fantasma
    }
}
