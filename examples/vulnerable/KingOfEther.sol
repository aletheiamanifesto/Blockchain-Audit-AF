// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title KingOfEther — DoS con revert su push-payment (DIDATTICO).
/// @notice Per diventare re bisogna rimborsare il re precedente con push. Un re
///         che è un contratto il cui receive() fa revert blocca il gioco per sempre.
contract KingOfEther {
    address public king;
    uint256 public balance;

    function claimThrone() external payable {
        require(msg.value > balance, "need more ether");
        // ← VULNERABILE: push payment verso un indirizzo arbitrario in un path critico
        (bool ok, ) = payable(king).call{value: balance}("");
        require(ok, "refund failed");           // se il vecchio re fa revert, nessuno può più diventare re
        king = msg.sender;
        balance = msg.value;
    }
}
