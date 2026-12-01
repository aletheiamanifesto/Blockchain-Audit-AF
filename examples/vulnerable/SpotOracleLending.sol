// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title SpotOracleLending — oracolo di prezzo spot manipolabile (DIDATTICO).
/// @notice Legge il prezzo dalle reserves di un AMM: manipolabile con flash loan
///         in una singola transazione. Non usare in produzione.

interface IPair {
    function getReserves() external view returns (uint112, uint112, uint32);
}

contract SpotOracleLending {
    IPair public pair;
    mapping(address => uint256) public collateral;

    constructor(IPair _pair) {
        pair = _pair;
    }

    /// @dev VULNERABILE: prezzo spot da reserves, nessun TWAP/Chainlink.
    function getPrice() public view returns (uint256) {
        (uint112 r0, uint112 r1,) = pair.getReserves();
        require(r0 > 0, "no liquidity");
        return (uint256(r1) * 1e18) / uint256(r0);   // ← manipolabile in un blocco
    }

    function depositCollateral(uint256 amount) external {
        collateral[msg.sender] += amount;
    }

    /// @dev presta in base al valore del collaterale al prezzo SPOT.
    function borrow() external view returns (uint256 maxBorrow) {
        maxBorrow = (collateral[msg.sender] * getPrice()) / 1e18;
        // ... in un contratto reale qui trasferirebbe maxBorrow token
    }
}
