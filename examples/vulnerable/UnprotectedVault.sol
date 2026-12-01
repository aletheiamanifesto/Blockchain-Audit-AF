// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title UnprotectedVault — access control rotto (DIDATTICO, non usare).
/// @notice Dimostra: initializer non protetto + funzione privilegiata senza modifier.
contract UnprotectedVault {
    address public owner;
    bool private _initialized;

    function deposit() external payable {}

    /// @dev VULNERABILE: nessun modifier `initializer`, chiamabile da chiunque.
    function initialize(address _owner) external {
        owner = _owner;                 // ← chiunque puo diventare owner
        _initialized = true;
    }

    /// @dev VULNERABILE: manca onlyOwner.
    function setOwner(address newOwner) external {
        owner = newOwner;               // ← nessun controllo
    }

    function withdrawAll() external {
        require(msg.sender == owner, "not owner");
        payable(owner).transfer(address(this).balance);
    }
}
