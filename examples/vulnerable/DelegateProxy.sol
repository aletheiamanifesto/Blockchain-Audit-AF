// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title DelegateProxy — proxy con delegatecall a destinazione arbitraria (DIDATTICO).
/// @notice Collisione di storage + destinazione controllata dall'utente. Non usare.
contract DelegateProxy {
    address public owner;          // slot 0

    constructor() {
        owner = msg.sender;
    }

    /// @dev VULNERABILE: delegatecall verso un indirizzo scelto dal chiamante,
    ///      eseguito sullo storage di questo contratto.
    function execute(address impl, bytes calldata data) external {
        (bool ok, ) = impl.delegatecall(data);   // ← nessuna whitelist
        require(ok, "delegatecall failed");
    }

    function withdraw() external {
        require(msg.sender == owner, "not owner");
        payable(owner).transfer(address(this).balance);
    }

    receive() external payable {}
}
