// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title SignatureClaim — verifica firma vulnerabile a replay (DIDATTICO).
/// @notice L'hash firmato non contiene nonce, chainid, address(this) né deadline:
///         la stessa firma si può riusare all'infinito.
contract SignatureClaim {
    address public immutable signer;

    constructor(address _signer) {
        signer = _signer;
    }

    function deposit() external payable {}

    /// @dev VULNERABILE: nessuna protezione contro il replay.
    function claim(address to, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 h = keccak256(abi.encodePacked(to, amount));   // ← niente nonce/chainid/deadline
        bytes32 eth = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", h));
        address rec = ecrecover(eth, v, r, s);
        require(rec == signer, "bad signature");               // ← rec==0 passerebbe se signer==0
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "pay failed");
    }
}
