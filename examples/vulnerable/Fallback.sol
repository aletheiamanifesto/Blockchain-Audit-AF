// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @title Fallback — Ethernaut Level 1 (OpenZeppelin), sorgente canonico pubblico.
/// @notice CTF intenzionalmente vulnerabile. Bug: receive() cede la ownership a
///         chiunque abbia contribuito anche 1 wei e invii ETH diretto -> withdraw.
contract Fallback {
    mapping(address => uint256) public contributions;
    address public owner;

    constructor() {
        owner = msg.sender;
        contributions[msg.sender] = 1000 * (1 ether);
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "caller is not the owner");
        _;
    }

    function contribute() public payable {
        require(msg.value < 0.001 ether);
        contributions[msg.sender] += msg.value;
        if (contributions[msg.sender] > contributions[owner]) {
            owner = msg.sender;
        }
    }

    function getContribution() public view returns (uint256) {
        return contributions[msg.sender];
    }

    function withdraw() public onlyOwner {
        payable(owner).transfer(address(this).balance);
    }

    /// @dev VULNERABILE: basta contributions[msg.sender] > 0 (anche 1 wei) e
    ///      msg.value > 0 per diventare owner, scavalcando la logica di contribute.
    receive() external payable {
        require(msg.value > 0 && contributions[msg.sender] > 0);
        owner = msg.sender;
    }
}
