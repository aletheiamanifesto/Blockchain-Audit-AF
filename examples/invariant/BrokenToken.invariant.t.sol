// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Invariant harness di riferimento: il fuzzer di Foundry chiama in sequenze
// casuali le azioni dell'Handler finché l'invariante si rompe.
// Esegui: forge test --match-path "examples/invariant/BrokenToken.invariant.t.sol" -vvv

import "forge-std/Test.sol";
import {BrokenToken} from "../vulnerable/BrokenToken.sol";

/// Delimita lo spazio d'azione del fuzzer: attori fissi + input bounded.
contract Handler is Test {
    BrokenToken public token;
    address[] public actors;
    address internal current;

    constructor(BrokenToken _token) {
        token = _token;
        actors.push(makeAddr("alice"));
        actors.push(makeAddr("bob"));
        actors.push(makeAddr("carol"));
    }

    modifier useActor(uint256 i) {
        current = actors[i % actors.length];
        vm.startPrank(current);
        _;
        vm.stopPrank();
    }

    function mint(uint256 i, uint256 amount) public useActor(i) {
        amount = bound(amount, 0, 1e24);
        token.mint(current, amount);
    }

    function transfer(uint256 i, uint256 j, uint256 amount) public useActor(i) {
        address to = actors[j % actors.length];
        amount = bound(amount, 0, token.balanceOf(current));
        token.transfer(to, amount);
    }

    function claimAirdrop(uint256 i) public useActor(i) {
        token.claimAirdrop();
    }

    function sumBalances() external view returns (uint256 s) {
        for (uint256 k; k < actors.length; k++) s += token.balanceOf(actors[k]);
    }
}

contract BrokenTokenInvariant is Test {
    BrokenToken token;
    Handler handler;

    function setUp() public {
        token = new BrokenToken();
        handler = new Handler(token);
        targetContract(address(handler));   // il fuzzer agisce solo tramite l'Handler
    }

    /// INVARIANTE: la somma dei saldi deve sempre eguagliare totalSupply.
    /// claimAirdrop() la viola -> il fuzzer trova una sequenza controesempio.
    function invariant_supplyIntegrity() public view {
        assertEq(handler.sumBalances(), token.totalSupply(), "supply non conservato");
    }
}
