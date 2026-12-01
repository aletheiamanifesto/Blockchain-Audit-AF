// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

// Invariant harness: proprietà di sicurezza attesa = l'owner resta il deployer.
// Il fuzzer prova sequenze (contribute + invio ETH) finché la viola.
// Esegui: forge test --match-path "examples/invariant/Fallback.invariant.t.sol" -vvv

import "forge-std/Test.sol";
import {Fallback} from "../vulnerable/Fallback.sol";

contract Handler is Test {
    Fallback public target;
    address[] public actors;
    address internal cur;

    constructor(Fallback _t) {
        target = _t;
        actors.push(makeAddr("u1"));
        actors.push(makeAddr("u2"));
    }

    modifier useActor(uint256 i) {
        cur = actors[i % actors.length];
        vm.deal(cur, 10 ether);
        vm.startPrank(cur);
        _;
        vm.stopPrank();
    }

    function contribute(uint256 i, uint256 amount) public useActor(i) {
        amount = bound(amount, 1, 0.001 ether - 1);
        target.contribute{value: amount}();
    }

    function sendEth(uint256 i, uint256 amount) public useActor(i) {
        amount = bound(amount, 1, 1 ether);
        (bool ok, ) = address(target).call{value: amount}("");
        ok; // può fallire se contributions[cur]==0: è parte dello spazio di ricerca
    }
}

contract FallbackInvariant is Test {
    Fallback target;
    Handler handler;
    address deployer;

    function setUp() public {
        deployer = address(this);
        target = new Fallback();          // owner = deployer
        handler = new Handler(target);
        targetContract(address(handler));
    }

    /// INVARIANTE: nessun utente deve poter sottrarre la ownership al deployer.
    function invariant_ownerStaysDeployer() public view {
        assertEq(target.owner(), deployer, "ownership sottratta al deployer");
    }
}
