// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// A plain OpenZeppelin ERC-20, used to check evmscope against real compiler output.
contract ScopeToken is ERC20 {
    constructor(uint256 supply) ERC20("Scope Token", "SCOPE") {
        _mint(msg.sender, supply);
    }
}
