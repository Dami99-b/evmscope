// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// An ether vault with a transient-storage reentrancy lock (EIP-1153), custom errors and events.
contract Vault {
    mapping(address => uint256) public balanceOf;
    bool transient locked;

    event Deposit(address indexed account, uint256 amount);
    event Withdraw(address indexed account, uint256 amount);

    error InsufficientBalance(uint256 available, uint256 requested);
    error Reentrancy();

    modifier nonReentrant() {
        if (locked) revert Reentrancy();
        locked = true;
        _;
        locked = false;
    }

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

    function withdraw(uint256 amount) external nonReentrant {
        uint256 available = balanceOf[msg.sender];
        if (available < amount) revert InsufficientBalance(available, amount);
        balanceOf[msg.sender] = available - amount;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        emit Withdraw(msg.sender, amount);
    }
}

/// Calls back into the vault while it is mid-withdrawal, to exercise the lock.
contract Attacker {
    Vault public immutable vault;
    uint256 public reentered;

    constructor(Vault v) {
        vault = v;
    }

    function attack() external payable {
        vault.deposit{value: msg.value}();
        vault.withdraw(msg.value);
    }

    receive() external payable {
        reentered += 1;
        if (reentered < 2) {
            try vault.withdraw(msg.value) {} catch {}
        }
    }
}
