// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

contract Child {
    uint256 public immutable id;
    address public immutable owner;

    constructor(uint256 id_) {
        id = id_;
        owner = msg.sender;
    }

    function ping() external pure returns (string memory) {
        return "pong";
    }
}

/// Deploys children with CREATE2 and predicts their addresses (EIP-1014).
contract Factory {
    event Deployed(address child, uint256 id);

    function deploy(uint256 id, bytes32 salt) external returns (address child) {
        child = address(new Child{salt: salt}(id));
        emit Deployed(child, id);
    }

    function tryDeploy(uint256 id, bytes32 salt) external returns (bool ok) {
        try new Child{salt: salt}(id) returns (Child) {
            ok = true;
        } catch {
            ok = false;
        }
    }

    function predict(uint256 id, bytes32 salt) external view returns (address) {
        bytes memory init = abi.encodePacked(type(Child).creationCode, abi.encode(id));
        bytes32 hash = keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, keccak256(init)));
        return address(uint160(uint256(hash)));
    }
}
