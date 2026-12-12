// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Calls the cryptographic precompiles the way zk verifiers and bridges do.
contract PrecompileDemo {
    uint256 constant FIELD = 21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 constant G2_X_IM = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 constant G2_X_RE = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 constant G2_Y_IM = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 constant G2_Y_RE = 8495653923123431417604973247489272438418190587263600148770280649306958101930;

    /// e(G1, G2) · e(−G1, G2) == 1: the kind of check at the heart of a Groth16 verifier.
    function pairingCheck() external view returns (bool) {
        bytes memory input = abi.encode(
            1, 2, G2_X_IM, G2_X_RE, G2_Y_IM, G2_Y_RE,
            1, FIELD - 2, G2_X_IM, G2_X_RE, G2_Y_IM, G2_Y_RE
        );
        (bool ok, bytes memory out) = address(0x08).staticcall(input);
        return ok && abi.decode(out, (uint256)) == 1;
    }

    /// 3^(p−1) mod p for the secp256k1 prime p. Fermat's little theorem says 1.
    function fermat() external view returns (uint256) {
        bytes memory input = abi.encodePacked(
            uint256(32), uint256(32), uint256(32), uint256(3),
            uint256(0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e),
            uint256(0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f)
        );
        (bool ok, bytes memory out) = address(0x05).staticcall(input);
        require(ok, "modexp failed");
        return abi.decode(out, (uint256));
    }

    /// One BLAKE2b compression of "abc": the first half of BLAKE2b-512("abc").
    function blake2Abc() external view returns (bytes32) {
        bytes memory input = abi.encodePacked(
            uint32(12),
            hex"48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5",
            hex"d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b",
            hex"616263",
            new bytes(125),
            hex"03000000000000000000000000000000",
            hex"01"
        );
        (bool ok, bytes memory out) = address(0x09).staticcall(input);
        require(ok, "blake2f failed");
        return bytes32(out);
    }
}
