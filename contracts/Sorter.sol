// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Compute-heavy pure functions: loops, memory arrays and checked arithmetic.
contract Sorter {
    function sort(uint256[] memory values) external pure returns (uint256[] memory) {
        for (uint256 i = 1; i < values.length; i++) {
            uint256 key = values[i];
            uint256 j = i;
            while (j > 0 && values[j - 1] > key) {
                values[j] = values[j - 1];
                j--;
            }
            values[j] = key;
        }
        return values;
    }

    function fib(uint256 n) external pure returns (uint256 a) {
        uint256 b = 1;
        for (uint256 i = 0; i < n; i++) {
            (a, b) = (b, a + b);
        }
    }
}
