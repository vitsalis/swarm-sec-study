pragma solidity ^0.8.20;

import "../src/SmokeVault.sol";

interface Vm {
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function warp(uint256 newTimestamp) external;
    function roll(uint256 newHeight) external;
    function expectRevert() external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert(bytes4 revertData) external;
    function addr(uint256 privateKey) external returns (address keyAddr);
}

abstract contract TestBase {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function assertTrue(bool condition) internal pure {
        require(condition, "assertion failed");
    }

    function assertTrue(bool condition, string memory message) internal pure {
        require(condition, message);
    }

    function assertFalse(bool condition) internal pure {
        require(!condition, "expected false");
    }

    function assertEq(uint256 left, uint256 right) internal pure {
        require(left == right, "uint256 mismatch");
    }

    function assertEq(address left, address right) internal pure {
        require(left == right, "address mismatch");
    }

    function assertEq(bool left, bool right) internal pure {
        require(left == right, "bool mismatch");
    }

    function assertNotEq(uint256 left, uint256 right) internal pure {
        require(left != right, "values equal");
    }

    function assertGt(uint256 left, uint256 right) internal pure {
        require(left > right, "expected greater");
    }

    function assertGe(uint256 left, uint256 right) internal pure {
        require(left >= right, "expected greater or equal");
    }

    function assertLt(uint256 left, uint256 right) internal pure {
        require(left < right, "expected less");
    }

    function assertLe(uint256 left, uint256 right) internal pure {
        require(left <= right, "expected less or equal");
    }
}

contract SmokeVaultTest is TestBase {
    SmokeToken internal token;
    SmokeVault internal vault;

    address internal treasury = address(0xFEE);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);

    function setUp() public {
        token = new SmokeToken();
        vault = new SmokeVault(token, treasury, 100);
        token.mint(alice, 1_000 ether);
        token.mint(bob, 1_000 ether);

        vm.prank(alice);
        token.approve(address(vault), type(uint256).max);

        vm.prank(bob);
        token.approve(address(vault), type(uint256).max);
    }

    function testDepositAndRedeemAccruesAndClaimsFee() public {
        vm.prank(alice);
        uint256 shares = vault.deposit(100 ether);
        assertEq(shares, 100 ether);
        assertEq(vault.managedAssets(), 100 ether);

        vm.prank(alice);
        uint256 netOut = vault.redeem(100 ether);
        assertEq(netOut, 99 ether);
        assertEq(vault.accruedFees(), 1 ether);
        assertEq(vault.managedAssets(), 0);

        vm.prank(treasury);
        uint256 claimed = vault.claimFees();
        assertEq(claimed, 1 ether);
        assertEq(token.balanceOf(treasury), 1 ether);
    }

    function testMultiUserProportionalDepositAndRedeem() public {
        vm.prank(alice);
        vault.deposit(200 ether);

        vm.prank(bob);
        uint256 bobShares = vault.deposit(100 ether);
        assertEq(bobShares, 100 ether);
        assertEq(vault.totalShares(), 300 ether);

        vm.prank(bob);
        uint256 bobOut = vault.redeem(100 ether);
        assertEq(bobOut, 99 ether);
        assertEq(vault.accruedFees(), 1 ether);
        assertEq(vault.managedAssets(), 200 ether);
    }

    function testPartialWithdrawBurnsExpectedShares() public {
        vm.prank(alice);
        vault.deposit(200 ether);

        vm.prank(alice);
        uint256 burned = vault.withdraw(50 ether);
        assertEq(burned, 50 ether);
        assertEq(vault.shareBalance(alice), 150 ether);
    }
}
