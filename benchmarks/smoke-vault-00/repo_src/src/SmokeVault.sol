pragma solidity ^0.8.20;

contract SmokeToken {
    string public constant name = "Smoke Asset";
    string public constant symbol = "SMK";
    uint8 public constant decimals = 18;

    address public immutable minter;
    uint256 public totalSupply;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor() {
        minter = msg.sender;
    }

    function mint(address to, uint256 amount) external {
        require(msg.sender == minter, "only minter");
        require(to != address(0), "zero recipient");
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(to != address(0), "zero recipient");
        require(balanceOf[msg.sender] >= amount, "insufficient balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(to != address(0), "zero recipient");
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            require(allowed >= amount, "insufficient allowance");
            allowance[from][msg.sender] = allowed - amount;
        }
        require(balanceOf[from] >= amount, "insufficient balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract SmokeVault {
    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant MAX_EXIT_FEE_BPS = 1_000;

    SmokeToken public immutable asset;
    address public immutable feeRecipient;
    uint256 public immutable exitFeeBps;

    uint256 public totalShares;
    uint256 public accruedFees;
    mapping(address => uint256) public shareBalance;

    constructor(SmokeToken _asset, address _feeRecipient, uint256 _exitFeeBps) {
        require(address(_asset) != address(0), "zero asset");
        require(_feeRecipient != address(0), "zero fee recipient");
        require(_exitFeeBps > 0 && _exitFeeBps <= MAX_EXIT_FEE_BPS, "invalid fee bps");
        asset = _asset;
        feeRecipient = _feeRecipient;
        exitFeeBps = _exitFeeBps;
    }

    function managedAssets() public view returns (uint256) {
        return asset.balanceOf(address(this)) - accruedFees;
    }

    function previewDeposit(uint256 assets) public view returns (uint256) {
        uint256 supply = totalShares;
        if (supply == 0) {
            return assets;
        }
        return (assets * supply) / managedAssets();
    }

    function deposit(uint256 assets) external returns (uint256 shares) {
        require(assets > 0, "zero assets");
        uint256 supply = totalShares;
        uint256 managed = managedAssets();
        shares = supply == 0 ? assets : (assets * supply) / managed;
        require(asset.transferFrom(msg.sender, address(this), assets), "transferFrom failed");
        shareBalance[msg.sender] += shares;
        totalShares = supply + shares;
    }

    function redeem(uint256 shares) external returns (uint256 netAssets) {
        require(shares > 0, "zero shares");
        require(shareBalance[msg.sender] >= shares, "insufficient shares");
        uint256 managed = managedAssets();
        uint256 supply = totalShares;
        uint256 grossAssets = (shares * managed) / supply;
        require(grossAssets > 0, "zero gross assets");
        uint256 fee = (grossAssets * exitFeeBps) / BPS_DENOMINATOR;
        netAssets = grossAssets - fee;
        shareBalance[msg.sender] -= shares;
        totalShares = supply - shares;
        accruedFees += fee;
        require(asset.transfer(msg.sender, netAssets), "transfer failed");
    }

    function withdraw(uint256 grossAssets) external returns (uint256 sharesBurned) {
        require(grossAssets > 0, "zero assets");
        uint256 managed = managedAssets();
        uint256 supply = totalShares;
        require(supply > 0 && grossAssets <= managed, "exceeds managed");
        sharesBurned = (grossAssets * supply + managed - 1) / managed;
        require(shareBalance[msg.sender] >= sharesBurned, "insufficient shares");
        uint256 fee = (grossAssets * exitFeeBps) / BPS_DENOMINATOR;
        shareBalance[msg.sender] -= sharesBurned;
        totalShares = supply - sharesBurned;
        accruedFees += fee;
        require(asset.transfer(msg.sender, grossAssets), "transfer failed");
    }

    function claimFees() external returns (uint256 claimed) {
        require(msg.sender == feeRecipient, "only fee recipient");
        claimed = accruedFees;
        require(claimed > 0, "no accrued fees");
        accruedFees = 0;
        require(asset.transfer(feeRecipient, claimed), "transfer failed");
    }
}
