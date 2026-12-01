// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address, uint256) external returns (bool);
    function transferFrom(address, address, uint256) external returns (bool);
    function balanceOf(address) external view returns (uint256);
}

/// @title InflationVault — vault stile ERC4626 vulnerabile all'inflation attack
///        del primo depositante (DIDATTICO).
/// @notice shares = assets * totalSupply / totalAssets, arrotondato per difetto,
///         e totalAssets usa balanceOf(this) => manipolabile con una donazione.
contract InflationVault {
    IERC20 public immutable asset;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf; // shares

    constructor(IERC20 _asset) {
        asset = _asset;
    }

    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));     // ← include donazioni dirette
    }

    function deposit(uint256 assets) external returns (uint256 shares) {
        uint256 supply = totalSupply;
        shares = supply == 0 ? assets : (assets * supply) / totalAssets(); // ← arrotonda a difetto
        require(shares > 0, "zero shares");
        totalSupply += shares;
        balanceOf[msg.sender] += shares;
        require(asset.transferFrom(msg.sender, address(this), assets), "transfer failed");
    }

    function redeem(uint256 shares) external returns (uint256 assets) {
        assets = (shares * totalAssets()) / totalSupply;
        totalSupply -= shares;
        balanceOf[msg.sender] -= shares;
        require(asset.transfer(msg.sender, assets), "transfer failed");
    }
}
