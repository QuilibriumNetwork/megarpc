// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity 0.8.28;

/// Stands in for Gnosis's block reward contract: rewards each block's
/// author, and pays out xDAI queued by `bridge` (as the xDai bridge queues
/// DAI bridged from Ethereum).
contract MockBlockReward {
    address constant SYSTEM = 0xffffFFFfFFffffffffffffffFfFFFfffFFFfFFfE;
    uint256 public constant AUTHOR_REWARD = 1 ether;

    address[] private receivers;
    uint256[] private amounts;

    function bridge(address receiver, uint256 amount) external {
        receivers.push(receiver);
        amounts.push(amount);
    }

    function reward(address[] calldata benefactors, uint16[] calldata kind)
        external
        returns (address[] memory, uint256[] memory)
    {
        require(msg.sender == SYSTEM, "system only");
        require(benefactors.length == 1 && kind.length == 1 && kind[0] == 0, "author only");
        uint256 n = receivers.length;
        address[] memory to = new address[](n + 1);
        uint256[] memory value = new uint256[](n + 1);
        to[0] = benefactors[0];
        value[0] = AUTHOR_REWARD;
        for (uint256 i = 0; i < n; i++) {
            to[i + 1] = receivers[i];
            value[i + 1] = amounts[i];
        }
        delete receivers;
        delete amounts;
        return (to, value);
    }
}

/// Stands in for Gnosis's deposit contract: withdrawals accrue GNO, which
/// is paid when claimed in a transaction (as the deposit contract does now).
contract MockDeposit {
    address constant SYSTEM = 0xffffFFFfFFffffffffffffffFfFFFfffFFFfFFfE;

    mapping(address => uint256) public balanceOf;
    mapping(address => uint256) public withdrawableAmount;
    uint256 public totalSupply;
    uint256 public withdrawalCalls;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function executeSystemWithdrawals(uint256, uint64[] calldata amounts, address[] calldata addresses) external {
        require(msg.sender == SYSTEM, "system only");
        withdrawalCalls += 1;
        for (uint256 i = 0; i < amounts.length; i++) {
            withdrawableAmount[addresses[i]] += uint256(amounts[i]) * 1 gwei / 32;
        }
    }

    function claimWithdrawal(address owner) external {
        uint256 amount = withdrawableAmount[owner];
        withdrawableAmount[owner] = 0;
        balanceOf[owner] += amount;
        totalSupply += amount;
        emit Transfer(address(0), owner, amount);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }
}
