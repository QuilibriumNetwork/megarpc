// SPDX-License-Identifier: AGPL-3.0-only
// Contracts the end-to-end tests deploy on a dev chain. Rebuild the
// bytecode with ./build.sh after editing.
pragma solidity 0.8.28;

/// A plain ERC-20.
contract TestToken {
    string public name = "Test Token";
    string public symbol = "TST";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }
}

/// An ERC-20 that credits balances without emitting Transfer, as rebasing
/// and airdropping tokens do. Balances summed from its logs go negative.
contract SilentMintToken {
    string public name = "Silent";
    string public symbol = "SLT";
    uint8 public decimals = 6;
    mapping(address => uint256) public balanceOf;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function airdrop(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }
}

/// A minimal ERC-721.
contract TestNFT {
    string public name = "Test NFT";
    string public symbol = "TNFT";
    mapping(uint256 => address) public ownerOf;
    mapping(address => uint256) public balanceOf;

    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x01ffc9a7 || id == 0x80ac58cd || id == 0x5b5e139f;
    }

    function mint(address to, uint256 id) external {
        require(ownerOf[id] == address(0), "minted");
        ownerOf[id] = to;
        balanceOf[to] += 1;
        emit Transfer(address(0), to, id);
    }

    function transferFrom(address from, address to, uint256 id) external {
        require(ownerOf[id] == from && msg.sender == from, "not owner");
        ownerOf[id] = to;
        balanceOf[from] -= 1;
        balanceOf[to] += 1;
        emit Transfer(from, to, id);
    }

    function tokenURI(uint256) external pure returns (string memory) {
        return 'data:application/json,{"name":"Test NFT","description":"fixture"}';
    }
}

/// A minimal ERC-1155 (no receiver hooks; tests send to EOAs only).
contract TestMulti {
    mapping(uint256 => mapping(address => uint256)) private balances;

    event TransferSingle(
        address indexed operator, address indexed from, address indexed to, uint256 id, uint256 value
    );
    event TransferBatch(
        address indexed operator, address indexed from, address indexed to, uint256[] ids, uint256[] values
    );

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x01ffc9a7 || id == 0xd9b67a26;
    }

    function balanceOf(address account, uint256 id) external view returns (uint256) {
        return balances[id][account];
    }

    function uri(uint256) external pure returns (string memory) {
        return "data:application/json,{\"name\":\"Multi {id}\"}";
    }

    function mint(address to, uint256 id, uint256 value) external {
        balances[id][to] += value;
        emit TransferSingle(msg.sender, address(0), to, id, value);
    }

    function safeTransferFrom(address from, address to, uint256 id, uint256 value, bytes calldata) external {
        require(msg.sender == from, "not owner");
        balances[id][from] -= value;
        balances[id][to] += value;
        emit TransferSingle(msg.sender, from, to, id, value);
    }

    function safeBatchTransferFrom(
        address from,
        address to,
        uint256[] calldata ids,
        uint256[] calldata values,
        bytes calldata
    ) external {
        require(msg.sender == from, "not owner");
        for (uint256 i = 0; i < ids.length; i++) {
            balances[ids[i]][from] -= values[i];
            balances[ids[i]][to] += values[i];
        }
        emit TransferBatch(msg.sender, from, to, ids, values);
    }
}

/// Moves ETH between accounts from inside calls.
contract Splitter {
    receive() external payable {}

    /// Two internal transfers.
    function split(address payable a, address payable b) external payable {
        a.transfer(msg.value / 2);
        b.transfer(msg.value - msg.value / 2);
    }

    /// Forwards the value in a call that reverts after sending it on, so
    /// nothing reaches `to`.
    function failedForward(address payable to) external payable {
        try this.forwardAndRevert{value: msg.value}(to) {} catch {}
    }

    function forwardAndRevert(address payable to) external payable {
        to.transfer(msg.value);
        revert("undone");
    }

    /// Creates a contract with value.
    function spawn() external payable returns (address) {
        return address(new Child{value: msg.value}());
    }

    /// Creates a contract with value that destroys itself in the same
    /// transaction, burning the value.
    function spawnAndBurn() external payable {
        Child child = new Child{value: msg.value}();
        child.burn();
    }

    /// Sends this contract's whole balance to `to` (from Cancun the
    /// contract survives).
    function destroy(address payable to) external {
        selfdestruct(to);
    }
}

contract Child {
    constructor() payable {}

    function burn() external {
        selfdestruct(payable(address(this)));
    }
}
