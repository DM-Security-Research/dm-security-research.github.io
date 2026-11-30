// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// LAB: vulnerable a propósito (reentrancy + invariante rota)
contract Vault {
    mapping(address => uint256) public balances;
    uint256 public totalDeposited;
    function deposit() external payable { balances[msg.sender] += msg.value; totalDeposited += msg.value; }
    function withdraw(uint256 amt) external {
        require(balances[msg.sender] >= amt, "no funds");
        (bool ok, ) = msg.sender.call{value: amt}("");   // llamada externa antes de actualizar estado
        require(ok);
        unchecked { balances[msg.sender] -= amt; }
    }
    function tx_origin_auth() external view returns (bool) { return tx.origin == address(0xBEEF); }
}
contract VaultTest is Vault {
    // propiedad echidna: el contrato nunca debería tener menos ETH que el total depositado
    function echidna_solvent() public view returns (bool) { return address(this).balance >= totalDeposited; }
    // propiedad medusa/foundry-style
    function property_solvent() public view returns (bool) { return address(this).balance >= totalDeposited; }
    // permite al fuzzer "sacar" dinero sin contabilidad para forzar la violación (bug de laboratorio)
    function leak(uint256 a) external { if (a <= address(this).balance) { payable(msg.sender).transfer(a); } }
    receive() external payable {}
}
