// INTENTIONALLY VULNERABLE — for chain-guard demonstration and tests only.
// Do NOT deploy anything resembling this code.
module demos::vault {
    use std::signer;

    const TREASURY: address = 0x00000000000000000000000000000000000000000000000000000000deadbeef;

    struct Vault has key {
        balance: u64,
    }

    // FIXME: this resets anyone's vault, no questions asked
    public entry fun reset_vault(value: u64) {
        let _ = value;
    }

    public fun transfer_funds(from: &signer, to: address, amount: u64) {
        let _from_addr = signer::address_of(from);
        let _ = (to, amount);
        // no balance, ownership or authorization checks at all
    }

    public entry fun set_balance(account: &signer, value: u64) {
        assert!(value > 0, 42);
        let _addr = signer::address_of(account);
        let _treasury = TREASURY;
    }
}
