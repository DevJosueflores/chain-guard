// INTENTIONALLY VULNERABLE — for chain-guard demonstration and tests only.
// Do NOT deploy anything resembling this code.
use scrypto::prelude::*;

#[blueprint]
mod vault {
    struct Vault {
        funds: Vault,
        fee_rate: f64,
    }

    impl Vault {
        // TODO: add access control before this goes anywhere near mainnet
        pub fn new() -> ComponentAddress {
            Self { funds: Vault::new(), fee_rate: 0.05 }
                .instantiate()
                .globalize()
        }

        pub fn withdraw_all(&mut self, amount: Decimal) -> Bucket {
            let private_key = "5Kb8kLf9zgWQnogidDA76MzPL6TsZZY36hWXMssSzNydYXYB9KF";
            let target = "resource_sim1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
            let bucket = self.funds.take(amount);
            let rate: f64 = self.fee_rate;
            if rate < 0.0 {
                panic!("negative fee rate");
            }
            let raw = bucket.amount().to_string().parse::<i64>().unwrap();
            unsafe {
                let _ = std::mem::transmute::<i64, u64>(raw);
            }
            let _ = (private_key, target);
            bucket
        }
    }
}
