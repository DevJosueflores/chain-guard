// A Scrypto blueprint that follows the practices chain-guard checks for:
// authorization is configured, amounts use Decimal, errors are typed,
// and no addresses or secrets are baked into the source.
use scrypto::prelude::*;

#[blueprint]
mod vault {
    enable_method_auth! {
        roles {
            admin => updatable_by: [];
        },
        methods {
            deposit => PUBLIC;
            withdraw => restrict_to: [admin];
        }
    }

    struct Vault {
        funds: Vault,
        fee_rate: Decimal,
    }

    impl Vault {
        pub fn new(admin_badge: ResourceAddress) -> ComponentAddress {
            Self {
                funds: Vault::new(),
                fee_rate: dec!(0.01),
            }
            .instantiate()
            .prepare_to_globalize(OwnerRole::Fixed(AccessRule::Require(
                global_caller(admin_badge),
            )))
            .globalize()
        }

        pub fn deposit(&mut self, bucket: Bucket) {
            self.funds.put(bucket);
        }

        pub fn withdraw(&mut self, amount: Decimal) -> Result<Bucket, String> {
            if amount > self.funds.amount() {
                return Err("insufficient balance".to_string());
            }
            Ok(self.funds.take(amount))
        }
    }
}
