//! Immutable internal engineering genesis and explicit fee rules.

use crate::{
    eng2_governance::{FIXED_ISSUANCE_RULES, GovernanceState},
    state::Config,
    wire::{
        CHECKPOINT_FORK_GENESIS_MAGIC, CHECKPOINT_FORK_GENESIS_RULES, Hash, LEGACY_GENESIS_MAGIC,
        PUBLIC_GENESIS_MAGIC, PUBLIC_GENESIS_RULES, RANDOMX_GENESIS_MAGIC, SlotRule,
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FeeMode {
    LegacyMiner = 0,
    ConfidentialDestination = 1,
}
impl FeeMode {
    pub fn base_fee(self, height: u64) -> Result<u64, String> {
        let fee = siworld_core::v1_economics::fee_base(height.max(1))
            .map_err(|error| error.to_string())?;
        Ok(match self {
            Self::LegacyMiner => crate::state::base_fee(height),
            Self::ConfidentialDestination => fee / 10,
        })
    }
}
pub struct Genesis {
    config: Config,
    governance: GovernanceState,
    mode: FeeMode,
    slot_rule: SlotRule,
    id: Hash,
    rules: Hash,
}
impl Genesis {
    pub fn seal(
        config: Config,
        governance: GovernanceState,
        mode: FeeMode,
    ) -> Result<Self, String> {
        Self::seal_with_rule(config, governance, mode, SlotRule::Legacy)
    }

    /// Seal the selected slot rule into the genesis identity and peer domain.
    pub(crate) fn seal_with_rule(
        config: Config,
        governance: GovernanceState,
        mode: FeeMode,
        slot_rule: SlotRule,
    ) -> Result<Self, String> {
        config.validate()?;
        let randomx = config.pow_algorithm() == siworld_core::pow::Algorithm::SiworldRandomX;
        if randomx && slot_rule != SlotRule::PublicGenesis {
            return Err("RandomX requires the public slot and checkpoint-fork rules".into());
        }
        if mode != FeeMode::LegacyMiner {
            return Err(
                "confidential destination profile is not qualified for internal activation".into(),
            );
        }
        let members = config
            .fund_allocation
            .as_ref()
            .ok_or("internal genesis requires fund allocation")?
            .basis_points()
            .len();
        if governance.network() != config.network
            || governance.height() != 0
            || governance.sequence() != 0
            || governance.active_fund_destination(members as u8).is_ok()
            || (0..members).any(|member| governance.active_fund_destination(member as u8).is_err())
        {
            return Err("internal genesis governance context or membership differs".into());
        }
        if governance.issuance_fee_parameters().is_fixed() != config.public_economics() {
            return Err("issuance fee policy differs from genesis economics".into());
        }
        if config.public_economics() {
            let issuance = config
                .issuance
                .as_ref()
                .ok_or("missing public issuance policy")?;
            governance.validate_fixed_issuance_owner(&issuance.fee_owner)?;
        }
        let governance_bytes = governance.canonical_component_bytes()?;
        let mut hash = blake3::Hasher::new_derive_key("siworld eng2 internal immutable rules v1");
        hash.update(&[mode as u8]);
        hash.update(&config.encode_rules());
        hash.update(&crate::proofs::protocol_profile_fingerprint());
        hash.update(&(governance_bytes.len() as u64).to_le_bytes());
        hash.update(&governance_bytes);
        hash.update(b"native-header:2;execution-components:2;fund:direct24-month8766x48;governance:4032-roster24;issuance-fee:public-governed-destination-v1");
        if config.public_economics() {
            hash.update(FIXED_ISSUANCE_RULES);
        }
        hash.update(crate::state::ORDINARY_FEE_RULES);
        if slot_rule == SlotRule::PublicGenesis {
            hash.update(PUBLIC_GENESIS_RULES);
        }
        if slot_rule == SlotRule::PublicGenesis
            && config.asert_half_life() == siworld_core::pow::AsertHalfLife::OneHour
        {
            hash.update(CHECKPOINT_FORK_GENESIS_RULES);
        }
        if randomx {
            siworld_core::pow::bind_randomx(&mut hash);
        }
        let rules = *hash.finalize().as_bytes();
        let id = blake3::derive_key("siworld eng2 internal genesis v1", &rules);
        Ok(Self {
            config,
            governance,
            mode,
            slot_rule,
            id,
            rules,
        })
    }
    pub fn id(&self) -> Hash {
        self.id
    }
    pub fn rules_commitment(&self) -> Hash {
        self.rules
    }
    /// Domain-separated authenticated peer identity for these exact rules.
    pub fn peer_binding(&self) -> crate::p2p::Binding {
        let mut hash = blake3::Hasher::new_derive_key("siworld eng2 peer verifier manifest v1");
        hash.update(&self.rules_commitment());
        hash.update(&crate::proofs::protocol_profile_fingerprint());
        hash.update(&[self.fee_mode() as u8]);
        crate::p2p::Binding {
            network: self.config().network,
            genesis: self.id(),
            verifier: *hash.finalize().as_bytes(),
        }
    }
    pub fn slot_rule(&self) -> SlotRule {
        self.slot_rule
    }
    pub fn checkpoint_fork_choice(&self) -> bool {
        self.slot_rule == SlotRule::PublicGenesis
            && self.config.asert_half_life() == siworld_core::pow::AsertHalfLife::OneHour
    }
    pub fn fee_mode(&self) -> FeeMode {
        self.mode
    }
    pub fn config(&self) -> &Config {
        &self.config
    }
    pub fn initial_governance(&self) -> &GovernanceState {
        &self.governance
    }
    pub fn initial_state(&self) -> Result<super::snapshot::SnapshotState, String> {
        super::snapshot::SnapshotState::genesis_for_fee_mode(
            self.config.clone(),
            self.id,
            self.governance.clone(),
            self.mode,
        )
    }
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let governance = self.governance.canonical_component_bytes()?;
        let length =
            u32::try_from(governance.len()).map_err(|_| "initial governance length overflow")?;
        let mut bytes =
            if self.config.pow_algorithm() == siworld_core::pow::Algorithm::SiworldRandomX {
                RANDOMX_GENESIS_MAGIC
            } else if self.checkpoint_fork_choice() {
                CHECKPOINT_FORK_GENESIS_MAGIC
            } else if self.slot_rule == SlotRule::PublicGenesis {
                PUBLIC_GENESIS_MAGIC
            } else {
                LEGACY_GENESIS_MAGIC
            }
            .to_vec();
        bytes.push(self.mode as u8);
        bytes.extend_from_slice(&crate::proofs::protocol_profile_fingerprint());
        bytes.extend_from_slice(&self.config.encode_rules());
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(&governance);
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let prefix = 8 + 1 + 32 + crate::state::CONFIG_RULE_BYTES + 4;
        if bytes.len() < prefix
            || bytes.len() > prefix + 131_072
            || bytes[8] != FeeMode::LegacyMiner as u8
            || bytes[9..41] != crate::proofs::protocol_profile_fingerprint()
        {
            return Err("unsupported internal genesis encoding, fee mode or proof profile".into());
        }
        let slot_rule = match &bytes[..8] {
            magic if magic == LEGACY_GENESIS_MAGIC => SlotRule::Legacy,
            magic
                if magic == PUBLIC_GENESIS_MAGIC
                    || magic == CHECKPOINT_FORK_GENESIS_MAGIC
                    || magic == RANDOMX_GENESIS_MAGIC =>
            {
                SlotRule::PublicGenesis
            }
            _ => return Err("unsupported genesis version".into()),
        };
        let config_end = 41 + crate::state::CONFIG_RULE_BYTES;
        let config = Config::decode_rules(&bytes[41..config_end])?;
        let length = u32::from_le_bytes(
            bytes[config_end..prefix]
                .try_into()
                .expect("fixed initial governance length"),
        ) as usize;
        if length != bytes.len() - prefix {
            return Err("internal genesis governance length differs".into());
        }
        let governance = GovernanceState::decode_component(&bytes[prefix..], config.network)?;
        let genesis = Self::seal_with_rule(config, governance, FeeMode::LegacyMiner, slot_rule)?;
        if genesis.encode()? != bytes {
            return Err("noncanonical internal genesis encoding".into());
        }
        Ok(genesis)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the public testnet genesis fixture"]
    fn public_testnet_genesis_binds_exact_rules_and_round_trips() {
        use sha2::{Digest, Sha256};

        let path = std::env::var_os("SIWORLD_PUBLIC_GENESIS_PATH").expect("public genesis path");
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(
            crate::local::hex(&Sha256::digest(&bytes)),
            "72e23f7f1e2dbd43174d3abb8e3db93a76188adab5d68ef797e9aa84486b228d"
        );
        let genesis = Genesis::decode(&bytes).unwrap();
        assert_eq!(
            crate::local::hex(&genesis.id()),
            "38a0af36230754d4b5802e1743da29e4fe8cddec4dc252c0c4cb2307d74c8068"
        );
        assert_eq!(
            crate::local::hex(&genesis.rules_commitment()),
            "01e731cbaa81b1e7346e9934ddea53b602e6621f9b6c4e6402dbf3f3b748f166"
        );
        assert_eq!(genesis.encode().unwrap(), bytes);
        let wallet =
            crate::eng2::wallet_history::codec::Context::from_genesis(&bytes, genesis.id())
                .unwrap();
        assert_eq!(wallet.rules(), genesis.rules_commitment());
        assert_eq!(wallet.config(), genesis.config());

        let state = genesis.initial_state().unwrap();
        let funds = genesis.config().fund_allocation.as_ref().unwrap();
        let (economic, rewards) = state
            .economics()
            .prepare(1, crate::state::RewardMode::Voyager, funds)
            .unwrap();
        let mut development_fund = state.fund().clone();
        development_fund.advance(1, 3_394_524_515).unwrap();
        assert_eq!(development_fund.total_entitlement(), 407_342_941);
        economic
            .verify_fund_entitlement(development_fund.total_entitlement())
            .unwrap();
        assert_eq!(rewards.reward_notes[0].amount, 2_164_009_381);

        let mut downgraded = bytes;
        let end = 41 + crate::state::CONFIG_RULE_BYTES;
        downgraded[end - 4..end].copy_from_slice(&3u32.to_le_bytes());
        assert!(Genesis::decode(&downgraded).is_err());
        assert!(
            crate::eng2::wallet_history::codec::Context::from_genesis(&downgraded, genesis.id())
                .is_err()
        );
    }

    #[test]
    fn genesis_and_wallet_pin_the_selected_asert_schedule() {
        let parent = crate::eng2::snapshot::tests::bootstrap();
        let config = parent.chain.config.clone();
        let before = Genesis::seal_with_rule(
            config.clone(),
            parent.governance.clone(),
            FeeMode::LegacyMiner,
            SlotRule::PublicGenesis,
        )
        .unwrap();
        let next = Genesis::seal_with_rule(
            config.with_one_hour_asert().unwrap(),
            parent.governance.clone(),
            FeeMode::LegacyMiner,
            SlotRule::PublicGenesis,
        )
        .unwrap();
        let legacy_bytes = before.encode().unwrap();
        let candidate_bytes = next.encode().unwrap();
        assert_eq!(legacy_bytes.len(), candidate_bytes.len());
        assert_ne!(before.id(), next.id());
        assert_ne!(before.peer_binding().verifier, next.peer_binding().verifier);
        assert_eq!(
            Genesis::decode(&legacy_bytes)
                .unwrap()
                .config()
                .asert_half_life()
                .seconds(),
            14_400
        );
        assert_eq!(
            Genesis::decode(&candidate_bytes)
                .unwrap()
                .config()
                .asert_half_life()
                .seconds(),
            3600
        );
        use crate::eng2::wallet_history::codec::Context;
        let context = Context::from_genesis(&candidate_bytes, next.id()).unwrap();
        assert_eq!(context.config().asert_half_life().seconds(), 3600);
        assert!(Context::from_genesis(&candidate_bytes, before.id()).is_err());
    }

    #[test]
    fn randomx_genesis_rejects_profile_downgrades_in_node_and_wallet() {
        use crate::eng2::wallet_history::codec::Context;
        use siworld_core::pow::Algorithm;
        let parent = crate::eng2::snapshot::tests::bootstrap();
        let prior = &parent.chain.config;
        let config = Config::asert_development(prior.network, 1, [255; 32], 1)
            .unwrap()
            .with_fund_wallets(
                prior.fund_allocation.clone().unwrap(),
                prior.fund_verifying_keys.clone(),
            )
            .unwrap()
            .with_siworld_randomx()
            .unwrap();
        assert!(
            Genesis::seal(
                config.clone(),
                parent.governance.clone(),
                FeeMode::LegacyMiner
            )
            .is_err()
        );
        let genesis = Genesis::seal_with_rule(
            config,
            parent.governance.clone(),
            FeeMode::LegacyMiner,
            SlotRule::PublicGenesis,
        )
        .unwrap();
        let encoded = genesis.encode().unwrap();
        assert_eq!(&encoded[..8], RANDOMX_GENESIS_MAGIC);
        let decoded = Genesis::decode(&encoded).unwrap();
        let context = Context::from_genesis(&encoded, genesis.id()).unwrap();
        assert_eq!(decoded.id(), genesis.id());
        assert_eq!(decoded.config().pow_algorithm(), Algorithm::SiworldRandomX);
        assert!(decoded.checkpoint_fork_choice());
        assert_eq!(context.config().pow_algorithm(), Algorithm::SiworldRandomX);
        for magic in [
            LEGACY_GENESIS_MAGIC,
            PUBLIC_GENESIS_MAGIC,
            CHECKPOINT_FORK_GENESIS_MAGIC,
        ] {
            let mut downgraded = encoded.clone();
            downgraded[..8].copy_from_slice(magic);
            assert!(Genesis::decode(&downgraded).is_err());
            assert!(Context::from_genesis(&downgraded, genesis.id()).is_err());
        }
    }

    #[test]
    fn wallet_context_accepts_native_genesis_and_rejects_the_previous_fee_identity() {
        let parent = crate::eng2::snapshot::tests::bootstrap();
        let genesis = Genesis::seal(
            parent.chain.config.clone(),
            parent.governance.clone(),
            FeeMode::LegacyMiner,
        )
        .unwrap();
        let bytes = genesis.encode().unwrap();
        use crate::eng2::wallet_history::codec::Context;
        let context = Context::from_genesis(&bytes, genesis.id()).unwrap();
        assert_eq!(context.config(), genesis.config());
        assert_eq!(context.genesis(), genesis.id());
        assert_eq!(context.rules(), genesis.rules_commitment());
        assert_eq!(
            context.profile(),
            crate::proofs::protocol_profile_fingerprint()
        );
        assert_eq!(context.fee_mode(), FeeMode::LegacyMiner as u8);

        let governance = parent.governance.canonical_component_bytes().unwrap();
        let mut old = blake3::Hasher::new_derive_key("siworld eng2 internal immutable rules v1");
        old.update(&[FeeMode::LegacyMiner as u8]);
        old.update(&genesis.config().encode_rules());
        old.update(&crate::proofs::protocol_profile_fingerprint());
        old.update(&(governance.len() as u64).to_le_bytes());
        old.update(&governance);
        old.update(b"native-header:2;execution-components:2;fund:direct24-month8766x48;governance:4032-roster24;issuance-fee:public-governed-destination-v1");
        let old_id = blake3::derive_key(
            "siworld eng2 internal genesis v1",
            old.finalize().as_bytes(),
        );
        assert_ne!(old_id, genesis.id());
        assert!(Context::from_genesis(&bytes, old_id).is_err());
        let mut old_encoding = bytes;
        old_encoding[..8].copy_from_slice(b"SWE2GEN1");
        assert!(Context::from_genesis(&old_encoding, old_id).is_err());
        assert!(Context::from_genesis(&old_encoding, genesis.id()).is_err());
    }

    #[test]
    fn explicit_internal_genesis_binds_native_rules_and_governance_and_refuses_candidate_fallback()
    {
        let parent = crate::eng2::snapshot::tests::bootstrap();
        let config = parent.chain.config.clone();
        let original = Genesis::seal(
            config.clone(),
            parent.governance.clone(),
            FeeMode::LegacyMiner,
        )
        .unwrap();
        let repeated = Genesis::seal(
            config.clone(),
            parent.governance.clone(),
            FeeMode::LegacyMiner,
        )
        .unwrap();
        assert_eq!(original.id(), repeated.id());
        assert_eq!(original.rules_commitment(), repeated.rules_commitment());
        assert_ne!(original.id(), config.genesis_id());
        assert_eq!(original.fee_mode(), FeeMode::LegacyMiner);
        assert!(
            Genesis::seal(
                config.clone(),
                parent.governance.clone(),
                FeeMode::ConfidentialDestination
            )
            .is_err()
        );
        let mut other = config;
        other.network[0] ^= 1;
        assert!(Genesis::seal(other, parent.governance.clone(), FeeMode::LegacyMiner).is_err());
        assert_eq!(
            FeeMode::LegacyMiner.base_fee(0).unwrap(),
            crate::state::base_fee(0)
        );
        assert_eq!(
            FeeMode::LegacyMiner.base_fee(1).unwrap(),
            FeeMode::ConfidentialDestination.base_fee(1).unwrap()
        );
    }
    #[test]
    fn sealed_legacy_genesis_uses_the_same_actual_fee_root_in_compact_and_full_state() {
        use crate::eng2::commitment::SnapshotTip;
        use crate::eng2::state_components::{Binding, ChainComponents, Limits, VersionedLedgers};
        let original = crate::eng2::snapshot::tests::bootstrap();
        let genesis = Genesis::seal(
            original.chain.config.clone(),
            original.governance.clone(),
            FeeMode::LegacyMiner,
        )
        .unwrap();
        let state = genesis.initial_state().unwrap();
        assert_eq!(state.fee_mode(), FeeMode::LegacyMiner);
        assert_eq!(state.tip(), genesis.id());
        let root = native::codec::encode_digest(
            &state
                .chain
                .recent_roots()
                .unwrap()
                .tree(&native::multi_asset::Hasher::new())
                .root(),
        );
        assert_eq!(state.chain.tip_snapshot().recent_root, root);
        let binding = Binding {
            genesis: genesis.id(),
            rules_commitment: genesis.rules_commitment(),
            parent: [0; 32],
        };
        let limits = Limits {
            max_leaves: 1000,
            max_nullifiers: 1000,
            max_component_bytes: 16 * 1024 * 1024,
        };
        let chain = ChainComponents::recompute_for_fee_mode(
            &state.chain,
            binding,
            SnapshotTip::Materialized(state.tip()),
            limits,
            FeeMode::LegacyMiner,
        )
        .unwrap();
        let external = VersionedLedgers {
            economics: state.economics(),
            fund: state.fund(),
            governance: state.governance(),
        }
        .components(state.network(), 0, 2, limits)
        .unwrap();
        assert_eq!(
            chain.assemble(external).unwrap(),
            state.execution_commitment(binding, limits).unwrap()
        );
        assert!(
            ChainComponents::recompute(
                &state.chain,
                binding,
                SnapshotTip::Materialized(state.tip()),
                limits
            )
            .is_ok()
        );
        assert!(state.canonical_components(binding, limits).is_ok());
    }
    #[test]
    fn sealed_genesis_encoding_rejects_mode_profile_and_trailing_substitution() {
        let parent = crate::eng2::snapshot::tests::bootstrap();
        let genesis = Genesis::seal(
            parent.chain.config.clone(),
            parent.governance.clone(),
            FeeMode::LegacyMiner,
        )
        .unwrap();
        let bytes = genesis.encode().unwrap();
        let mut old = bytes.clone();
        old[..8].copy_from_slice(b"SWE2GEN1");
        assert!(Genesis::decode(&old).is_err());
        assert_eq!(Genesis::decode(&bytes).unwrap().id(), genesis.id());
        assert_eq!(
            Genesis::decode(&bytes).unwrap().rules_commitment(),
            genesis.rules_commitment()
        );
        for offset in [8, 9] {
            let mut damaged = bytes.clone();
            damaged[offset] ^= 1;
            assert!(Genesis::decode(&damaged).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Genesis::decode(&trailing).is_err());
        assert!(Genesis::decode(&bytes[..bytes.len() - 1]).is_err());
    }
}
