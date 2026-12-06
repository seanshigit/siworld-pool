//! Signed mesh policy packets authorized by the immutable genesis roster.

use super::genesis::Genesis;
use crate::{eng2_governance::SIGNATURE_BYTES, wire::Hash};
use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65Signature, MLDSA65VerificationKey};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const MAX_PACKET_BYTES: usize = 96 * 1024;
pub const PUBLIC_TESTNET_REVISION: u64 = 1;
pub const PUBLIC_TESTNET_POLICY: Hash = [
    0xe1, 0x44, 0x87, 0xc0, 0x53, 0x1f, 0x14, 0xf1, 0x94, 0xa1, 0x25, 0xb6, 0xf0, 0x53, 0x63, 0xab,
    0xd3, 0x90, 0x77, 0xd1, 0xc9, 0x4f, 0x49, 0xd5, 0x77, 0xee, 0x31, 0xb1, 0xdd, 0x92, 0x58, 0xe7,
];
const STATEMENT_DOMAIN: &str = "siworld mesh network policy statement v1";
const CONTEXT: &[u8] = b"siworld mesh network policy v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Size,
    Json,
    Binding,
    Values,
    Signature,
}

#[derive(Debug)]
pub struct VerifiedPolicy {
    sequence: u64,
    effective_height: u64,
    minimum_protocol: u16,
    outbound: u8,
    digest: Hash,
}

impl VerifiedPolicy {
    /// Verify the packet against the independently pinned genesis and advertised revision.
    /// The resident decides when it can honor the verified policy.
    pub fn decode(
        genesis: &Genesis,
        bytes: &[u8],
        advertised_revision: u64,
    ) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > MAX_PACKET_BYTES {
            return Err(Error::Size);
        }
        let packet: Packet = serde_json::from_slice(bytes).map_err(|_| Error::Json)?;
        let values = &packet.values;
        let binding = genesis.peer_binding();
        let roster = genesis.initial_governance().active_roster();
        if values.version != 1
            || values.network != binding.network
            || values.genesis != binding.genesis
            || values.roster != roster.digest(binding.network)
            || values.sequence == 0
            || values.sequence != advertised_revision
        {
            return Err(Error::Binding);
        }
        if !values.limits.in_bounds()
            || values.upgrade_hint.len() > 240
            || values.upgrade_hint.chars().any(char::is_control)
            || values.bootstrap.is_some()
        {
            return Err(Error::Values);
        }

        let digest = values.digest()?;
        let keys = roster.keys();
        let [first, second] = &packet.signatures;
        if first.slot >= second.slot || usize::from(second.slot) >= keys.len() {
            return Err(Error::Signature);
        }
        for signature in packet.signatures {
            let key = MLDSA65VerificationKey::new(keys[usize::from(signature.slot)]);
            let bytes = decode_hex::<SIGNATURE_BYTES>(&signature.bytes).ok_or(Error::Signature)?;
            ml_dsa_65::verify(&key, &digest, CONTEXT, &MLDSA65Signature::new(bytes))
                .map_err(|_| Error::Signature)?;
        }

        Ok(Self {
            sequence: values.sequence,
            effective_height: values.effective_height,
            minimum_protocol: values.limits.minimum_protocol,
            outbound: values.limits.outbound,
            digest,
        })
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn effective_height(&self) -> u64 {
        self.effective_height
    }

    pub fn minimum_protocol(&self) -> u16 {
        self.minimum_protocol
    }

    pub fn outbound(&self) -> u8 {
        self.outbound
    }

    pub fn digest(&self) -> Hash {
        self.digest
    }
}

#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
#[serde(deny_unknown_fields)]
struct Packet {
    values: Values,
    signatures: [Signature; 2],
}

// The stock signing digest serializes these fields in declaration order.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Values {
    version: u16,
    network: Hash,
    genesis: Hash,
    roster: Hash,
    sequence: u64,
    effective_height: u64,
    limits: Limits,
    bootstrap: Option<Vec<Bootstrap>>,
    upgrade_hint: String,
}

impl Values {
    fn digest(&self) -> Result<Hash, Error> {
        let canonical = serde_json::to_vec(self).map_err(|_| Error::Json)?;
        Ok(blake3::derive_key(STATEMENT_DOMAIN, &canonical))
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Bootstrap {
    address: SocketAddr,
    descriptor: String,
}

#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
#[serde(deny_unknown_fields)]
struct Signature {
    slot: u8,
    bytes: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    inbound: u16,
    outbound: u8,
    send_parallelism: u8,
    send_queue_seconds: u8,
    stall_seconds: u8,
    slow_source_kbit: u16,
    slow_source_seconds: u8,
    receipt_ceiling_seconds: u16,
    list_batch: u8,
    list_interval_seconds: u8,
    message_rate: u16,
    penalty_threshold: u8,
    invalid_data_ban_minutes: u16,
    rate_violation_ban_minutes: u16,
    minimum_protocol: u16,
}

impl Limits {
    fn in_bounds(&self) -> bool {
        (8..=512).contains(&self.inbound)
            && (4..=16).contains(&self.outbound)
            && (1..=8).contains(&self.send_parallelism)
            && (5..=60).contains(&self.send_queue_seconds)
            && (5..=30).contains(&self.stall_seconds)
            && (64..=1024).contains(&self.slow_source_kbit)
            && (self.stall_seconds..=90).contains(&self.slow_source_seconds)
            && (60..=300).contains(&self.receipt_ceiling_seconds)
            && (16..=250).contains(&self.list_batch)
            && (10..=60).contains(&self.list_interval_seconds)
            && (16..=256).contains(&self.message_rate)
            && (4..=32).contains(&self.penalty_threshold)
            && (60..=1440).contains(&self.invalid_data_ban_minutes)
            && (10..=60).contains(&self.rate_violation_ban_minutes)
            && (1..=2).contains(&self.minimum_protocol)
    }
}

fn decode_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N {
        return None;
    }
    let digit = |byte| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut bytes = [0; N];
    for (output, pair) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *output = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Genesis, Packet) {
        let snapshot = super::super::snapshot::tests::bootstrap();
        let genesis = Genesis::seal(
            snapshot.chain.config,
            snapshot.governance,
            super::super::genesis::FeeMode::LegacyMiner,
        )
        .unwrap();
        let network = genesis.config().network;
        let roster = genesis.initial_governance().active_roster().digest(network);
        let values = Values {
            version: 1,
            network,
            genesis: genesis.id(),
            roster,
            sequence: 1,
            effective_height: 0,
            limits: Limits {
                inbound: 128,
                outbound: 8,
                send_parallelism: 8,
                send_queue_seconds: 60,
                stall_seconds: 10,
                slow_source_kbit: 256,
                slow_source_seconds: 30,
                receipt_ceiling_seconds: 300,
                list_batch: 250,
                list_interval_seconds: 10,
                message_rate: 64,
                penalty_threshold: 8,
                invalid_data_ban_minutes: 1440,
                rate_violation_ban_minutes: 60,
                minimum_protocol: 1,
            },
            bootstrap: None,
            upgrade_hint: String::new(),
        };
        (genesis, sign_packet(values))
    }

    fn sign_packet(values: Values) -> Packet {
        let digest = values.digest().unwrap();
        let signatures = [0, 1].map(|slot| {
            let signer = ml_dsa_65::generate_key_pair([slot + 3; 32]);
            let signature =
                ml_dsa_65::sign(&signer.signing_key, &digest, CONTEXT, [44 + slot; 32]).unwrap();
            Signature {
                slot,
                bytes: crate::local::hex(signature.as_ref()),
            }
        });
        Packet { values, signatures }
    }

    #[test]
    fn verifies_a_bounded_mesh_policy_under_the_immutable_genesis_roster() {
        let (genesis, packet) = fixture();
        let wire = serde_json::to_vec(&packet).unwrap();
        let verified = VerifiedPolicy::decode(&genesis, &wire, 1).unwrap();
        assert_eq!(verified.sequence(), 1);
        assert_eq!(verified.effective_height(), 0);
        assert_eq!(verified.outbound(), 8);
        assert_eq!(verified.minimum_protocol(), 1);
        assert_eq!(verified.digest(), packet.values.digest().unwrap());
    }

    #[test]
    fn rejects_tampering_advertisement_mismatch_and_duplicate_signers() {
        let (genesis, mut packet) = fixture();
        let wire = serde_json::to_vec(&packet).unwrap();
        assert_eq!(
            VerifiedPolicy::decode(&genesis, &wire, 2).unwrap_err(),
            Error::Binding
        );
        packet.values.limits.outbound += 1;
        let tampered = serde_json::to_vec(&packet).unwrap();
        assert_eq!(
            VerifiedPolicy::decode(&genesis, &tampered, 1).unwrap_err(),
            Error::Signature
        );
        packet.values.limits.outbound -= 1;
        packet.signatures[1].slot = 0;
        let duplicate = serde_json::to_vec(&packet).unwrap();
        assert_eq!(
            VerifiedPolicy::decode(&genesis, &duplicate, 1).unwrap_err(),
            Error::Signature
        );
    }

    #[test]
    fn rejects_a_signed_policy_with_wrong_roster_or_unbounded_limits() {
        let (genesis, packet) = fixture();
        let mut values = packet.values.clone();
        values.roster[0] ^= 1;
        let wrong_roster = serde_json::to_vec(&sign_packet(values)).unwrap();
        assert_eq!(
            VerifiedPolicy::decode(&genesis, &wrong_roster, 1).unwrap_err(),
            Error::Binding
        );
        let mut values = packet.values;
        values.limits.slow_source_seconds = values.limits.stall_seconds - 1;
        let unbounded = serde_json::to_vec(&sign_packet(values)).unwrap();
        assert_eq!(
            VerifiedPolicy::decode(&genesis, &unbounded, 1).unwrap_err(),
            Error::Values
        );
    }
}
