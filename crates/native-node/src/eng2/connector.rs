//! Existing native routing with eng-2 bindings and open miner ingress.
//!
//! Bootstrap destinations remain independently pinned. An inbound miner presents
//! a signed descriptor and completes the same encrypted hybrid authentication.

#[cfg(any(feature = "eng2-runtime", test))]
use super::mesh_policy;
use super::{body::Policy, genesis::Genesis, transport::Peer};
use crate::{
    identity::{Descriptor, NativeIdentity},
    p2p::{self, AdmissionContext, Budget, Cancellation, ConnectionRole, ExpectedPeer, Role},
    wire::Hash,
};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};
const PINNED_ROUTE: &[u8; 4] = b"SWP2";
const MINER_ROUTE: &[u8; 4] = b"SWP3";
const MESH_SEED_ROUTE: &[u8; 4] = b"SWM1";
const MESH_VERSION_MESSAGE: u8 = 0x67;
const MESH_RENEWAL_MESSAGE: u8 = 0x68;
const MIN_MESH_VERSION: u16 = 1;
const MAX_MESH_VERSION: u16 = 2;
const PUBLIC_TESTNET_GENESIS: Hash = [
    0x38, 0xa0, 0xaf, 0x36, 0x23, 0x07, 0x54, 0xd4, 0xb5, 0x80, 0x2e, 0x17, 0x43, 0xda, 0x29, 0xe4,
    0xfe, 0x8c, 0xdd, 0xec, 0x4d, 0xc2, 0x52, 0xc0, 0xc4, 0xcb, 0x23, 0x07, 0xd7, 0x4c, 0x80, 0x68,
];
const ADMISSION: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(20);

pub struct Connector {
    genesis: Arc<Genesis>,
    identity: Arc<NativeIdentity>,
    peers: BTreeMap<Hash, ExpectedPeer>,
    local: Hash,
    budget: Budget,
    policy: Policy,
    public_seed_route: bool,
}
impl Connector {
    pub fn new(
        genesis: Arc<Genesis>,
        identity: Arc<NativeIdentity>,
        peers: Vec<ExpectedPeer>,
        budget: Budget,
        policy: Policy,
    ) -> Result<Self, p2p::Error> {
        let descriptor = identity
            .descriptor()
            .map_err(|_| p2p::Error::InvalidProtocol)?;
        if descriptor.binding() != genesis.peer_binding()
            || peers.len() > 16
            || policy.profile != crate::proofs::protocol_profile_fingerprint()
            || policy.max_body_bytes == 0
            || policy.max_settlement_proof_bytes == 0
        {
            return Err(p2p::Error::InvalidProtocol);
        }
        let local = descriptor.fingerprint();
        let mut known = BTreeMap::new();
        for peer in peers {
            if !peer.independently_pinned()
                || peer.descriptor().binding() != genesis.peer_binding()
                || peer.fingerprint() == local
                || known.insert(peer.fingerprint(), peer).is_some()
            {
                return Err(p2p::Error::InvalidProtocol);
            }
        }
        Ok(Self {
            public_seed_route: genesis.id() == PUBLIC_TESTNET_GENESIS,
            genesis,
            identity,
            peers: known,
            local,
            budget,
            policy,
        })
    }
    /// One dial, with no credential retry or unpinned bootstrap discovery.
    pub fn connect(
        &self,
        endpoint: SocketAddr,
        peer: Hash,
        role: Role,
        cancel: Cancellation,
    ) -> Result<Peer<p2p::NativeTlsChannel>, p2p::Error> {
        let expected = self.peers.get(&peer).ok_or(p2p::Error::Unconfigured)?;
        if cancel.is_cancelled() {
            return Err(p2p::Error::Unavailable);
        }
        let started = Instant::now();
        let mut socket = TcpStream::connect_timeout(&endpoint, ADMISSION)
            .map_err(|_| p2p::Error::Unavailable)?;
        configure(&socket)?;
        let _route_charge = self
            .budget
            .reserve(crate::identity::DESCRIPTOR_BYTES + 4096)?;
        let mesh_seed = role == Role::Miner && self.public_seed_route;
        let mut route = [0; 36];
        route[..4].copy_from_slice(if mesh_seed {
            MESH_SEED_ROUTE
        } else if role == Role::Miner {
            MINER_ROUTE
        } else {
            PINNED_ROUTE
        });
        route[4..].copy_from_slice(&self.local);
        route_io(&mut socket, &mut route, true, started, &cancel)?;
        if role == Role::Miner {
            let mut descriptor = self
                .identity
                .descriptor()
                .map_err(|_| p2p::Error::InvalidProtocol)?
                .encode();
            route_io(&mut socket, &mut descriptor, true, started, &cancel)?;
        }
        let admission = AdmissionContext::new_started(
            expected.clone(),
            ConnectionRole::Initiator,
            cancel,
            started,
        );
        let mut peer = Peer::establish(
            socket,
            self.identity.clone(),
            &admission,
            role,
            self.budget.clone(),
            &self.genesis,
            self.policy,
        )?;
        if mesh_seed {
            let deadline =
                p2p::Deadline::from_started(started, ADMISSION, admission.cancellation().clone());
            peer.mesh_version = Some(negotiate_mesh(&mut peer, &deadline)?);
        }
        Ok(peer)
    }
    /// The listener owner must bound workers before calling this method. The
    /// acceptance instant is captured before routing and never refreshed.
    pub fn accept(
        &self,
        mut socket: TcpStream,
        started: Instant,
        role: Role,
        cancel: Cancellation,
    ) -> Result<Peer<p2p::NativeTlsChannel>, p2p::Error> {
        configure(&socket)?;
        let _route_charge = self
            .budget
            .reserve(crate::identity::DESCRIPTOR_BYTES + 4096)?;
        let mut route = [0; 36];
        route_io(&mut socket, &mut route, false, started, &cancel)?;
        let hint: Hash = route[4..].try_into().expect("fixed routing fingerprint");
        if hint == self.local {
            return Err(p2p::Error::InvalidProtocol);
        }
        let presented = if &route[..4] == MINER_ROUTE {
            let mut bytes = [0; crate::identity::DESCRIPTOR_BYTES];
            route_io(&mut socket, &mut bytes, false, started, &cancel)?;
            let descriptor = Descriptor::decode(&bytes, &self.genesis.peer_binding())
                .map_err(|_| p2p::Error::InvalidProtocol)?;
            if descriptor.fingerprint() != hint {
                return Err(p2p::Error::InvalidProtocol);
            }
            Some(descriptor)
        } else if &route[..4] == PINNED_ROUTE {
            None
        } else {
            return Err(p2p::Error::InvalidProtocol);
        };
        let expected = match self.peers.get(&hint) {
            Some(expected) => expected.clone(),
            None => p2p::ExpectedPeer::from_presented_descriptor(
                self.genesis.peer_binding(),
                presented.ok_or(p2p::Error::InvalidProtocol)?,
            )?,
        };
        let public_miner = !expected.independently_pinned();
        let admission =
            AdmissionContext::new_started(expected, ConnectionRole::Responder, cancel, started);
        let peer = Peer::establish(
            socket,
            self.identity.clone(),
            &admission,
            role,
            self.budget.clone(),
            &self.genesis,
            self.policy,
        )?;
        if public_miner && peer.role() != Role::Miner {
            return Err(p2p::Error::InvalidProtocol);
        }
        Ok(peer)
    }
}
fn negotiate_mesh(
    peer: &mut Peer<p2p::NativeTlsChannel>,
    deadline: &p2p::Deadline,
) -> Result<u16, p2p::Error> {
    let minimum = MIN_MESH_VERSION.to_le_bytes();
    let maximum = MAX_MESH_VERSION.to_le_bytes();
    let offer = [
        MESH_VERSION_MESSAGE,
        minimum[0],
        minimum[1],
        maximum[0],
        maximum[1],
    ];
    peer.send_application_before(1, &offer, deadline)?;
    let (request, reply, _reservation) = peer.receive_application_before(deadline, offer.len())?;
    let [MESH_VERSION_MESSAGE, min_lo, min_hi, max_lo, max_hi] = reply.as_slice() else {
        return Err(p2p::Error::InvalidProtocol);
    };
    let minimum = u16::from_le_bytes([*min_lo, *min_hi]);
    let maximum = u16::from_le_bytes([*max_lo, *max_hi]);
    let selected = maximum.min(MAX_MESH_VERSION);
    if request != 1 || minimum == 0 || selected < minimum.max(MIN_MESH_VERSION) {
        return Err(p2p::Error::InvalidProtocol);
    }
    Ok(selected)
}

#[cfg(any(feature = "eng2-runtime", test))]
#[derive(Debug, PartialEq, Eq)]
pub enum MeshPolicyError {
    Transport(p2p::Error),
    UnsupportedRevision(u64),
    InvalidPolicy,
}

#[cfg(any(feature = "eng2-runtime", test))]
impl From<p2p::Error> for MeshPolicyError {
    fn from(error: p2p::Error) -> Self {
        Self::Transport(error)
    }
}

#[cfg(any(feature = "eng2-runtime", test))]
impl Connector {
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn mesh_policy_roster_matches(&self, active_roster: Hash) -> bool {
        self.genesis.id() != PUBLIC_TESTNET_GENESIS
            || self
                .genesis
                .initial_governance()
                .active_roster()
                .digest(self.genesis.config().network)
                == active_roster
    }

    /// Complete the signed policy exchange before a mesh round can confer readiness.
    pub(crate) fn exchange_mesh_policy(
        &self,
        peer: &mut Peer<p2p::NativeTlsChannel>,
        initiator: bool,
    ) -> Result<(), MeshPolicyError> {
        const MESH_POLICY_STATUS: u8 = 0x65;
        const MESH_POLICY_PACKET: u8 = 0x66;
        let Some(version) = peer.mesh_version else {
            return Ok(());
        };
        let deadline = p2p::Deadline::new(Duration::from_secs(30));
        let mut status = [0; 11];
        status[..3].copy_from_slice(&[MESH_POLICY_STATUS, 1, 0]);
        status[3..].copy_from_slice(&peer.mesh_policy_revision.to_le_bytes());
        if initiator {
            peer.send_application_before(1, &status, &deadline)?;
        }
        let (request, reply, _reservation) =
            peer.receive_application_before(&deadline, status.len())?;
        let Ok([MESH_POLICY_STATUS, 1, 0, revision @ ..]) = <[u8; 11]>::try_from(reply.as_slice())
        else {
            return Err(p2p::Error::InvalidProtocol.into());
        };
        if request != 1 {
            return Err(p2p::Error::InvalidProtocol.into());
        }
        if !initiator {
            peer.send_application_before(1, &status, &deadline)?;
        }
        let revision = u64::from_le_bytes(revision);
        let expected = if self.genesis.id() == PUBLIC_TESTNET_GENESIS {
            mesh_policy::PUBLIC_TESTNET_REVISION
        } else {
            0
        };
        if revision != expected {
            return Err(MeshPolicyError::UnsupportedRevision(revision));
        }
        if revision == peer.mesh_policy_revision {
            return Ok(());
        }
        let (request, reply, _reservation) =
            peer.receive_application_before(&deadline, 1 + mesh_policy::MAX_PACKET_BYTES)?;
        let Some((&MESH_POLICY_PACKET, bytes)) = reply.split_first() else {
            return Err(p2p::Error::InvalidProtocol.into());
        };
        if request != 1 {
            return Err(p2p::Error::InvalidProtocol.into());
        }
        let policy = mesh_policy::VerifiedPolicy::decode(&self.genesis, bytes, revision)
            .map_err(|_| MeshPolicyError::InvalidPolicy)?;
        if policy.digest() != mesh_policy::PUBLIC_TESTNET_POLICY
            || policy.effective_height() != 0
            || policy.minimum_protocol() > version
            || usize::from(policy.outbound()) < self.peers.len()
        {
            return Err(MeshPolicyError::InvalidPolicy);
        }
        peer.mesh_policy_revision = policy.sequence();
        Ok(())
    }
}

impl Peer<p2p::NativeTlsChannel> {
    /// Notify a mesh v2 peer that this round carries no staged renewal.
    /// A true result tells the resident to reconnect before the next round.
    pub fn finish_mesh_round(&mut self, initiator: bool) -> Result<bool, p2p::Error> {
        if self.mesh_version != Some(2) {
            return Ok(false);
        }
        let deadline = p2p::Deadline::new(Duration::from_secs(30));
        let no_renewal = [MESH_RENEWAL_MESSAGE, 0];
        if initiator {
            self.send_application_before(0, &no_renewal, &deadline)?;
            let (request, reply, _reservation) = self.receive_application_before(&deadline, 3)?;
            return match (request, reply.as_slice()) {
                (0, [MESH_RENEWAL_MESSAGE, 0, close @ (0 | 1)]) => Ok(*close == 1),
                _ => Err(p2p::Error::InvalidProtocol),
            };
        }
        let (request, offer, _reservation) = self.receive_application_before(&deadline, 2)?;
        if request != 0 || offer.as_slice() != no_renewal {
            return Err(p2p::Error::InvalidProtocol);
        }
        let close = !self.ready_for_cycle();
        self.send_application_before(0, &[MESH_RENEWAL_MESSAGE, 0, u8::from(close)], &deadline)?;
        Ok(close)
    }
}

fn configure(socket: &TcpStream) -> Result<(), p2p::Error> {
    socket
        .set_read_timeout(Some(POLL))
        .and_then(|_| socket.set_write_timeout(Some(POLL)))
        .map_err(|_| p2p::Error::Unavailable)
}
fn route_io(
    socket: &mut TcpStream,
    bytes: &mut [u8],
    write: bool,
    started: Instant,
    cancel: &Cancellation,
) -> Result<(), p2p::Error> {
    let mut offset = 0;
    while offset < bytes.len() {
        if cancel.is_cancelled() || started.elapsed() >= ADMISSION {
            return Err(p2p::Error::Unavailable);
        }
        let result = if write {
            socket.write(&bytes[offset..])
        } else {
            socket.read(&mut bytes[offset..])
        };
        match result {
            Ok(0) => return Err(p2p::Error::Unavailable),
            Ok(count) => offset += count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return Err(p2p::Error::Unavailable),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{eng2::genesis::FeeMode, identity::PeerPin};
    use std::{
        net::{Ipv4Addr, TcpListener},
        sync::atomic::{AtomicU64, Ordering},
    };
    fn genesis() -> Arc<Genesis> {
        let state = crate::eng2::snapshot::tests::bootstrap();
        Arc::new(
            Genesis::seal(
                state.chain.config.clone(),
                state.governance.clone(),
                FeeMode::LegacyMiner,
            )
            .unwrap(),
        )
    }
    fn public_economics_genesis() -> Arc<Genesis> {
        use crate::eng2_governance::{GovernanceState, IssuanceFeeParameters};
        use siworld_core::v1_economics::{EconomicsRule, FundAllocation};

        let state = crate::eng2::snapshot::tests::bootstrap();
        let network = state.chain.config.network;
        let key = |seed| {
            *libcrux_ml_dsa::ml_dsa_65::generate_key_pair([seed; 32])
                .verification_key
                .as_ref()
        };
        let fees = state.governance.active_fee_destination().clone();
        let fund = (0..2)
            .map(|slot| {
                state
                    .governance
                    .active_fund_destination(slot)
                    .unwrap()
                    .clone()
            })
            .collect();
        let mut config = crate::state::Config::asert_development(network, 1, [255; 32], 1)
            .unwrap()
            .with_siworld_randomx()
            .unwrap();
        config.issuance = Some(crate::issuance::IssuanceConfig {
            fee_owner: native::codec::encode_digest(&fees.owner()),
            max_metadata_bytes: 1,
            max_per_block: 1,
        });
        let funds =
            FundAllocation::new_bps_with_rule(vec![5_000, 5_000], 1, EconomicsRule::PublicRandomX)
                .unwrap();
        let config = config
            .with_fund_wallets(funds, vec![key(6), key(7)])
            .unwrap();
        let governance = GovernanceState::new_with_issuance_fee(
            network,
            key(1),
            key(2),
            [3, 4, 5].map(key),
            fees,
            fund,
            IssuanceFeeParameters::FIXED,
        )
        .unwrap();
        Arc::new(
            Genesis::seal_with_rule(
                config,
                governance,
                FeeMode::LegacyMiner,
                crate::wire::SlotRule::PublicGenesis,
            )
            .unwrap(),
        )
    }

    fn identity(g: &Genesis) -> Arc<NativeIdentity> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "eng2-connector-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let result =
            NativeIdentity::initialize(&path.canonicalize().unwrap(), g.peer_binding()).unwrap();
        std::fs::remove_dir_all(path).unwrap();
        Arc::new(result)
    }
    fn expected(identity: &NativeIdentity, g: &Genesis) -> ExpectedPeer {
        let descriptor = identity.descriptor().unwrap();
        let pin = PeerPin::from_trusted_descriptor(&descriptor, &g.peer_binding()).unwrap();
        ExpectedPeer::from_pinned_descriptor(g.peer_binding(), descriptor, pin).unwrap()
    }
    fn policy() -> Policy {
        Policy {
            profile: crate::proofs::protocol_profile_fingerprint(),
            max_body_bytes: 4 * 1024 * 1024,
            slot_rule: crate::wire::SlotRule::Legacy,
            max_settlement_proof_bytes: 4096,
        }
    }
    fn exchange(role: Role, registered: bool) -> (Result<(), p2p::Error>, Result<(), p2p::Error>) {
        let g = genesis();
        let a = identity(&g);
        let b = identity(&g);
        let target = expected(&b, &g);
        let fingerprint = target.fingerprint();
        let server_peers = if registered {
            vec![expected(&a, &g)]
        } else {
            vec![]
        };
        let client =
            Connector::new(g.clone(), a, vec![target], Budget::default(), policy()).unwrap();
        let server =
            Connector::new(g.clone(), b, server_peers, Budget::default(), policy()).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut peer = server.accept(
                socket,
                Instant::now(),
                Role::Validator,
                Cancellation::default(),
            )?;
            let (request, message) = peer.receive_request()?;
            if request != 1
                || message
                    != (super::super::transport::Request::Tip {
                        height: 0,
                        id: g.id(),
                    })
            {
                return Err(p2p::Error::InvalidProtocol);
            }
            Ok(())
        });
        let result = client
            .connect(endpoint, fingerprint, role, Cancellation::default())
            .and_then(|mut peer| peer.advertise_tip(1, 0, client.genesis.id()));
        (result, thread.join().unwrap())
    }
    #[test]
    fn ordinary_miner_joins_without_a_manual_peer_pin_and_completes_hybrid_auth() {
        let (a, b) = exchange(Role::Miner, false);
        a.unwrap();
        b.unwrap();
    }
    #[test]
    fn independently_pinned_service_uses_the_existing_pinned_route() {
        let (a, b) = exchange(Role::Validator, true);
        a.unwrap();
        b.unwrap();
    }
    #[test]
    fn unknown_validator_cannot_use_open_miner_ingress() {
        let (a, b) = exchange(Role::Validator, false);
        assert!(a.is_err());
        assert!(matches!(b, Err(p2p::Error::InvalidProtocol)));
    }
    fn public_seed_exchange(
        response: [u8; 5],
        mesh_version: Option<u16>,
        policy_revision: u64,
        renewal_reply: [u8; 3],
    ) -> Result<bool, MeshPolicyError> {
        use crate::eng2::{
            checkpoint_exchange,
            transport::{Request, lanes::CAPABILITY_HEIGHT},
        };

        let g = public_economics_genesis();
        let tip = (1, [9; 32]);
        let miner = identity(&g);
        let service = identity(&g);
        let remote = expected(&service, &g);
        let target = remote.fingerprint();
        let expected_miner = expected(&miner, &g);
        let mut client =
            Connector::new(g.clone(), miner, vec![remote], Budget::default(), policy()).unwrap();
        assert!(!client.public_seed_route);
        client.public_seed_route = true;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let started = Instant::now();
            configure(&socket).unwrap();
            let cancelled = Cancellation::default();
            let mut route = [0; 36];
            route_io(&mut socket, &mut route, false, started, &cancelled).unwrap();
            assert_eq!(&route[..4], b"SWM1");
            assert_eq!(&route[4..], &expected_miner.fingerprint());
            let mut encoded = [0; crate::identity::DESCRIPTOR_BYTES];
            route_io(&mut socket, &mut encoded, false, started, &cancelled).unwrap();
            let presented = Descriptor::decode(&encoded, &g.peer_binding()).unwrap();
            assert_eq!(presented.fingerprint(), expected_miner.fingerprint());
            let admission = AdmissionContext::new_started(
                expected_miner,
                ConnectionRole::Responder,
                cancelled,
                started,
            );
            let mut peer = Peer::establish(
                socket,
                service,
                &admission,
                Role::Bootstrap,
                Budget::default(),
                &g,
                policy(),
            )
            .unwrap();
            let deadline = p2p::Deadline::new(Duration::from_secs(3));
            let (request, payload, _reservation) =
                peer.receive_application_before(&deadline, 5).unwrap();
            assert_eq!(request, 1);
            assert_eq!(payload, [0x67, 1, 0, 2, 0]);
            peer.send_application_before(request, &response, &deadline)
                .unwrap();
            if mesh_version.is_some() {
                assert_eq!(
                    peer.receive_request().unwrap(),
                    (
                        1,
                        Request::Header {
                            height: CAPABILITY_HEIGHT
                        }
                    )
                );
                peer.send_lane_capabilities(1).unwrap();
                assert_eq!(peer.receive_request().unwrap(), (2, Request::GetTip));
                peer.advertise_tip(2, tip.0, tip.1).unwrap();
                assert!(
                    checkpoint_exchange::respond(&mut peer, &[], g.peer_binding().network)
                        .unwrap()
                        .is_empty()
                );
                let (request, payload, _reservation) =
                    peer.receive_application_before(&deadline, 11).unwrap();
                assert_eq!(request, 1);
                assert_eq!(payload, [0x65, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                let status = [[0x65, 1, 0].as_slice(), &policy_revision.to_le_bytes()].concat();
                peer.send_application_before(1, &status, &deadline).unwrap();
                if mesh_version == Some(2) && policy_revision == 0 {
                    let (request, payload, _reservation) =
                        peer.receive_application_before(&deadline, 2).unwrap();
                    assert_eq!(request, 0);
                    assert_eq!(payload, [0x68, 0]);
                    peer.send_application_before(0, &renewal_reply, &deadline)
                        .unwrap();
                }
            }
        });
        let result = client
            .connect(endpoint, target, Role::Miner, Cancellation::default())
            .map_err(MeshPolicyError::from)
            .and_then(|mut peer| {
                assert_eq!(peer.role(), Role::Bootstrap);
                assert_eq!(peer.mesh_version, mesh_version);
                assert!(peer.probe_lanes(1)?);
                assert_eq!(peer.fetch_tip(2)?, tip);
                assert!(
                    checkpoint_exchange::initiate(
                        &mut peer,
                        &[],
                        client.genesis.peer_binding().network
                    )?
                    .is_empty()
                );
                client.exchange_mesh_policy(&mut peer, true)?;
                Ok(peer.finish_mesh_round(true)?)
            });
        worker.join().unwrap();
        result
    }

    #[test]
    fn public_economics_miner_probes_lanes_and_tip_over_the_pinned_seed_route() {
        assert!(!public_seed_exchange([0x67, 1, 0, 2, 0], Some(2), 0, [0x68, 0, 0]).unwrap());
        assert!(public_seed_exchange([0x67, 2, 0, 2, 0], Some(2), 0, [0x68, 0, 1]).unwrap());
        assert!(!public_seed_exchange([0x67, 1, 0, 1, 0], Some(1), 0, [0; 3]).unwrap());
    }

    #[test]
    fn public_economics_miner_rejects_seed_without_a_valid_common_version() {
        for response in [[0x67, 3, 0, 3, 0], [0x67, 0, 0, 2, 0], [0x67, 2, 0, 1, 0]] {
            assert_eq!(
                public_seed_exchange(response, None, 0, [0; 3]),
                Err(MeshPolicyError::Transport(p2p::Error::InvalidProtocol))
            );
        }
    }

    #[test]
    fn public_economics_miner_fails_closed_for_an_unknown_policy_revision() {
        assert_eq!(
            public_seed_exchange([0x67, 1, 0, 2, 0], Some(2), 7, [0; 3]),
            Err(MeshPolicyError::UnsupportedRevision(7))
        );
    }

    #[test]
    fn public_economics_miner_rejects_unsolicited_renewal_acceptance() {
        assert_eq!(
            public_seed_exchange([0x67, 1, 0, 2, 0], Some(2), 0, [0x68, 1, 0]),
            Err(MeshPolicyError::Transport(p2p::Error::InvalidProtocol))
        );
    }

    #[test]
    fn cancelled_dial_and_unknown_target_do_not_create_a_socket() {
        let g = genesis();
        let a = identity(&g);
        let b = identity(&g);
        let target = expected(&b, &g);
        let fingerprint = target.fingerprint();
        let connector = Connector::new(g, a, vec![target], Budget::default(), policy()).unwrap();
        let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let cancel = Cancellation::default();
        cancel.cancel();
        assert!(matches!(
            connector.connect(endpoint, fingerprint, Role::Miner, cancel),
            Err(p2p::Error::Unavailable)
        ));
        assert!(matches!(
            connector.connect(endpoint, [0; 32], Role::Miner, Cancellation::default()),
            Err(p2p::Error::Unconfigured)
        ));
    }
}
