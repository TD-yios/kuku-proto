//! Forward-compatible P2P Trickle-ICE metadata, anti-truncation candidate ordering,
//! bilateral `KRP-UDP` state synchronization, and cryptographic in-session path migration
//! wire frames (`docs/08-KUKU-REMOTE-ARCHITECTURE.md`).
//!
//! All structures in this module are pure data contracts with zero socket or async-runtime
//! dependencies:
//! - Signaling metadata (`P2pIceEnvelopeV2`) serializes into `KrpExtBag` under key `"p2p_ice_v2"`
//!   within a strict `<= 1,200` byte budget (well below `MAX_DIRECTORY_EXT_BYTES = 4,096` and
//!   `MAX_EXT_DEPTH = 6`) and never touches server-reserved keys.
//! - Binary path-verification and cutover frames (`PathChallengeFrame`, `PathResponseFrame`,
//!   `PathCommitFrame`, `UdpStateSyncFrame`) ride inside standard `OP_EXT_ENVELOPE (0x70)`
//!   `KrpBinaryExtPacket` envelopes protected by `0x7F` / `b"KU"` Full AEAD and transcript-bound
//!   HMAC-SHA256 authenticators.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ext::KrpExtBag;
use crate::wire::{EXT_ENVELOPE_HEADER_LEN, KrpBinaryExtPacket, MAX_EXT_ENVELOPE_PAYLOAD};

/// Capability bit in `Hello.hello_flags`: peer supports negotiated Direct TCP `__media` second
/// connection on the direct KRP port so bulk control/port-mapping never head-of-line blocks video.
pub const KRP_HELLO_FLAG_DIRECT_MULTI_LANE: u32 = 1 << 5;

/// Capability bit in `Hello.hello_flags`: peer supports E2EE in-band Trickle-ICE candidate
/// exchange (`"krp.p2p.ice.v2"`) and zero-disconnect `PATH_CHALLENGE` / `PATH_RESPONSE` /
/// `PATH_COMMIT` transport-leg migration underneath a persistent logical session.
pub const KRP_HELLO_FLAG_INBAND_PATH_MIGRATION: u32 = 1 << 6;

/// Capability bit in `Hello.hello_flags`: peer supports bilateral `UDP_STATE_SYNC` coordination
/// and 4-packet full-MTU burst capacity validation before activating `KRP-UDP` media offload.
pub const KRP_HELLO_FLAG_COORDINATED_UDP_SYNC: u32 = 1 << 7;

/// Extension map key inside `PunchHoleRequest` / `PunchHoleOffer` / `PunchHoleReady` `KrpExtBag`.
pub const EXT_KEY_P2P_ICE_V2: &str = "p2p_ice_v2";

/// Extension schema for out-of-band / signaling-plane Trickle-ICE candidate batches.
pub const EXT_SCHEMA_P2P_TRICKLE_V1: &str = "krp.p2p.trickle.v1";

/// Extension schema for in-band E2EE (`0x7F`) Trickle-ICE & simultaneous punch window coordination.
pub const EXT_SCHEMA_P2P_ICE_V2: &str = "krp.p2p.ice.v2";

/// Extension schema for JSON-RPC control-plane bilateral UDP state notifications.
pub const EXT_SCHEMA_P2P_UDP_SYNC_V1: &str = "krp.p2p.udp_sync.v1";

/// Hard upper bound (`1,200` bytes) for serialized `"p2p_ice_v2"` inside `KrpExtBag`, leaving
/// generous headroom inside the `4,096`-byte directory extension budget.
pub const MAX_P2P_ICE_ENVELOPE_V2_BYTES: usize = 1200;

/// Maximum structured candidate entries retained inside a single `P2pIceEnvelopeV2`.
pub const MAX_P2P_ICE_V2_CANDIDATES: usize = 16;

/// Binary extension ID (`OP_EXT_ENVELOPE = 0x70`) for transcript-bound `PathChallengeFrame`.
pub const EXT_ID_PATH_CHALLENGE_V1: u16 = 0x0201;

/// Binary extension ID (`OP_EXT_ENVELOPE = 0x70`) for transcript-bound `PathResponseFrame`.
pub const EXT_ID_PATH_RESPONSE_V1: u16 = 0x0202;

/// Binary extension ID (`OP_EXT_ENVELOPE = 0x70`) for atomic make-before-break `PathCommitFrame`.
pub const EXT_ID_PATH_COMMIT_V1: u16 = 0x0203;

/// Binary extension ID (`OP_EXT_ENVELOPE = 0x70`) for bilateral `UdpStateSyncFrame`.
pub const EXT_ID_UDP_STATE_SYNC_V1: u16 = 0x0204;

/// Default full-MTU target wire length (`1,008` bytes, matching `UDP_PROBE_WIRE_LEN`) used during
/// 4-packet capacity burst verification on candidate P2P legs.
pub const PATH_CHALLENGE_FULL_MTU_WIRE_LEN: usize = 1008;

const PATH_CHALLENGE_FIXED_LEN: usize = 67;
const PATH_RESPONSE_FIXED_LEN: usize = 66;
const PATH_COMMIT_HEADER_LEN: usize = 65;
const UDP_STATE_SYNC_FIXED_LEN: usize = 16;
const MAX_PATH_CHALLENGE_PAD_LEN: usize = 1400;

/// Compact wire classification of the local interface / route class backing a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum P2pRouteClassWire {
    #[serde(rename = "lan")]
    #[default]
    PhysicalLan,
    #[serde(rename = "ovl")]
    SdWanOverlay,
    #[serde(rename = "wan")]
    PhysicalWan,
    #[serde(rename = "tun")]
    ForwardProxyTun,
    #[serde(rename = "mir")]
    ProxyMirage,
    #[serde(rename = "brg")]
    LocalVirtualBridge,
}

impl P2pRouteClassWire {
    /// Returns `true` if this candidate is eligible for outbound direct P2P / LAN dialing.
    #[inline]
    pub fn is_dialable_p2p(self) -> bool {
        !matches!(
            self,
            Self::ForwardProxyTun | Self::ProxyMirage | Self::LocalVirtualBridge
        )
    }
}

/// Transport protocol of an advertised P2P candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum P2pCandidateProtocolWire {
    #[serde(rename = "u")]
    #[default]
    Udp,
    #[serde(rename = "t")]
    Tcp,
}

/// Discovery origin of an advertised P2P candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum P2pCandidateOriginWire {
    #[serde(rename = "host")]
    #[default]
    HostInterface,
    #[serde(rename = "srflx")]
    StunSrflx,
    #[serde(rename = "pmap")]
    PortMapped,
    #[serde(rename = "stride")]
    StridePredicted,
    #[serde(rename = "prflx")]
    PeerReflexive,
}

/// Compact per-candidate metadata entry inside [`P2pIceEnvelopeV2`] and [`TrickleCandidateMsgV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pCandidateMetaV2 {
    /// Normalized endpoint string (`"ip:port"`, `"[ipv6]:port"`, or `"udp://ip:port"`).
    #[serde(rename = "a")]
    pub addr: String,
    /// Transport protocol (`"u"` = UDP, `"t"` = TCP).
    #[serde(rename = "p", default)]
    pub proto: P2pCandidateProtocolWire,
    /// Route / interface topology class (`"lan"`, `"ovl"`, `"wan"`, `"mir"`, `"brg"`).
    #[serde(rename = "r", default)]
    pub route: P2pRouteClassWire,
    /// Discovery source (`"host"`, `"srflx"`, `"pmap"`, `"stride"`, `"prflx"`).
    #[serde(rename = "o", default)]
    pub origin: P2pCandidateOriginWire,
    /// Real subnet prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
    #[serde(rename = "l", default)]
    pub prefix_len: u8,
    /// Higher value = higher selection priority during anti-truncation candidate export.
    #[serde(rename = "w", default)]
    pub priority: u16,
    /// Optional salted 32-bit LAN gateway fingerprint for accurate same-LAN detection even when
    /// one side's signaling WebSocket traverses a split-tunnel proxy.
    #[serde(rename = "g", default, skip_serializing_if = "Option::is_none")]
    pub gw_hash32: Option<u32>,
}

impl P2pCandidateMetaV2 {
    /// Formats the candidate into the legacy string representation expected by older peers and
    /// standalone relay address sanitizers (`"udp://ip:port"` for UDP, `"ip:port"` for TCP).
    pub fn to_legacy_addr_string(&self) -> Option<String> {
        let trimmed = self.addr.trim();
        if trimmed.is_empty() {
            return None;
        }
        let bare = trimmed
            .strip_prefix("udp://")
            .or_else(|| trimmed.strip_prefix("tcp://"))
            .unwrap_or(trimmed);
        if bare.is_empty() || bare.ends_with(":0") {
            return None;
        }
        // Guard against bogus bare TCP candidates fabricated from UDP-only STUN reflexive ports:
        // a public WAN TCP candidate is only valid when backed by an actual port mapping (`pmap`)
        // or a directly bound public/IPv6 host interface (`host`).
        if self.proto == P2pCandidateProtocolWire::Tcp
            && self.route == P2pRouteClassWire::PhysicalWan
            && matches!(
                self.origin,
                P2pCandidateOriginWire::StunSrflx
                    | P2pCandidateOriginWire::StridePredicted
                    | P2pCandidateOriginWire::PeerReflexive
            )
        {
            return None;
        }
        match self.proto {
            P2pCandidateProtocolWire::Udp => Some(format!("udp://{bare}")),
            P2pCandidateProtocolWire::Tcp => Some(bare.to_owned()),
        }
    }

    /// Computes the anti-truncation cross-network scarcity tier (smaller rank = emitted earlier so
    /// `.take(16)` on older cloud/relay signaling never truncates scarce WAN STUN ports).
    pub fn anti_truncation_tier(&self) -> u8 {
        match (self.route, self.origin, self.proto) {
            (P2pRouteClassWire::ProxyMirage, _, _) => 250,
            (P2pRouteClassWire::LocalVirtualBridge, _, _) => 240,
            // Tier 0: Verified STUN public UDP (`srflx` / `prflx`) + stride-predicted ports
            (
                P2pRouteClassWire::PhysicalWan,
                P2pCandidateOriginWire::StunSrflx
                | P2pCandidateOriginWire::PeerReflexive
                | P2pCandidateOriginWire::StridePredicted,
                P2pCandidateProtocolWire::Udp,
            ) => 0,
            // Tier 1: UPnP / PCP / NAT-PMP mapped public UDP & TCP ports
            (P2pRouteClassWire::PhysicalWan, P2pCandidateOriginWire::PortMapped, _) => 1,
            // Tier 2: Stable global IPv6 / public host-interface UDP & TCP
            (P2pRouteClassWire::PhysicalWan, P2pCandidateOriginWire::HostInterface, _) => 2,
            // Tier 3: SD-WAN overlay mesh interfaces (Tailscale / EasyTier / WireGuard / Radmin)
            (P2pRouteClassWire::SdWanOverlay, _, _) => 3,
            // Tier 4: Physical LAN interfaces
            (P2pRouteClassWire::PhysicalLan, _, _) => 4,
            _ => 5,
        }
    }
}

/// Compact NAT & active-tunnel summary carried inside [`P2pIceEnvelopeV2`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct P2pNatSummaryV2 {
    /// Wire NAT behavior classification (`"open"`, `"cone"`, `"sym_inc"`, `"sym_dec"`,
    /// `"sym_hard"`, `"blocked"`, `"unknown"`).
    #[serde(rename = "k", default)]
    pub nat_kind: String,
    /// Observed port allocation stride for `SymmetricEasyInc` / `SymmetricEasyDec` NATs.
    #[serde(rename = "s", default, skip_serializing_if = "Option::is_none")]
    pub stride: Option<i16>,
    /// Optional hairpin capability hint (`"yes"`, `"no"`, `"unknown"`).
    #[serde(rename = "h", default, skip_serializing_if = "Option::is_none")]
    pub hairpin: Option<String>,
    /// `true` when a forward-proxy TUN (`Clash` / `Surge` / `sing-box` / `v2rayNG`) is active.
    #[serde(rename = "t", default, skip_serializing_if = "is_false")]
    pub has_proxy_tun: bool,
    /// `true` when at least one SD-WAN overlay interface (`Tailscale` / `EasyTier` / `Radmin`) is active.
    #[serde(rename = "v", default, skip_serializing_if = "is_false")]
    pub has_sdwan_overlay: bool,
}

#[inline]
fn is_false(v: &bool) -> bool {
    !*v
}

fn default_ice_v2_version() -> u8 {
    2
}

/// Structured P2P ICE v2 signaling extension carried in `ext["p2p_ice_v2"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pIceEnvelopeV2 {
    /// Schema revision (`2`).
    #[serde(rename = "v", default = "default_ice_v2_version")]
    pub v: u8,
    /// Sender's monotonic `NetworkEnvManager` snapshot epoch.
    #[serde(rename = "e", default)]
    pub epoch: u64,
    /// Per-attempt 64-bit hole-punch echo correlation token.
    #[serde(rename = "pt", default, skip_serializing_if = "Option::is_none")]
    pub punch_token: Option<u64>,
    /// Primary physical-LAN salted gateway hash for proxy-immune same-LAN matching.
    #[serde(rename = "gw", default, skip_serializing_if = "Option::is_none")]
    pub lan_gw_hash32: Option<u32>,
    /// NAT & active-tunnel summary.
    #[serde(rename = "n", default)]
    pub nat: P2pNatSummaryV2,
    /// Structured candidates ordered by cross-network scarcity.
    #[serde(rename = "c", default)]
    pub cands: Vec<P2pCandidateMetaV2>,
}

impl Default for P2pIceEnvelopeV2 {
    fn default() -> Self {
        Self {
            v: 2,
            epoch: 0,
            punch_token: None,
            lan_gw_hash32: None,
            nat: P2pNatSummaryV2::default(),
            cands: Vec::new(),
        }
    }
}

impl P2pIceEnvelopeV2 {
    /// Returns a copy of `self` with candidates sorted by anti-truncation scarcity tier (and
    /// descending priority within each tier), deduplicated, and trimmed so the serialized JSON
    /// payload fits strictly within [`MAX_P2P_ICE_ENVELOPE_V2_BYTES`] (`1,200` bytes).
    pub fn normalized_within_budget(&self) -> Self {
        let mut sorted = self.cands.clone();
        sorted.sort_by(|a, b| {
            a.anti_truncation_tier()
                .cmp(&b.anti_truncation_tier())
                .then_with(|| b.priority.cmp(&a.priority))
        });
        let mut deduped = Vec::with_capacity(sorted.len().min(MAX_P2P_ICE_V2_CANDIDATES));
        for cand in sorted {
            if !cand.route.is_dialable_p2p() {
                continue;
            }
            if deduped.iter().any(|existing: &P2pCandidateMetaV2| {
                existing.proto == cand.proto && existing.addr == cand.addr
            }) {
                continue;
            }
            deduped.push(cand);
            if deduped.len() >= MAX_P2P_ICE_V2_CANDIDATES {
                break;
            }
        }

        let mut out = Self {
            v: 2,
            epoch: self.epoch,
            punch_token: self.punch_token,
            lan_gw_hash32: self.lan_gw_hash32,
            nat: self.nat.clone(),
            cands: deduped,
        };
        while !out.cands.is_empty() {
            match serde_json::to_vec(&out) {
                Ok(bytes) if bytes.len() <= MAX_P2P_ICE_ENVELOPE_V2_BYTES => break,
                _ => {
                    out.cands.pop();
                }
            }
        }
        out
    }

    /// Encodes this envelope into `bag["p2p_ice_v2"]`, enforcing the `<= 1,200`-byte ceiling and
    /// `KrpExtBag` depth/key security invariants.
    pub fn encode_into_ext_bag(&self, bag: &mut KrpExtBag) -> Result<usize, String> {
        let compact = self.normalized_within_budget();
        let raw = serde_json::to_vec(&compact)
            .map_err(|e| format!("serialize p2p_ice_v2 failed: {e}"))?;
        if raw.len() > MAX_P2P_ICE_ENVELOPE_V2_BYTES {
            return Err(format!(
                "p2p_ice_v2 payload ({} B) exceeds {} B ceiling",
                raw.len(),
                MAX_P2P_ICE_ENVELOPE_V2_BYTES
            ));
        }
        let val: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|e| format!("reparse p2p_ice_v2 value failed: {e}"))?;
        bag.insert_checked(EXT_KEY_P2P_ICE_V2, val)?;
        Ok(raw.len())
    }

    /// Extracts and validates a [`P2pIceEnvelopeV2`] from `bag["p2p_ice_v2"]`, returning `None`
    /// when absent or written by an incompatible schema version.
    pub fn decode_from_ext_bag(bag: &KrpExtBag) -> Option<Self> {
        let val = bag.get(EXT_KEY_P2P_ICE_V2)?;
        let parsed: Self = serde_json::from_value(val.clone()).ok()?;
        if parsed.v != 2 {
            return None;
        }
        Some(parsed)
    }

    /// Exports legacy `controller_addrs` / `host_addrs` ordered by cross-network scarcity so
    /// cloud `.take(16)` or self-hosted relay `.truncate(20)` never drops public STUN UDP ports
    /// behind dozens of virtual/LAN adapters.
    pub fn prioritized_legacy_addrs(&self, max_items: usize) -> Vec<String> {
        if max_items == 0 {
            return Vec::new();
        }
        let mut sorted = self.cands.clone();
        sorted.sort_by(|a, b| {
            a.anti_truncation_tier()
                .cmp(&b.anti_truncation_tier())
                .then_with(|| b.priority.cmp(&a.priority))
        });

        let mut out = Vec::with_capacity(sorted.len().min(max_items));
        for cand in sorted {
            if !cand.route.is_dialable_p2p() {
                continue;
            }
            if let Some(s) = cand.to_legacy_addr_string()
                && !out.contains(&s)
            {
                out.push(s);
                if out.len() >= max_items {
                    break;
                }
            }
        }
        out
    }

    /// Returns `true` if `other` shares a verified non-zero physical LAN gateway fingerprint or an
    /// overlapping physical-LAN CIDR subnet, independent of whether signaling traversed a proxy.
    pub fn indicates_same_physical_lan(&self, other: &Self) -> bool {
        if let (Some(g1), Some(g2)) = (self.lan_gw_hash32, other.lan_gw_hash32)
            && g1 != 0
            && g1 == g2
        {
            return true;
        }
        for a in &self.cands {
            if a.route != P2pRouteClassWire::PhysicalLan {
                continue;
            }
            let Some((ip_a, pfx_a)) = parse_candidate_ip_and_prefix(&a.addr, a.prefix_len) else {
                continue;
            };
            for b in &other.cands {
                if b.route != P2pRouteClassWire::PhysicalLan {
                    continue;
                }
                if let (Some(ga), Some(gb)) = (a.gw_hash32, b.gw_hash32)
                    && ga != 0
                    && ga == gb
                {
                    return true;
                }
                let Some((ip_b, pfx_b)) = parse_candidate_ip_and_prefix(&b.addr, b.prefix_len)
                else {
                    continue;
                };
                let common_prefix = pfx_a.min(pfx_b);
                if common_prefix >= 8 && ip_in_same_cidr(ip_a, ip_b, common_prefix) {
                    return true;
                }
            }
        }
        false
    }
}

/// Incremental Trickle-ICE candidate message carried over `KrpExtension` (`"krp.p2p.trickle.v1"`
/// on signaling or `"krp.p2p.ice.v2"` over an established `0x7F` E2EE control channel).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrickleCandidateMsgV1 {
    pub session_id: String,
    pub seq: u32,
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub punch_token: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub birthday_window_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat: Option<P2pNatSummaryV2>,
    #[serde(default)]
    pub cands: Vec<P2pCandidateMetaV2>,
    #[serde(default)]
    pub end_of_candidates: bool,
}

/// Computes a 32-byte RFC 2104 HMAC-SHA256 tag binding an in-session path migration frame to the
/// active E2EE session `transcript_id`, preventing off-path address spoofing or cross-session replay.
pub fn compute_path_migration_mac(
    transcript_id: &[u8; 32],
    domain_label: &[u8],
    leg_id: u64,
    epoch: u64,
    nonce_or_seq: &[u8],
) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..32 {
        ipad[i] ^= transcript_id[i];
        opad[i] ^= transcript_id[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(b"krp-path-mig-v1:");
    inner.update(domain_label);
    inner.update(b":");
    inner.update(leg_id.to_le_bytes());
    inner.update(epoch.to_le_bytes());
    inner.update(nonce_or_seq);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let final_digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&final_digest);
    out
}

/// Constant-time 32-byte MAC verification without branching on secret bytes.
#[inline]
pub fn verify_path_migration_mac_ct(expected: &[u8; 32], actual: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= expected[i] ^ actual[i];
    }
    diff == 0
}

/// Transcript-bound candidate-leg challenge frame (`EXT_ID_PATH_CHALLENGE_V1 = 0x0201`).
///
/// Supports optional zero-filled MTU padding (`pad_len`) so a 4-packet `PathChallengeFrame` burst
/// simultaneously proves bidirectional cryptographic ownership and `1,008`-byte full-MTU capacity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathChallengeFrame {
    pub leg_id: u64,
    pub epoch: u64,
    pub nonce: [u8; 16],
    pub probe_idx: u8,
    pub pad_len: u16,
    pub mac: [u8; 32],
}

impl PathChallengeFrame {
    /// Constructs and signs a `PathChallengeFrame` bound to `transcript_id`.
    pub fn signed(
        transcript_id: &[u8; 32],
        leg_id: u64,
        epoch: u64,
        nonce: [u8; 16],
        probe_idx: u8,
        pad_len: u16,
    ) -> Self {
        let clamped_pad = (pad_len as usize).min(MAX_PATH_CHALLENGE_PAD_LEN) as u16;
        let mut binding = [0u8; 19];
        binding[0..16].copy_from_slice(&nonce);
        binding[16] = probe_idx;
        binding[17..19].copy_from_slice(&clamped_pad.to_le_bytes());
        let mac = compute_path_migration_mac(transcript_id, b"challenge", leg_id, epoch, &binding);
        Self {
            leg_id,
            epoch,
            nonce,
            probe_idx,
            pad_len: clamped_pad,
            mac,
        }
    }

    /// Constructs a signed full-MTU (`1,008` total `OP_EXT_ENVELOPE` bytes) challenge packet.
    pub fn signed_full_mtu(
        transcript_id: &[u8; 32],
        leg_id: u64,
        epoch: u64,
        nonce: [u8; 16],
        probe_idx: u8,
    ) -> Self {
        let overhead = EXT_ENVELOPE_HEADER_LEN + PATH_CHALLENGE_FIXED_LEN;
        let pad_len = PATH_CHALLENGE_FULL_MTU_WIRE_LEN.saturating_sub(overhead) as u16;
        Self::signed(transcript_id, leg_id, epoch, nonce, probe_idx, pad_len)
    }

    /// Verifies the frame's `HMAC-SHA256` tag against `transcript_id` in constant time.
    pub fn verify(&self, transcript_id: &[u8; 32]) -> bool {
        let mut binding = [0u8; 19];
        binding[0..16].copy_from_slice(&self.nonce);
        binding[16] = self.probe_idx;
        binding[17..19].copy_from_slice(&self.pad_len.to_le_bytes());
        let expected = compute_path_migration_mac(
            transcript_id,
            b"challenge",
            self.leg_id,
            self.epoch,
            &binding,
        );
        verify_path_migration_mac_ct(&expected, &self.mac)
    }

    /// Encodes into an `OP_EXT_ENVELOPE (0x70)` binary frame (`ext_id = 0x0201`).
    pub fn encode_ext_packet(&self) -> Result<Vec<u8>, String> {
        if (self.pad_len as usize) > MAX_PATH_CHALLENGE_PAD_LEN {
            return Err("PathChallengeFrame pad_len exceeds maximum MTU probe bound".into());
        }
        let total = PATH_CHALLENGE_FIXED_LEN + (self.pad_len as usize);
        if total > MAX_EXT_ENVELOPE_PAYLOAD {
            return Err("PathChallengeFrame exceeds extension payload ceiling".into());
        }
        let mut payload = vec![0u8; total];
        payload[0..8].copy_from_slice(&self.leg_id.to_le_bytes());
        payload[8..16].copy_from_slice(&self.epoch.to_le_bytes());
        payload[16..32].copy_from_slice(&self.nonce);
        payload[32] = self.probe_idx;
        payload[33..35].copy_from_slice(&self.pad_len.to_le_bytes());
        payload[35..67].copy_from_slice(&self.mac);
        KrpBinaryExtPacket {
            ext_id: EXT_ID_PATH_CHALLENGE_V1,
            flags: 0,
            payload,
        }
        .encode()
        .map_err(|e| e.to_string())
    }

    /// Decodes from a `KrpBinaryExtPacket` payload (`ext_id == EXT_ID_PATH_CHALLENGE_V1`).
    pub fn decode_payload(payload: &[u8]) -> Result<Self, String> {
        if payload.len() < PATH_CHALLENGE_FIXED_LEN {
            return Err(format!(
                "PathChallengeFrame truncated ({} < {PATH_CHALLENGE_FIXED_LEN})",
                payload.len()
            ));
        }
        let leg_id = u64::from_le_bytes(payload[0..8].try_into().unwrap());
        let epoch = u64::from_le_bytes(payload[8..16].try_into().unwrap());
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&payload[16..32]);
        let probe_idx = payload[32];
        let pad_len = u16::from_le_bytes(payload[33..35].try_into().unwrap());
        if (pad_len as usize) > MAX_PATH_CHALLENGE_PAD_LEN {
            return Err("PathChallengeFrame pad_len out of bounds".into());
        }
        let expected_len = PATH_CHALLENGE_FIXED_LEN + (pad_len as usize);
        if payload.len() != expected_len {
            return Err(format!(
                "PathChallengeFrame size mismatch (got {}, expected {expected_len} — possible MTU truncation)",
                payload.len()
            ));
        }
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&payload[35..67]);
        Ok(Self {
            leg_id,
            epoch,
            nonce,
            probe_idx,
            pad_len,
            mac,
        })
    }
}

/// Transcript-bound response to [`PathChallengeFrame`] (`EXT_ID_PATH_RESPONSE_V1 = 0x0202`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathResponseFrame {
    pub leg_id: u64,
    pub epoch: u64,
    pub echoed_nonce: [u8; 16],
    pub probe_idx: u8,
    /// Bitmask of received full-MTU challenge burst indices (`bit 0..3`).
    pub rx_burst_mask: u8,
    pub mac: [u8; 32],
}

impl PathResponseFrame {
    pub fn signed(
        transcript_id: &[u8; 32],
        leg_id: u64,
        epoch: u64,
        echoed_nonce: [u8; 16],
        probe_idx: u8,
        rx_burst_mask: u8,
    ) -> Self {
        let mut binding = [0u8; 18];
        binding[0..16].copy_from_slice(&echoed_nonce);
        binding[16] = probe_idx;
        binding[17] = rx_burst_mask;
        let mac = compute_path_migration_mac(transcript_id, b"response", leg_id, epoch, &binding);
        Self {
            leg_id,
            epoch,
            echoed_nonce,
            probe_idx,
            rx_burst_mask,
            mac,
        }
    }

    pub fn verify(&self, transcript_id: &[u8; 32]) -> bool {
        let mut binding = [0u8; 18];
        binding[0..16].copy_from_slice(&self.echoed_nonce);
        binding[16] = self.probe_idx;
        binding[17] = self.rx_burst_mask;
        let expected =
            compute_path_migration_mac(transcript_id, b"response", self.leg_id, self.epoch, &binding);
        verify_path_migration_mac_ct(&expected, &self.mac)
    }

    pub fn encode_ext_packet(&self) -> Result<Vec<u8>, String> {
        let mut payload = vec![0u8; PATH_RESPONSE_FIXED_LEN];
        payload[0..8].copy_from_slice(&self.leg_id.to_le_bytes());
        payload[8..16].copy_from_slice(&self.epoch.to_le_bytes());
        payload[16..32].copy_from_slice(&self.echoed_nonce);
        payload[32] = self.probe_idx;
        payload[33] = self.rx_burst_mask;
        payload[34..66].copy_from_slice(&self.mac);
        KrpBinaryExtPacket {
            ext_id: EXT_ID_PATH_RESPONSE_V1,
            flags: 0,
            payload,
        }
        .encode()
        .map_err(|e| e.to_string())
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, String> {
        if payload.len() != PATH_RESPONSE_FIXED_LEN {
            return Err(format!(
                "PathResponseFrame invalid length {} (expected {PATH_RESPONSE_FIXED_LEN})",
                payload.len()
            ));
        }
        let leg_id = u64::from_le_bytes(payload[0..8].try_into().unwrap());
        let epoch = u64::from_le_bytes(payload[8..16].try_into().unwrap());
        let mut echoed_nonce = [0u8; 16];
        echoed_nonce.copy_from_slice(&payload[16..32]);
        let probe_idx = payload[32];
        let rx_burst_mask = payload[33];
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&payload[34..66]);
        Ok(Self {
            leg_id,
            epoch,
            echoed_nonce,
            probe_idx,
            rx_burst_mask,
            mac,
        })
    }
}

/// Atomic make-before-break transport leg cutover marker (`EXT_ID_PATH_COMMIT_V1 = 0x0203`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathCommitFrame {
    pub new_leg_id: u64,
    pub previous_leg_id: u64,
    pub epoch: u64,
    pub cutover_tx_seq: u64,
    pub direct_network: String,
    pub mac: [u8; 32],
}

impl PathCommitFrame {
    pub fn signed(
        transcript_id: &[u8; 32],
        new_leg_id: u64,
        previous_leg_id: u64,
        epoch: u64,
        cutover_tx_seq: u64,
        direct_network: impl Into<String>,
    ) -> Self {
        let mut net = direct_network.into();
        if net.len() > 32 {
            net.truncate(32);
        }
        let mut binding = Vec::with_capacity(16 + net.len());
        binding.extend_from_slice(&previous_leg_id.to_le_bytes());
        binding.extend_from_slice(&cutover_tx_seq.to_le_bytes());
        binding.extend_from_slice(net.as_bytes());
        let mac =
            compute_path_migration_mac(transcript_id, b"commit", new_leg_id, epoch, &binding);
        Self {
            new_leg_id,
            previous_leg_id,
            epoch,
            cutover_tx_seq,
            direct_network: net,
            mac,
        }
    }

    pub fn verify(&self, transcript_id: &[u8; 32]) -> bool {
        let mut binding = Vec::with_capacity(16 + self.direct_network.len());
        binding.extend_from_slice(&self.previous_leg_id.to_le_bytes());
        binding.extend_from_slice(&self.cutover_tx_seq.to_le_bytes());
        binding.extend_from_slice(self.direct_network.as_bytes());
        let expected = compute_path_migration_mac(
            transcript_id,
            b"commit",
            self.new_leg_id,
            self.epoch,
            &binding,
        );
        verify_path_migration_mac_ct(&expected, &self.mac)
    }

    pub fn encode_ext_packet(&self) -> Result<Vec<u8>, String> {
        let net_bytes = self.direct_network.as_bytes();
        if net_bytes.len() > 32 {
            return Err("PathCommitFrame direct_network exceeds 32 bytes".into());
        }
        let mut payload = Vec::with_capacity(PATH_COMMIT_HEADER_LEN + net_bytes.len());
        payload.extend_from_slice(&self.new_leg_id.to_le_bytes());
        payload.extend_from_slice(&self.previous_leg_id.to_le_bytes());
        payload.extend_from_slice(&self.epoch.to_le_bytes());
        payload.extend_from_slice(&self.cutover_tx_seq.to_le_bytes());
        payload.extend_from_slice(&self.mac);
        payload.push(net_bytes.len() as u8);
        payload.extend_from_slice(net_bytes);
        KrpBinaryExtPacket {
            ext_id: EXT_ID_PATH_COMMIT_V1,
            flags: 0,
            payload,
        }
        .encode()
        .map_err(|e| e.to_string())
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, String> {
        if payload.len() < PATH_COMMIT_HEADER_LEN {
            return Err(format!(
                "PathCommitFrame truncated ({} < {PATH_COMMIT_HEADER_LEN})",
                payload.len()
            ));
        }
        let new_leg_id = u64::from_le_bytes(payload[0..8].try_into().unwrap());
        let previous_leg_id = u64::from_le_bytes(payload[8..16].try_into().unwrap());
        let epoch = u64::from_le_bytes(payload[16..24].try_into().unwrap());
        let cutover_tx_seq = u64::from_le_bytes(payload[24..32].try_into().unwrap());
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&payload[32..64]);
        let net_len = payload[64] as usize;
        if net_len > 32 || payload.len() != PATH_COMMIT_HEADER_LEN + net_len {
            return Err("PathCommitFrame direct_network length mismatch".into());
        }
        let direct_network = std::str::from_utf8(&payload[65..65 + net_len])
            .map_err(|_| "PathCommitFrame direct_network invalid UTF-8".to_owned())?
            .to_owned();
        Ok(Self {
            new_leg_id,
            previous_leg_id,
            epoch,
            cutover_tx_seq,
            direct_network,
            mac,
        })
    }
}

/// Bilateral `KRP-UDP` offload activation / demotion synchronization frame
/// (`EXT_ID_UDP_STATE_SYNC_V1 = 0x0204`), eliminating unilateral silent 2.5s TCP fallbacks and
/// 30-second UDP <-> TCP ping-pong oscillation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpStateSyncFrame {
    pub epoch: u64,
    pub generation: u32,
    pub active: bool,
    pub verified_mtu_bytes: u16,
    pub reason_code: u8,
}

impl UdpStateSyncFrame {
    pub const REASON_CAPACITY_VERIFIED: u8 = 1;
    pub const REASON_SUSTAINED_LOSS_DEMOTE: u8 = 2;
    pub const REASON_CIRCUIT_BREAKER_TRIPPED: u8 = 3;
    pub const REASON_SHARED_UDP_QUAD_GUARD: u8 = 4;
    pub const REASON_EPOCH_RESET: u8 = 5;

    pub fn encode_ext_packet(&self) -> Result<Vec<u8>, String> {
        let mut payload = vec![0u8; UDP_STATE_SYNC_FIXED_LEN];
        payload[0..8].copy_from_slice(&self.epoch.to_le_bytes());
        payload[8..12].copy_from_slice(&self.generation.to_le_bytes());
        payload[12] = u8::from(self.active);
        payload[13..15].copy_from_slice(&self.verified_mtu_bytes.to_le_bytes());
        payload[15] = self.reason_code;
        KrpBinaryExtPacket {
            ext_id: EXT_ID_UDP_STATE_SYNC_V1,
            flags: 0,
            payload,
        }
        .encode()
        .map_err(|e| e.to_string())
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, String> {
        if payload.len() != UDP_STATE_SYNC_FIXED_LEN {
            return Err(format!(
                "UdpStateSyncFrame invalid length {} (expected {UDP_STATE_SYNC_FIXED_LEN})",
                payload.len()
            ));
        }
        Ok(Self {
            epoch: u64::from_le_bytes(payload[0..8].try_into().unwrap()),
            generation: u32::from_le_bytes(payload[8..12].try_into().unwrap()),
            active: payload[12] != 0,
            verified_mtu_bytes: u16::from_le_bytes(payload[13..15].try_into().unwrap()),
            reason_code: payload[15],
        })
    }
}

fn parse_candidate_ip_and_prefix(raw_addr: &str, prefix_len: u8) -> Option<(IpAddr, u8)> {
    let bare = raw_addr
        .trim()
        .strip_prefix("udp://")
        .or_else(|| raw_addr.trim().strip_prefix("tcp://"))
        .unwrap_or(raw_addr.trim());
    let ip_str = if let Some(rest) = bare.strip_prefix('[') {
        let end = rest.find(']')?;
        let inner = &rest[..end];
        inner.split('%').next().unwrap_or(inner)
    } else if let Some((host, _port)) = bare.rsplit_once(':') {
        host
    } else {
        bare
    };
    let ip: IpAddr = ip_str.parse().ok()?;
    let default_pfx = match ip {
        IpAddr::V4(_) => 24,
        IpAddr::V6(_) => 64,
    };
    let max_pfx = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    let pfx = if prefix_len == 0 {
        default_pfx
    } else {
        prefix_len.min(max_pfx)
    };
    Some((ip, pfx))
}

/// Returns `true` if `a` and `b` share the same network prefix of `prefix_len` bits.
pub fn ip_in_same_cidr(a: IpAddr, b: IpAddr, prefix_len: u8) -> bool {
    match (a, b) {
        (IpAddr::V4(va), IpAddr::V4(vb)) => {
            let pfx = prefix_len.min(32);
            if pfx == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - pfx);
            (u32::from(va) & mask) == (u32::from(vb) & mask)
        }
        (IpAddr::V6(va), IpAddr::V6(vb)) => {
            let pfx = prefix_len.min(128);
            if pfx == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - pfx);
            (u128::from(va) & mask) == (u128::from(vb) & mask)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext::{
        MAX_DIRECTORY_EXT_BYTES, is_forbidden_prototype_key, is_reserved_server_ext_key,
        is_valid_ext_schema, validate_ext_map_key,
    };

    #[test]
    fn ext_keys_and_schemas_comply_with_security_redlines() {
        validate_ext_map_key(EXT_KEY_P2P_ICE_V2).expect("valid ext key");
        assert!(!is_reserved_server_ext_key(EXT_KEY_P2P_ICE_V2));
        assert!(!is_forbidden_prototype_key(EXT_KEY_P2P_ICE_V2));
        assert!(is_valid_ext_schema(EXT_SCHEMA_P2P_TRICKLE_V1));
        assert!(is_valid_ext_schema(EXT_SCHEMA_P2P_ICE_V2));
        assert!(is_valid_ext_schema(EXT_SCHEMA_P2P_UDP_SYNC_V1));
    }

    #[test]
    fn ice_envelope_v2_enforces_1200b_budget_and_preserves_stun_under_take_16() {
        let mut cands = Vec::new();
        // Simulate a developer host with 12 virtual/LAN adapters + 8 IPv6 entries listed BEFORE
        // the public STUN reflexive UDP candidate (exact failure mode C5.1).
        for i in 0..8u8 {
            cands.push(P2pCandidateMetaV2 {
                addr: format!("172.17.{i}.1:17582"),
                proto: P2pCandidateProtocolWire::Tcp,
                route: P2pRouteClassWire::LocalVirtualBridge,
                origin: P2pCandidateOriginWire::HostInterface,
                prefix_len: 16,
                priority: 10,
                gw_hash32: None,
            });
        }
        for i in 0..14u8 {
            cands.push(P2pCandidateMetaV2 {
                addr: format!("192.168.{i}.10:17582"),
                proto: P2pCandidateProtocolWire::Tcp,
                route: P2pRouteClassWire::PhysicalLan,
                origin: P2pCandidateOriginWire::HostInterface,
                prefix_len: 24,
                priority: 100,
                gw_hash32: Some(0xABCD_1234),
            });
        }
        // Proxy exit mirage candidate MUST be completely excluded
        cands.push(P2pCandidateMetaV2 {
            addr: "udp://198.51.100.250:55555".into(),
            proto: P2pCandidateProtocolWire::Udp,
            route: P2pRouteClassWire::ProxyMirage,
            origin: P2pCandidateOriginWire::StunSrflx,
            prefix_len: 32,
            priority: 999,
            gw_hash32: None,
        });
        // Bogus bare TCP fabricated from UDP STUN port MUST be rejected
        cands.push(P2pCandidateMetaV2 {
            addr: "203.0.113.88:17582".into(),
            proto: P2pCandidateProtocolWire::Tcp,
            route: P2pRouteClassWire::PhysicalWan,
            origin: P2pCandidateOriginWire::StunSrflx,
            prefix_len: 32,
            priority: 900,
            gw_hash32: None,
        });
        // SD-WAN overlay candidate
        cands.push(P2pCandidateMetaV2 {
            addr: "26.74.12.9:17582".into(),
            proto: P2pCandidateProtocolWire::Tcp,
            route: P2pRouteClassWire::SdWanOverlay,
            origin: P2pCandidateOriginWire::HostInterface,
            prefix_len: 8,
            priority: 300,
            gw_hash32: None,
        });
        // Real STUN UDP candidate + stride candidate placed at the VERY END
        cands.push(P2pCandidateMetaV2 {
            addr: "203.0.113.88:41234".into(),
            proto: P2pCandidateProtocolWire::Udp,
            route: P2pRouteClassWire::PhysicalWan,
            origin: P2pCandidateOriginWire::StunSrflx,
            prefix_len: 32,
            priority: 1000,
            gw_hash32: None,
        });
        cands.push(P2pCandidateMetaV2 {
            addr: "203.0.113.88:41236".into(),
            proto: P2pCandidateProtocolWire::Udp,
            route: P2pRouteClassWire::PhysicalWan,
            origin: P2pCandidateOriginWire::StridePredicted,
            prefix_len: 32,
            priority: 950,
            gw_hash32: None,
        });

        let env = P2pIceEnvelopeV2 {
            v: 2,
            epoch: 7,
            punch_token: Some(0x1122_3344_5566_7788),
            lan_gw_hash32: Some(0xABCD_1234),
            nat: P2pNatSummaryV2 {
                nat_kind: "sym_inc".into(),
                stride: Some(2),
                hairpin: Some("no".into()),
                has_proxy_tun: true,
                has_sdwan_overlay: true,
            },
            cands,
        };

        let mut bag = KrpExtBag::default();
        let encoded_bytes = env.encode_into_ext_bag(&mut bag).expect("encode into bag");
        assert!(encoded_bytes <= MAX_P2P_ICE_ENVELOPE_V2_BYTES);
        bag.clamp_to_directory_budget();
        assert!(serde_json::to_vec(&bag).unwrap().len() <= MAX_DIRECTORY_EXT_BYTES);

        let decoded = P2pIceEnvelopeV2::decode_from_ext_bag(&bag).expect("decode from bag");
        assert_eq!(decoded.epoch, 7);
        assert_eq!(decoded.nat.stride, Some(2));

        let top16 = env.prioritized_legacy_addrs(16);
        assert!(top16.len() <= 16);
        assert_eq!(top16[0], "udp://203.0.113.88:41234");
        assert_eq!(top16[1], "udp://203.0.113.88:41236");
        assert!(top16.contains(&"26.74.12.9:17582".to_owned()));
        assert!(!top16.iter().any(|a| a.contains("198.51.100.250")));
        assert!(!top16.iter().any(|a| a == "203.0.113.88:17582"));
        assert!(!top16.iter().any(|a| a.starts_with("172.17.")));
    }

    #[test]
    fn same_physical_lan_detection_supports_campus_cidr_and_gateway_hash() {
        // Campus /22 subnet: 10.20.4.15/22 and 10.20.7.200/22 ARE on the same L2 /22 subnet,
        // whereas 10.20.8.1/22 is NOT.
        let host = P2pIceEnvelopeV2 {
            cands: vec![P2pCandidateMetaV2 {
                addr: "10.20.4.15:17582".into(),
                proto: P2pCandidateProtocolWire::Tcp,
                route: P2pRouteClassWire::PhysicalLan,
                origin: P2pCandidateOriginWire::HostInterface,
                prefix_len: 22,
                priority: 100,
                gw_hash32: None,
            }],
            ..Default::default()
        };
        let ctrl_same_22 = P2pIceEnvelopeV2 {
            cands: vec![P2pCandidateMetaV2 {
                addr: "10.20.7.200:17582".into(),
                proto: P2pCandidateProtocolWire::Tcp,
                route: P2pRouteClassWire::PhysicalLan,
                origin: P2pCandidateOriginWire::HostInterface,
                prefix_len: 22,
                priority: 100,
                gw_hash32: None,
            }],
            ..Default::default()
        };
        let ctrl_other_22 = P2pIceEnvelopeV2 {
            cands: vec![P2pCandidateMetaV2 {
                addr: "10.20.8.1:17582".into(),
                proto: P2pCandidateProtocolWire::Tcp,
                route: P2pRouteClassWire::PhysicalLan,
                origin: P2pCandidateOriginWire::HostInterface,
                prefix_len: 22,
                priority: 100,
                gw_hash32: None,
            }],
            ..Default::default()
        };
        assert!(host.indicates_same_physical_lan(&ctrl_same_22));
        assert!(!host.indicates_same_physical_lan(&ctrl_other_22));
    }

    #[test]
    fn path_migration_and_udp_sync_frames_roundtrip_verify_and_detect_mtu_truncation() {
        let tid = [0x42u8; 32];
        let wrong_tid = [0x43u8; 32];
        let nonce = [0xA5u8; 16];

        let chal = PathChallengeFrame::signed_full_mtu(&tid, 9, 3, nonce, 2);
        let wire = chal.encode_ext_packet().expect("encode challenge");
        assert_eq!(wire.len(), PATH_CHALLENGE_FULL_MTU_WIRE_LEN);
        let ext = KrpBinaryExtPacket::decode(&wire).expect("decode ext");
        assert_eq!(ext.ext_id, EXT_ID_PATH_CHALLENGE_V1);
        let dec_chal = PathChallengeFrame::decode_payload(&ext.payload).expect("decode challenge");
        assert_eq!(dec_chal, chal);
        assert!(dec_chal.verify(&tid));
        assert!(!dec_chal.verify(&wrong_tid));
        // Truncating 1 byte of MTU padding must fail cleanly
        assert!(PathChallengeFrame::decode_payload(&ext.payload[..ext.payload.len() - 1]).is_err());

        let resp = PathResponseFrame::signed(&tid, 9, 3, nonce, 2, 0b0000_1111);
        let resp_wire = resp.encode_ext_packet().expect("encode resp");
        let resp_ext = KrpBinaryExtPacket::decode(&resp_wire).expect("decode resp ext");
        let dec_resp =
            PathResponseFrame::decode_payload(&resp_ext.payload).expect("decode resp payload");
        assert_eq!(dec_resp, resp);
        assert!(dec_resp.verify(&tid));
        assert!(!dec_resp.verify(&wrong_tid));

        let commit = PathCommitFrame::signed(&tid, 9, 1, 3, 12_345, "lan");
        let commit_wire = commit.encode_ext_packet().expect("encode commit");
        let commit_ext = KrpBinaryExtPacket::decode(&commit_wire).expect("decode commit ext");
        let dec_commit = PathCommitFrame::decode_payload(&commit_ext.payload).expect("decode");
        assert_eq!(dec_commit, commit);
        assert!(dec_commit.verify(&tid));
        assert!(!dec_commit.verify(&wrong_tid));

        let sync = UdpStateSyncFrame {
            epoch: 3,
            generation: 2,
            active: true,
            verified_mtu_bytes: 1008,
            reason_code: UdpStateSyncFrame::REASON_CAPACITY_VERIFIED,
        };
        let sync_wire = sync.encode_ext_packet().expect("encode sync");
        let sync_ext = KrpBinaryExtPacket::decode(&sync_wire).expect("decode sync ext");
        assert_eq!(
            UdpStateSyncFrame::decode_payload(&sync_ext.payload).unwrap(),
            sync
        );
    }
}
