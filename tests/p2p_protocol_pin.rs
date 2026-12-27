//! Characterization & contract-pinning tests for `kuku-proto` P2P / LAN / VPN / Relay
//! invariants required to remain 100% backward-compatible throughout the P2P refactor
//! (Plan §4.1, §4.2, §4.3 & §5.2).

use std::net::IpAddr;

use kuku_proto::wire::{
    EXT_ID_FILE_CHUNK_V1, EXT_PACKET_FLAG_LZ4, EXT_PACKET_FLAG_MUST_UNDERSTAND,
};
use kuku_proto::{
    AUDIO_HEADER_LEN, AUDIO_UPLINK_HEADER_LEN, CLOUD_DEFAULT_HTTP_PORT, CURSOR_SHAPE_LEN,
    DEFAULT_DISCOVERY_UDP_PORT, DEFAULT_KRP_PORT, DEFAULT_TERM_WINDOW_BYTES,
    DEFAULT_TUNNEL_WINDOW_BYTES, DirectCipherMode, DynamicNetworkProfile, EXT_ENVELOPE_HEADER_LEN,
    EXT_ID_GFX_CURSOR_BITMAP_V1, EXT_ID_GFX_TILE_PATCH_BATCH_V1, EXT_ID_GFX_TILE_PATCH_BATCH_V2,
    INPUT_ACK_LEN, KRP_EXT_PROTO_VERSION, KRP_HELLO_FLAG_HANDOFF_RESUME,
    KRP_HELLO_FLAG_SUPPORTS_HANDOFF, KRP_PROTOCOL_VERSION, KUKU_REMOTE_IPC_ABI, KrpBinaryExtPacket,
    KrpExtBag, MAX_DIRECTORY_EXT_BYTES, MAX_EXT_ENVELOPE_PAYLOAD, MAX_RELAY_SUBSTREAM_TAG_LEN,
    MAX_RELAY_SUBSTREAMS_PER_SESSION, MAX_SIGNAL_EXT_BYTES, OP_AUDIO_FRAME, OP_AUDIO_UPLINK_FRAME,
    OP_CURSOR_SHAPE_SYNC, OP_EXT_ENVELOPE, OP_INPUT_ACK, OP_INPUT_GAMEPAD, OP_INPUT_HID_KEY,
    OP_INPUT_MULTITOUCH, OP_INPUT_NAV_ACTION, OP_INPUT_POINTER_MOUSE, OP_INPUT_RELEASE_ALL,
    OP_INPUT_TARGET_BIND, OP_INPUT_TEXT_COMMIT, OP_INPUT_TRACKPAD_GESTURE, OP_INPUT_WHEEL_SCROLL,
    OP_QOS_TELEMETRY, OP_TERM_ACK, OP_TERM_DATA, OP_TERM_RESIZE, OP_TERM_SIGNAL, OP_TUNNEL_ACK,
    OP_TUNNEL_CLOSE, OP_TUNNEL_DATA, OP_VIDEO_ACK, OP_VIDEO_FRAME, QOS_TELEMETRY_LEN,
    RELAY_DEFAULT_NODE_PORT, SelfHostedSignalEnvelope, SignalEnvelope, TERM_ACK_LEN,
    TERM_DATA_HEADER_LEN, TERM_RESIZE_LEN, TERM_SIGNAL_LEN, TUNNEL_ACK_LEN, TUNNEL_CLOSE_FLAG_EOF,
    TUNNEL_CLOSE_FLAG_RST, TUNNEL_CLOSE_LEN, TUNNEL_DATA_HEADER_LEN, TransportPathKind,
    TunnelAckPacket, TunnelClosePacket, VIDEO_ACK_EXT_LEN, VIDEO_ACK_FLAG_DEMOTE_UDP,
    VIDEO_ACK_FLAG_FEC_RECOVERED, VIDEO_ACK_FLAG_REQUEST_KEYFRAME, VIDEO_ACK_FLAG_UDP_LOSS_HINT,
    VIDEO_ACK_LEN, VIDEO_FLAG_HYBRID_MASK, VIDEO_HEADER_LEN, VideoFrameAck, VideoFrameCodec,
    VideoFrameHeader, clamp_port_mapping_scope, decode_term_data, decode_tunnel_data,
    encode_term_data, encode_tunnel_data, is_forbidden_prototype_key,
    is_lan_private_or_loopback_ip, is_reserved_server_ext_key, is_valid_ext_schema,
    is_valid_relay_substream_tag, port_mapping_scope_rank, split_relay_substream_sid,
};

#[test]
fn pin_default_ports_protocol_version_and_ipc_abi_constants() {
    assert_eq!(KRP_PROTOCOL_VERSION, 1);
    assert_eq!(DEFAULT_KRP_PORT, 17582);
    assert_eq!(DEFAULT_DISCOVERY_UDP_PORT, 17588);
    assert_eq!(CLOUD_DEFAULT_HTTP_PORT, 17680);
    assert_eq!(RELAY_DEFAULT_NODE_PORT, 17690);
    assert_eq!(KUKU_REMOTE_IPC_ABI, 23);
    assert_eq!(KRP_EXT_PROTO_VERSION, 1);
    assert_eq!(KRP_HELLO_FLAG_SUPPORTS_HANDOFF, 1 << 0);
    assert_eq!(KRP_HELLO_FLAG_HANDOFF_RESUME, 1 << 1);
    assert_eq!(MAX_DIRECTORY_EXT_BYTES, 4 * 1024);
    assert_eq!(MAX_SIGNAL_EXT_BYTES, 16 * 1024);
    assert_eq!(MAX_RELAY_SUBSTREAMS_PER_SESSION, 32);
    assert_eq!(MAX_RELAY_SUBSTREAM_TAG_LEN, 32);
}

#[test]
fn pin_all_binary_wire_opcodes_and_header_lengths() {
    // Input opcodes (0x01..=0x0C)
    assert_eq!(OP_INPUT_MULTITOUCH, 0x01);
    assert_eq!(OP_INPUT_HID_KEY, 0x02);
    assert_eq!(OP_INPUT_NAV_ACTION, 0x03);
    assert_eq!(OP_INPUT_TEXT_COMMIT, 0x04);
    assert_eq!(OP_INPUT_GAMEPAD, 0x05);
    assert_eq!(OP_INPUT_POINTER_MOUSE, 0x06);
    assert_eq!(OP_INPUT_WHEEL_SCROLL, 0x07);
    assert_eq!(OP_CURSOR_SHAPE_SYNC, 0x08);
    assert_eq!(OP_INPUT_ACK, 0x09);
    assert_eq!(OP_INPUT_RELEASE_ALL, 0x0A);
    assert_eq!(OP_INPUT_TRACKPAD_GESTURE, 0x0B);
    assert_eq!(OP_INPUT_TARGET_BIND, 0x0C);

    // Media & QoS opcodes (0x10..=0x14)
    assert_eq!(OP_VIDEO_FRAME, 0x10);
    assert_eq!(OP_VIDEO_ACK, 0x11);
    assert_eq!(OP_QOS_TELEMETRY, 0x12);
    assert_eq!(OP_AUDIO_FRAME, 0x13);
    assert_eq!(OP_AUDIO_UPLINK_FRAME, 0x14);

    // Terminal opcodes (0x20..=0x23)
    assert_eq!(OP_TERM_DATA, 0x20);
    assert_eq!(OP_TERM_RESIZE, 0x21);
    assert_eq!(OP_TERM_ACK, 0x22);
    assert_eq!(OP_TERM_SIGNAL, 0x23);

    // Port-mapping / TCP tunnel opcodes (0x30..=0x32)
    assert_eq!(OP_TUNNEL_DATA, 0x30);
    assert_eq!(OP_TUNNEL_ACK, 0x31);
    assert_eq!(OP_TUNNEL_CLOSE, 0x32);

    // Binary extension envelope (0x70) and well-known extension IDs
    assert_eq!(OP_EXT_ENVELOPE, 0x70);
    assert_eq!(EXT_ID_FILE_CHUNK_V1, 0x0020);
    assert_eq!(EXT_ID_GFX_TILE_PATCH_BATCH_V1, 0x0102);
    assert_eq!(EXT_ID_GFX_CURSOR_BITMAP_V1, 0x0103);
    assert_eq!(EXT_ID_GFX_TILE_PATCH_BATCH_V2, 0x0104);
    assert_eq!(EXT_PACKET_FLAG_MUST_UNDERSTAND, 0x01);
    assert_eq!(EXT_PACKET_FLAG_LZ4, 0x02);
    assert_eq!(VIDEO_FLAG_HYBRID_MASK, 0x04);

    // Video ACK flags
    assert_eq!(VIDEO_ACK_FLAG_REQUEST_KEYFRAME, 0x01);
    assert_eq!(VIDEO_ACK_FLAG_UDP_LOSS_HINT, 0x02);
    assert_eq!(VIDEO_ACK_FLAG_FEC_RECOVERED, 0x04);
    assert_eq!(VIDEO_ACK_FLAG_DEMOTE_UDP, 0x08);

    // Fixed header lengths & flow-control windows
    assert_eq!(VIDEO_HEADER_LEN, 24);
    assert_eq!(AUDIO_HEADER_LEN, 16);
    assert_eq!(AUDIO_UPLINK_HEADER_LEN, 16);
    assert_eq!(VIDEO_ACK_LEN, 8);
    assert_eq!(VIDEO_ACK_EXT_LEN, 12);
    assert_eq!(QOS_TELEMETRY_LEN, 12);
    assert_eq!(CURSOR_SHAPE_LEN, 7);
    assert_eq!(INPUT_ACK_LEN, 8);
    assert_eq!(TERM_DATA_HEADER_LEN, 11);
    assert_eq!(TERM_RESIZE_LEN, 11);
    assert_eq!(TERM_ACK_LEN, 15);
    assert_eq!(TERM_SIGNAL_LEN, 4);
    assert_eq!(DEFAULT_TERM_WINDOW_BYTES, 256 * 1024);
    assert_eq!(TUNNEL_DATA_HEADER_LEN, 5);
    assert_eq!(TUNNEL_ACK_LEN, 9);
    assert_eq!(TUNNEL_CLOSE_LEN, 6);
    assert_eq!(DEFAULT_TUNNEL_WINDOW_BYTES, 512 * 1024);
    assert_eq!(EXT_ENVELOPE_HEADER_LEN, 8);
    assert_eq!(MAX_EXT_ENVELOPE_PAYLOAD, 4 * 1024 * 1024);
    assert_eq!(TUNNEL_CLOSE_FLAG_EOF, 0x01);
    assert_eq!(TUNNEL_CLOSE_FLAG_RST, 0x02);
}

#[test]
fn pin_binary_wire_packet_roundtrips_and_malformed_errors() {
    // VideoFrameHeader (plain + HybridVideoPrefix)
    let vhdr = VideoFrameHeader {
        source_id: 2,
        codec: VideoFrameCodec::H264AnnexB,
        rotation_deg: 90,
        keyframe: true,
        yuv444: true,
        width: 2560,
        height: 1440,
        seq: 42_001,
        payload_len: 3,
    };
    let vbuf = vhdr.encode_with_payload(&[0xAA, 0xBB, 0xCC]);
    assert_eq!(vbuf[0], OP_VIDEO_FRAME);
    let (vdec, vpay) = VideoFrameHeader::decode_packet(&vbuf).expect("valid video frame");
    assert_eq!(vdec, vhdr);
    assert_eq!(vpay, &[0xAA, 0xBB, 0xCC]);
    assert!(VideoFrameHeader::decode_packet(&vbuf[..VIDEO_HEADER_LEN - 1]).is_err());

    let hybrid_prefix = kuku_proto::HybridVideoPrefix {
        color_flags: kuku_proto::HYBRID_COLOR_FLAG_FULL_RANGE
            | kuku_proto::HYBRID_COLOR_SPACE_BT709,
        grid_cols: 4,
        dirty_tile_bitmap: &[0x0F, 0xF0],
    };
    let hvbuf = vhdr
        .encode_with_hybrid_prefix(&hybrid_prefix, &[0x11, 0x22])
        .expect("encode hybrid");
    assert_ne!(hvbuf[2] & VIDEO_FLAG_HYBRID_MASK, 0);
    let (_, dec_prefix, dec_bs) =
        VideoFrameHeader::decode_packet_with_hybrid(&hvbuf).expect("decode hybrid");
    let dec_prefix = dec_prefix.expect("hybrid prefix present");
    assert_eq!(dec_prefix.grid_cols, 4);
    assert_eq!(dec_prefix.dirty_tile_bitmap, &[0x0F, 0xF0]);
    assert_eq!(dec_bs, &[0x11, 0x22]);

    // VideoFrameAck (both legacy 8B and extended 12B)
    let ack = VideoFrameAck {
        acked_seq: 99,
        flags: VIDEO_ACK_FLAG_UDP_LOSS_HINT | VIDEO_ACK_FLAG_DEMOTE_UDP,
        render_delay_ms: 14,
        rx_kbps_div8: 2500,
        jitter_ms: 6,
    };
    let ack_ext = ack.encode_ext();
    assert_eq!(ack_ext.len(), VIDEO_ACK_EXT_LEN);
    assert_eq!(ack_ext[0], OP_VIDEO_ACK);
    assert_eq!(VideoFrameAck::decode(&ack_ext).expect("ext ack"), ack);
    let ack_legacy_bytes = ack.encode();
    assert_eq!(ack_legacy_bytes.len(), VIDEO_ACK_LEN);
    let legacy_ack = VideoFrameAck::decode(&ack_legacy_bytes).expect("legacy 8B ack");
    assert_eq!(legacy_ack.acked_seq, 99);
    assert_eq!(legacy_ack.rx_kbps_div8, 0);
    assert_eq!(legacy_ack.jitter_ms, 0);
    assert!(VideoFrameAck::decode(&ack_legacy_bytes[..VIDEO_ACK_LEN - 1]).is_err());

    // Term data & Tunnel data/ack/close
    let term_wire = encode_term_data(7, 1024, b"ls -la\n");
    assert_eq!(term_wire[0], OP_TERM_DATA);
    let (term_num, term_off, term_bytes) = decode_term_data(&term_wire).expect("term data");
    assert_eq!((term_num, term_off, term_bytes), (7, 1024, b"ls -la\n".as_slice()));
    assert!(decode_term_data(&term_wire[..TERM_DATA_HEADER_LEN - 1]).is_err());

    let tun_wire = encode_tunnel_data(4096, b"GET / HTTP/1.1\r\n");
    assert_eq!(tun_wire[0], OP_TUNNEL_DATA);
    let (stream_id, tun_bytes) = decode_tunnel_data(&tun_wire).expect("tunnel data");
    assert_eq!((stream_id, tun_bytes), (4096, b"GET / HTTP/1.1\r\n".as_slice()));
    assert!(decode_tunnel_data(&tun_wire[..TUNNEL_DATA_HEADER_LEN - 1]).is_err());

    let tack = TunnelAckPacket {
        stream_id: 4096,
        credit_bytes: 65_536,
    };
    assert_eq!(TunnelAckPacket::decode(&tack.encode()).expect("tack"), tack);
    let tclose = TunnelClosePacket {
        stream_id: 4096,
        flags: TUNNEL_CLOSE_FLAG_RST,
    };
    assert_eq!(TunnelClosePacket::decode(&tclose.encode()).expect("tclose"), tclose);

    // Binary extension envelope (0x70)
    let ext_pkt = KrpBinaryExtPacket {
        ext_id: EXT_ID_GFX_TILE_PATCH_BATCH_V2,
        flags: EXT_PACKET_FLAG_LZ4,
        payload: b"tile-payload".to_vec(),
    }
    .encode()
    .expect("encode ext");
    assert_eq!(ext_pkt[0], OP_EXT_ENVELOPE);
    let decoded_ext = KrpBinaryExtPacket::decode(&ext_pkt).expect("decode ext");
    assert_eq!(decoded_ext.ext_id, EXT_ID_GFX_TILE_PATCH_BATCH_V2);
    assert_eq!(decoded_ext.flags, EXT_PACKET_FLAG_LZ4);
    assert_eq!(decoded_ext.payload, b"tile-payload");
    assert!(KrpBinaryExtPacket::decode(&ext_pkt[..EXT_ENVELOPE_HEADER_LEN - 1]).is_err());
}

#[test]
fn pin_direct_cipher_mode_scheme_b_and_relay_full_aead_redline() {
    let modes = [
        DirectCipherMode::None,
        DirectCipherMode::Weak,
        DirectCipherMode::Full,
    ];
    for pref in modes {
        for floor in modes {
            for is_lan in [false, true] {
                for allow_wan_clear in [false, true] {
                    // Red-line: ANY relay or proxied route unconditionally resolves to Full.
                    assert_eq!(
                        DirectCipherMode::resolve_effective(
                            true,
                            pref,
                            is_lan,
                            allow_wan_clear,
                            floor,
                        ),
                        DirectCipherMode::Full,
                        "relay/proxied path must always enforce Full AEAD (pref={pref:?}, floor={floor:?})"
                    );

                    // Direct route obeys Scheme B + host_min_floor monotonicity.
                    let resolved = DirectCipherMode::resolve_effective(
                        false,
                        pref,
                        is_lan,
                        allow_wan_clear,
                        floor,
                    );
                    assert!(
                        resolved.security_rank() >= floor.security_rank(),
                        "direct cipher {resolved:?} must never dip below host_min_floor {floor:?}"
                    );
                    if !is_lan && !allow_wan_clear {
                        assert_ne!(
                            resolved,
                            DirectCipherMode::None,
                            "WAN P2P must not allow None unless allow_wan_p2p_unencrypted=true"
                        );
                    }
                }
            }
        }
    }

    // Specific Scheme B examples
    assert_eq!(
        DirectCipherMode::resolve_effective(false, DirectCipherMode::None, true, false, DirectCipherMode::None),
        DirectCipherMode::None
    );
    assert_eq!(
        DirectCipherMode::resolve_effective(false, DirectCipherMode::None, false, false, DirectCipherMode::None),
        DirectCipherMode::Weak
    );
    assert_eq!(
        DirectCipherMode::resolve_effective(false, DirectCipherMode::None, false, true, DirectCipherMode::None),
        DirectCipherMode::None
    );
    assert_eq!(
        DirectCipherMode::resolve_effective(false, DirectCipherMode::None, true, true, DirectCipherMode::Weak),
        DirectCipherMode::Weak
    );

    // Wire serialization & default parser fallbacks
    assert_eq!(DirectCipherMode::default(), DirectCipherMode::Full);
    assert_eq!(DirectCipherMode::parse_pref(""), DirectCipherMode::Weak);
    assert_eq!(DirectCipherMode::parse_pref("strict"), DirectCipherMode::Full);
    assert_eq!(DirectCipherMode::parse_pref("clear"), DirectCipherMode::None);
    assert_eq!(DirectCipherMode::parse_min_floor(""), DirectCipherMode::None);
    assert_eq!(DirectCipherMode::parse_min_floor("prefix"), DirectCipherMode::Weak);
    assert_eq!(DirectCipherMode::parse_min_floor("aead"), DirectCipherMode::Full);
}

#[test]
fn pin_signaling_envelopes_transport_path_kind_and_substream_tags() {
    // Exact JSON wire strings for TransportPathKind (UI/API ABI contract)
    assert_eq!(
        serde_json::to_string(&TransportPathKind::DirectP2p).unwrap(),
        "\"direct_p2p\""
    );
    assert_eq!(
        serde_json::to_string(&TransportPathKind::OfficialRelay).unwrap(),
        "\"official_relay\""
    );
    assert_eq!(
        serde_json::to_string(&TransportPathKind::SelfHostedRelay).unwrap(),
        "\"self_hosted_relay\""
    );

    // Legacy PunchHoleReady JSON without `ext` must deserialize cleanly for old/new interoperability.
    // SignalEnvelope and SelfHostedSignalEnvelope use `#[serde(tag = "type", content = "payload")]`.
    let legacy_ready_json = r#"{"type":"punch_hole_ready","payload":{"target_device_id":"ctrl-1","session_id":"sess-1","host_addrs":["192.168.1.10:17582","udp://203.0.113.5:41000"]}}"#;
    let parsed: SignalEnvelope =
        serde_json::from_str(legacy_ready_json).expect("legacy SignalEnvelope::PunchHoleReady");
    match parsed {
        SignalEnvelope::PunchHoleReady {
            target_device_id,
            session_id,
            host_addrs,
            ext,
        } => {
            assert_eq!(target_device_id, "ctrl-1");
            assert_eq!(session_id, "sess-1");
            assert_eq!(
                host_addrs,
                vec!["192.168.1.10:17582", "udp://203.0.113.5:41000"]
            );
            assert!(ext.is_empty());
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // SelfHostedSignalEnvelope PunchHoleOffer with unknown forward-compatible ext keys survives round-trip
    let sh_offer_json = r#"{"type":"punch_hole_offer","payload":{"session_id":"s-9","controller_device_id":"dev-c","peer_addrs":["udp://198.51.100.2:50000"],"p2p_ice_v2":{"nat":"cone"}}}"#;
    let sh_parsed: SelfHostedSignalEnvelope =
        serde_json::from_str(sh_offer_json).expect("SelfHostedSignalEnvelope::PunchHoleOffer");
    match sh_parsed {
        SelfHostedSignalEnvelope::PunchHoleOffer {
            session_id,
            controller_device_id,
            peer_addrs,
            ext,
        } => {
            assert_eq!(session_id, "s-9");
            assert_eq!(controller_device_id, "dev-c");
            assert_eq!(peer_addrs, vec!["udp://198.51.100.2:50000"]);
            assert!(ext.get("p2p_ice_v2").is_some());
        }
        other => panic!("unexpected self-hosted variant: {other:?}"),
    }

    // Relay substream lane splitting & validation
    assert_eq!(
        split_relay_substream_sid("sess_abc__media"),
        ("sess_abc", Some("media:0".to_owned()))
    );
    assert_eq!(
        split_relay_substream_sid("sess_abc__media_3"),
        ("sess_abc", Some("media:3".to_owned()))
    );
    assert_eq!(
        split_relay_substream_sid("sess_abc__raw"),
        ("sess_abc", Some("raw:0".to_owned()))
    );
    assert_eq!(
        split_relay_substream_sid("sess_abc"),
        ("sess_abc", None)
    );
    assert_eq!(
        split_relay_substream_sid("__leading"),
        ("__leading", None)
    );
    assert!(is_valid_relay_substream_tag("media"));
    assert!(is_valid_relay_substream_tag("lane-2_ok"));
    assert!(!is_valid_relay_substream_tag(""));
    assert!(!is_valid_relay_substream_tag("bad__tag"));
    assert!(!is_valid_relay_substream_tag(&"a".repeat(MAX_RELAY_SUBSTREAM_TAG_LEN + 1)));
    assert!(is_valid_ext_schema("krp.p2p.trickle.v1"));
    assert!(!is_valid_ext_schema("bad schema with spaces"));
}

#[test]
fn pin_ext_bag_security_redlines_reserved_keys_prototype_and_budgets() {
    // Prototype pollution keys rejected at root and nested levels
    for bad_key in ["__proto__", "constructor", "prototype"] {
        assert!(is_forbidden_prototype_key(bad_key));
        let root_json = format!(r#"{{"{bad_key}":{{"polluted":true}}}}"#);
        assert!(
            serde_json::from_str::<KrpExtBag>(&root_json).is_err(),
            "root prototype key {bad_key} must be rejected"
        );
        let nested_json = format!(r#"{{"safe":{{"{bad_key}":1}}}}"#);
        assert!(
            serde_json::from_str::<KrpExtBag>(&nested_json).is_err(),
            "nested prototype key {bad_key} must be rejected"
        );
    }

    // Reserved server-authoritative keys stripped from untrusted KrpExtBag
    for reserved in [
        "device_id",
        "user_id",
        "observed_wan_ip",
        "observed_ip",
        "policy",
        "signature_hex",
        "token",
        "access_token",
    ] {
        assert!(is_reserved_server_ext_key(reserved));
    }
    let poisoned = r#"{"device_id":"spoofed","observed_wan_ip":"1.2.3.4","policy":{"tier":"pro"},"p2p_ice_v2":{"v":2}}"#;
    let bag: KrpExtBag = serde_json::from_str(poisoned).expect("bag deserializes stripping reserved");
    assert!(bag.get("device_id").is_none());
    assert!(bag.get("observed_wan_ip").is_none());
    assert!(bag.get("policy").is_none());
    assert!(bag.get("p2p_ice_v2").is_some());

    // Nesting depth > 6 rejected
    let too_deep = r#"{"a":{"b":{"c":{"d":{"e":{"f":{"g":1}}}}}}}"#;
    assert!(serde_json::from_str::<KrpExtBag>(too_deep).is_err());

    // Directory 4 KiB budget clamping
    let mut big_bag = KrpExtBag::default();
    for i in 0..40 {
        big_bag
            .insert_checked(
                format!("k_{i:02}"),
                serde_json::Value::String("x".repeat(200)),
            )
            .expect("insert checked");
    }
    big_bag.clamp_to_directory_budget();
    let encoded_len = serde_json::to_vec(&big_bag).unwrap().len();
    assert!(
        encoded_len <= MAX_DIRECTORY_EXT_BYTES,
        "clamped directory ext bag exceeded 4 KiB: {encoded_len}"
    );
}

#[test]
fn pin_port_mapping_ssrf_and_scope_clamping_and_untrusted_net_profile() {
    // Scope rank monotonicity: disabled < loopback_only < lan_private_only < routable
    assert!(port_mapping_scope_rank("disabled") < port_mapping_scope_rank("loopback_only"));
    assert!(port_mapping_scope_rank("loopback_only") < port_mapping_scope_rank("lan_private_only"));
    assert!(port_mapping_scope_rank("lan_private_only") < port_mapping_scope_rank("routable"));
    assert_eq!(clamp_port_mapping_scope("routable", "disabled"), "disabled");
    assert_eq!(
        clamp_port_mapping_scope("lan_private_only", "loopback_only"),
        "loopback_only"
    );

    // SSRF cloud metadata & public WAN strictly blocked, including IPv4-mapped IPv6
    for blocked in [
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "100.100.100.200",
        "::ffff:100.100.100.200",
        "fd00:ec2::254",
        "8.8.8.8",
        "1.1.1.1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(
            !is_lan_private_or_loopback_ip(ip),
            "SSRF/public IP {blocked} must be blocked"
        );
    }

    for allowed in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:192.168.1.50",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "100.64.0.1",
        "fd7a:115c:a1e0::1",
    ] {
        let ip: IpAddr = allowed.parse().unwrap();
        assert!(
            is_lan_private_or_loopback_ip(ip),
            "LAN/overlay/loopback IP {allowed} must be allowed"
        );
    }

    // Unsigned DynamicNetworkProfile must NEVER override control-plane cloud URLs
    let malicious_profile = DynamicNetworkProfile {
        preferred_cloud_base_url: Some("https://evil.example.com".into()),
        fallback_cloud_base_urls: vec!["https://evil2.example.com".into()],
        lan_auto_bitrate_kbps: 999_999,
        wan_p2p_auto_bitrate_kbps: 100,
        relay_auto_bitrate_kbps: 100,
        ..DynamicNetworkProfile::default()
    };
    let clean = malicious_profile.sanitized_untrusted();
    assert!(clean.preferred_cloud_base_url.is_none());
    assert!(clean.fallback_cloud_base_urls.is_empty());
    assert_eq!(clean.lan_auto_bitrate_kbps, 100_000);
    assert_eq!(clean.wan_p2p_auto_bitrate_kbps, 1_000);
    assert_eq!(clean.relay_auto_bitrate_kbps, 800);
}
