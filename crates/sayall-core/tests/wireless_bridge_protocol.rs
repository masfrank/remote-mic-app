//! SABR v1 公共 API 契约测试。
//!
//! 完整的 8 种 golden vector 在 `protocol.rs` 的单元测试里（工作流门禁
//! `cargo test -p sayall-core --lib` 会执行）；本文件只验证下游 crate 能从
//! 公共 API 完成同样的字节级往返与错误分类。

use sayall_core::wireless_bridge::keymap::BridgeKey;
use sayall_core::wireless_bridge::protocol::{
    BeaconPayload, Direction, KeyEdge, KeyEventPayload, LeaseState, Packet, PacketFlags,
    PacketType, ProtocolError, SequenceDecision, SequenceWindow, SessionLeasePayload, HEADER_BYTES,
    UDP_PORT,
};

const AUDIO_PACKET: [u8; 40] = [
    0x53, 0x41, 0x42, 0x52, 0x01, 0x01, 0x00, 0x01, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
    0x44, 0x33, 0x22, 0x11, 0x2A, 0x00, 0x00, 0x00, 0xE8, 0x03, 0x00, 0x00, 0x04, 0x00, 0x08, 0x00,
    0xFF, 0xFF, 0x00, 0x00, 0x01, 0x00, 0x02, 0x01,
];

const KEY_PACKET: [u8; 40] = [
    0x53, 0x41, 0x42, 0x52, 0x01, 0x02, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0xD2, 0x04, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00,
    0x03, 0x02, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
];

const LEASE_PACKET: [u8; 44] = [
    0x53, 0x41, 0x42, 0x52, 0x01, 0x03, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xDD, 0xCC, 0xBB, 0xAA, 0x09, 0x00, 0x00, 0x00, 0x88, 0x13, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x00,
    0x01, 0x19, 0xE8, 0x03, 0x36, 0x82, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const BEACON_PACKET: [u8; 48] = [
    0x53, 0x41, 0x42, 0x52, 0x01, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00,
    0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, 0x2A, 0x00, 0x00, 0x00, 0x36, 0x82, 0x01, 0x00,
];

#[test]
fn golden_audio_packet_round_trips_through_public_api() {
    let packet = Packet::decode(&AUDIO_PACKET).expect("golden audio packet must decode");
    assert_eq!(packet.packet_type, PacketType::AudioPcm);
    assert_eq!(packet.session_id, 0x1122_3344);
    assert_eq!(packet.sample_count, 4);
    assert_eq!(packet.encode().expect("encode"), AUDIO_PACKET.to_vec());
}

#[test]
fn golden_key_and_lease_packets_round_trip() {
    let key = Packet::decode(&KEY_PACKET).expect("golden key packet must decode");
    assert_eq!(key.flags, PacketFlags::KEY_STATE_SNAPSHOT);
    let event = KeyEventPayload::decode(key.payload).expect("key payload");
    assert_eq!(event.key, BridgeKey::Home);
    assert_eq!(event.edge, KeyEdge::Snapshot);
    assert_eq!(key.encode().expect("encode"), KEY_PACKET.to_vec());

    let lease = Packet::decode(&LEASE_PACKET).expect("golden lease packet must decode");
    let payload = SessionLeasePayload::decode(lease.payload).expect("lease payload");
    assert_eq!(payload.lease_state, LeaseState::Active);
    assert_eq!(payload.rx_port, UDP_PORT);
    assert!(lease.is_voice_start().expect("voice start"));
    assert_eq!(lease.encode().expect("encode"), LEASE_PACKET.to_vec());
}

#[test]
fn golden_beacon_round_trips_and_is_pc_to_device() {
    let packet = Packet::decode(&BEACON_PACKET).expect("golden beacon packet must decode");
    packet
        .validate_for(Direction::PcToDevice)
        .expect("beacon is PC-to-device");
    let beacon = BeaconPayload::decode(packet.payload).expect("beacon payload");
    assert_eq!(beacon.host_id, 0x1112_1314_1516_1718);
    assert_eq!(beacon.device_info().port, UDP_PORT);
    assert_eq!(packet.encode().expect("encode"), BEACON_PACKET.to_vec());
}

#[test]
fn malformed_packets_return_err_instead_of_panicking() {
    assert_eq!(
        Packet::decode(&AUDIO_PACKET[..HEADER_BYTES - 1]),
        Err(ProtocolError::TruncatedHeader {
            actual: HEADER_BYTES - 1
        })
    );

    let mut wrong_version = AUDIO_PACKET;
    wrong_version[4] = 2;
    assert_eq!(
        Packet::decode(&wrong_version),
        Err(ProtocolError::UnsupportedVersion(2))
    );

    let truncated = &AUDIO_PACKET[..AUDIO_PACKET.len() - 2];
    assert_eq!(
        Packet::decode(truncated),
        Err(ProtocolError::TruncatedPayload {
            declared: 8,
            available: 6
        })
    );
}

#[test]
fn sequence_window_is_usable_from_the_public_api() {
    let mut window = SequenceWindow::new();
    assert_eq!(window.accept(u32::MAX), SequenceDecision::Accepted);
    assert_eq!(window.accept(0), SequenceDecision::Accepted);
    assert_eq!(window.accept(u32::MAX), SequenceDecision::Duplicate);
    window.reset();
    assert_eq!(window.accept(0), SequenceDecision::Accepted);
}
