//! SABR v1 线上编解码。
//!
//! **唯一线上格式**是 `artifacts/research/sayall-rc003-wireless-bridge-plan.md`
//! §5.2–§5.5：32 B 固定公共头（小端）+ 8 种 `packet_type`：
//!
//! | type | code | payload |
//! | --- | ---: | --- |
//! | `AUDIO_PCM` | `0x01` | `i16[]` 小端，`sample_count * 2` 字节 |
//! | `KEY_EVENT` | `0x02` | 8 B（§5.4） |
//! | `SESSION_LEASE` | `0x03` | 12 B（§5.5） |
//! | `HOST_CLAIM` | `0x04` | 16 B |
//! | `HOST_GRANT` | `0x05` | 32 B |
//! | `HEARTBEAT` | `0x06` | 8 B |
//! | `SESSION_RELEASE` | `0x07` | 4 B |
//! | `BEACON` | `0x08` | 16 B |
//!
//! 不要为「HELLO / DEVICE_INFO / VOICE_START / VOICE_END / SESSION_RESET」新增
//! type code；它们只是 [`SemanticEvent`] 层的派生能力：
//!
//! | 语义能力 | 线上来源 |
//! | --- | --- |
//! | `Hello` | `BEACON 0x08` |
//! | `DeviceInfo` | `BEACON 0x08` 身份字段的只读视图（[`DeviceInfo`]） |
//! | `KeyEvent` | `KEY_EVENT 0x02` |
//! | `VoiceStart` | `SESSION_LEASE 0x03`，`lease_state = active` |
//! | `AudioPcm` | `AUDIO_PCM 0x01` |
//! | `VoiceEnd` | `SESSION_RELEASE 0x07`、`SESSION_LEASE lease_state = end`，或带 `SESSION_END` 标志的最后一块 `AUDIO_PCM` |
//! | `SessionReset` | 会话层在 `VoiceEnd` 处理完、generation 递增时构造；没有独立包 |
//!
//! §5 没有 `SESSION_START` 标志：`AUDIO_PCM` 的 `SESSION_END` 只作为结束提示，
//! 开始边界由 `SESSION_LEASE(active, session_id)` 表示。

use crate::wireless_bridge::keymap::{BridgeKey, BRIDGE_KEY_MASK};

/// `"SABR"`，逐字节校验。
pub const SABR_MAGIC: [u8; 4] = *b"SABR";

/// v1 接收端严格接受的版本号。
pub const PROTOCOL_VERSION: u8 = 1;

/// 公共头长度。
pub const HEADER_BYTES: usize = 32;

/// 单个 payload 的上限（§5.2）。
pub const MAX_PAYLOAD_BYTES: usize = 1400;

/// 单个 UDP 报文的上限：32 B 头 + 1400 B payload + 16 B v1.1 认证 tag。
pub const MAX_PACKET_BYTES: usize =
    HEADER_BYTES + MAX_PAYLOAD_BYTES + crate::wireless_bridge::auth::AUTH_TAG_BYTES;

/// v1 唯一的音频格式：16 kHz / mono / s16le。
pub const SAMPLE_RATE_HZ: u32 = 16_000;

/// 建议的每包样本数（15 ms）。
pub const RECOMMENDED_SAMPLES_PER_PACKET: u16 = 240;

/// 每包样本数上限（43.75 ms）。
pub const MAX_SAMPLES_PER_PACKET: u16 = 700;

/// SABR v1 固定 UDP 端口；与 Passport 的 33333 隔离（§5.8）。
pub const UDP_PORT: u16 = 33_334;

/// 重放窗口允许的落后范围（含）。
pub const REPLAY_WINDOW_BEHIND: u32 = 63;

/// 重放窗口允许的跳跃上限。
pub const REPLAY_WINDOW_AHEAD: u32 = 1024;

/// 设备安装级持久身份。设备→PC 填本机值；PC→设备填 0。
pub type BridgeId = u64;

/// 每次语音会话的非零随机值；0 表示无语音会话。
pub type SessionId = u32;

/// 按 `(sender_id, sender_epoch, session_id, packet_type)` 单调递增的序号。
pub type Sequence = u32;

/// 报文方向，用于校验 §5.3 的方向约束。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    DeviceToPc,
    PcToDevice,
}

/// 8 种线上包类型（§5.3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PacketType {
    AudioPcm = 0x01,
    KeyEvent = 0x02,
    SessionLease = 0x03,
    HostClaim = 0x04,
    HostGrant = 0x05,
    Heartbeat = 0x06,
    SessionRelease = 0x07,
    Beacon = 0x08,
}

impl PacketType {
    /// 全部 v1 包类型。
    pub const ALL: [PacketType; 8] = [
        PacketType::AudioPcm,
        PacketType::KeyEvent,
        PacketType::SessionLease,
        PacketType::HostClaim,
        PacketType::HostGrant,
        PacketType::Heartbeat,
        PacketType::SessionRelease,
        PacketType::Beacon,
    ];

    /// 线上 type code。
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// 固定 payload 长度；`AUDIO_PCM` 由 `sample_count` 决定，返回 `None`。
    pub const fn fixed_payload_len(self) -> Option<usize> {
        match self {
            PacketType::AudioPcm => None,
            PacketType::KeyEvent => Some(KeyEventPayload::WIRE_BYTES),
            PacketType::SessionLease => Some(SessionLeasePayload::WIRE_BYTES),
            PacketType::HostClaim => Some(HostClaimPayload::WIRE_BYTES),
            PacketType::HostGrant => Some(HostGrantPayload::WIRE_BYTES),
            PacketType::Heartbeat => Some(HeartbeatPayload::WIRE_BYTES),
            PacketType::SessionRelease => Some(SessionReleasePayload::WIRE_BYTES),
            PacketType::Beacon => Some(BeaconPayload::WIRE_BYTES),
        }
    }

    /// 从线上 type code 还原；未知值返回 `Err`。
    pub fn from_code(code: u8) -> Result<Self, ProtocolError> {
        match code {
            0x01 => Ok(PacketType::AudioPcm),
            0x02 => Ok(PacketType::KeyEvent),
            0x03 => Ok(PacketType::SessionLease),
            0x04 => Ok(PacketType::HostClaim),
            0x05 => Ok(PacketType::HostGrant),
            0x06 => Ok(PacketType::Heartbeat),
            0x07 => Ok(PacketType::SessionRelease),
            0x08 => Ok(PacketType::Beacon),
            other => Err(ProtocolError::UnknownPacketType(other)),
        }
    }
}

/// §5.2 的 `flags` 位。bit6..7 在 v1 保留且必须为 0。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PacketFlags(u8);

impl PacketFlags {
    /// 前包丢失。
    pub const DISCONTINUITY: Self = Self(1 << 0);
    /// 静音块。
    pub const SILENCE: Self = Self(1 << 1);
    /// 租约 ACK。
    pub const LEASE_ACK: Self = Self(1 << 2);
    /// 最后一块音频的结束提示。
    pub const SESSION_END: Self = Self(1 << 3);
    /// `KEY_EVENT` 的绝对按下集合快照。
    pub const KEY_STATE_SNAPSHOT: Self = Self(1 << 4);
    /// v1.1 的 HMAC tag 存在；v1 不支持。
    pub const AUTH_TAG_PRESENT: Self = Self(1 << 5);

    const RESERVED_MASK: u8 = 0b1100_0000;

    /// 从原始字节构造；保留位非零返回 `Err`。
    pub const fn from_bits(bits: u8) -> Result<Self, ProtocolError> {
        if bits & Self::RESERVED_MASK != 0 {
            return Err(ProtocolError::ReservedFlags(bits));
        }
        Ok(Self(bits))
    }

    /// 原始字节。
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// 是否包含全部 `other` 位。
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// 是否没有任何标志。
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl core::ops::BitOr for PacketFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

/// §5.2 的 `sample_format`。v1 只接受 `None` 与 PCM s16le/16k/mono。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SampleFormat {
    None = 0x00,
    PcmS16Le16kMono = 0x01,
    /// v2 预留；v1 解码直接拒绝。
    ImaAdpcm = 0x02,
}

impl SampleFormat {
    /// 线上编码。
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// 解析 v1 允许的格式；`0x02` 与未知值均返回 `Err`。
    pub fn from_code(code: u8) -> Result<Self, ProtocolError> {
        match code {
            0x00 => Ok(SampleFormat::None),
            0x01 => Ok(SampleFormat::PcmS16Le16kMono),
            other => Err(ProtocolError::UnsupportedSampleFormat(other)),
        }
    }
}

/// `KEY_EVENT.edge`（§5.4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyEdge {
    Release = 0,
    Press = 1,
    Snapshot = 2,
}

impl KeyEdge {
    /// 线上编码。
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// 解析边沿；只接受 0..=2。
    pub fn from_code(code: u8) -> Result<Self, ProtocolError> {
        match code {
            0 => Ok(KeyEdge::Release),
            1 => Ok(KeyEdge::Press),
            2 => Ok(KeyEdge::Snapshot),
            other => Err(ProtocolError::InvalidKeyEdge(other)),
        }
    }
}

/// `SESSION_LEASE.lease_state`（§5.5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum LeaseState {
    /// 结束或空闲。
    End = 0x00,
    Active = 0x01,
    Renew = 0x02,
}

impl LeaseState {
    /// 线上编码。
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// 解析租约状态；只接受 0..=2。
    pub fn from_code(code: u8) -> Result<Self, ProtocolError> {
        match code {
            0x00 => Ok(LeaseState::End),
            0x01 => Ok(LeaseState::Active),
            0x02 => Ok(LeaseState::Renew),
            other => Err(ProtocolError::InvalidLeaseState(other)),
        }
    }
}

/// `SESSION_RELEASE.reason`（§5.3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReleaseReason {
    Normal = 0,
    LeaseExpired = 1,
    AudioFailure = 2,
    HostSwitch = 3,
    DeviceBusy = 4,
    ProtocolError = 5,
}

impl ReleaseReason {
    /// 线上编码。
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// 解析结束原因；只接受 0..=5。
    pub fn from_code(code: u8) -> Result<Self, ProtocolError> {
        match code {
            0 => Ok(ReleaseReason::Normal),
            1 => Ok(ReleaseReason::LeaseExpired),
            2 => Ok(ReleaseReason::AudioFailure),
            3 => Ok(ReleaseReason::HostSwitch),
            4 => Ok(ReleaseReason::DeviceBusy),
            5 => Ok(ReleaseReason::ProtocolError),
            other => Err(ProtocolError::InvalidReleaseReason(other)),
        }
    }
}

/// `KEY_EVENT` payload（8 B，§5.4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyEventPayload {
    pub key: BridgeKey,
    pub edge: KeyEdge,
    /// 应用该边沿后的绝对按下集合；只使用低 13 位。
    pub pressed_mask: u32,
}

impl KeyEventPayload {
    pub const WIRE_BYTES: usize = 8;

    /// 解析并校验 key_code / edge / 保留位 / mask 一致性。
    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::WIRE_BYTES {
            return Err(ProtocolError::InvalidPayloadLength {
                packet_type: PacketType::KeyEvent,
                expected: Self::WIRE_BYTES,
                actual: payload.len(),
            });
        }
        let key_code = payload[0];
        let key = BridgeKey::from_code(key_code).ok_or(ProtocolError::InvalidKeyCode(key_code))?;
        let edge = KeyEdge::from_code(payload[1])?;
        let reserved = le_u16(payload, 2).ok_or(ProtocolError::NonZeroReserved)?;
        if reserved != 0 {
            return Err(ProtocolError::NonZeroReserved);
        }
        let pressed_mask = le_u32(payload, 4).ok_or(ProtocolError::NonZeroReserved)?;
        if pressed_mask & !BRIDGE_KEY_MASK != 0 {
            return Err(ProtocolError::ReservedPressedMask(pressed_mask));
        }
        let bit = key.bit();
        match edge {
            KeyEdge::Release if pressed_mask & bit != 0 => {
                return Err(ProtocolError::InconsistentKeyMask { edge, key_code });
            }
            KeyEdge::Press if pressed_mask & bit == 0 => {
                return Err(ProtocolError::InconsistentKeyMask { edge, key_code });
            }
            _ => {}
        }
        Ok(Self {
            key,
            edge,
            pressed_mask,
        })
    }

    /// 编码；非法组合返回 `Err`，不 panic。
    pub fn encode(&self) -> Result<[u8; Self::WIRE_BYTES], ProtocolError> {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0] = self.key.code();
        out[1] = self.edge.code();
        out[4..8].copy_from_slice(&self.pressed_mask.to_le_bytes());
        Self::decode(&out)?;
        Ok(out)
    }
}

/// `SESSION_LEASE` payload（12 B，§5.5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLeasePayload {
    pub lease_state: LeaseState,
    pub status_bits: u8,
    pub lease_ttl_ms: u16,
    pub rx_port: u16,
    pub lease_epoch: u32,
}

impl SessionLeasePayload {
    pub const WIRE_BYTES: usize = 12;

    /// 解析并校验保留位。
    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::WIRE_BYTES {
            return Err(ProtocolError::InvalidPayloadLength {
                packet_type: PacketType::SessionLease,
                expected: Self::WIRE_BYTES,
                actual: payload.len(),
            });
        }
        let lease_state = LeaseState::from_code(payload[0])?;
        let status_bits = payload[1];
        let lease_ttl_ms = le_u16(payload, 2).ok_or(ProtocolError::NonZeroReserved)?;
        let rx_port = le_u16(payload, 4).ok_or(ProtocolError::NonZeroReserved)?;
        let lease_epoch = le_u32(payload, 6).ok_or(ProtocolError::NonZeroReserved)?;
        let reserved = le_u16(payload, 10).ok_or(ProtocolError::NonZeroReserved)?;
        if reserved != 0 {
            return Err(ProtocolError::NonZeroReserved);
        }
        Ok(Self {
            lease_state,
            status_bits,
            lease_ttl_ms,
            rx_port,
            lease_epoch,
        })
    }

    /// 编码；保留位恒为 0。
    pub fn encode(&self) -> Result<[u8; Self::WIRE_BYTES], ProtocolError> {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0] = self.lease_state.code();
        out[1] = self.status_bits;
        out[2..4].copy_from_slice(&self.lease_ttl_ms.to_le_bytes());
        out[4..6].copy_from_slice(&self.rx_port.to_le_bytes());
        out[6..10].copy_from_slice(&self.lease_epoch.to_le_bytes());
        Self::decode(&out)?;
        Ok(out)
    }
}

/// `HOST_CLAIM` payload（16 B，§5.3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostClaimPayload {
    pub boot_epoch: u32,
    pub nonce: u64,
    pub caps: u16,
    pub rssi: i8,
}

impl HostClaimPayload {
    pub const WIRE_BYTES: usize = 16;

    /// 解析并校验保留位。
    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::WIRE_BYTES {
            return Err(ProtocolError::InvalidPayloadLength {
                packet_type: PacketType::HostClaim,
                expected: Self::WIRE_BYTES,
                actual: payload.len(),
            });
        }
        if payload[15] != 0 {
            return Err(ProtocolError::NonZeroReserved);
        }
        Ok(Self {
            boot_epoch: le_u32(payload, 0).ok_or(ProtocolError::NonZeroReserved)?,
            nonce: le_u64(payload, 4).ok_or(ProtocolError::NonZeroReserved)?,
            caps: le_u16(payload, 12).ok_or(ProtocolError::NonZeroReserved)?,
            rssi: payload[14] as i8,
        })
    }

    /// 编码；保留位恒为 0。
    pub fn encode(&self) -> Result<[u8; Self::WIRE_BYTES], ProtocolError> {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0..4].copy_from_slice(&self.boot_epoch.to_le_bytes());
        out[4..12].copy_from_slice(&self.nonce.to_le_bytes());
        out[12..14].copy_from_slice(&self.caps.to_le_bytes());
        out[14] = self.rssi as u8;
        Self::decode(&out)?;
        Ok(out)
    }
}

/// `HOST_GRANT` payload（32 B，§5.3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostGrantPayload {
    pub nonce_echo: u64,
    pub host_id: u64,
    pub host_epoch: u32,
    pub lease_epoch: u32,
    pub lease_ttl_ms: u16,
    pub rx_port: u16,
    pub status_bits: u8,
}

impl HostGrantPayload {
    pub const WIRE_BYTES: usize = 32;

    /// 解析并校验 `reserved[3]`。
    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::WIRE_BYTES {
            return Err(ProtocolError::InvalidPayloadLength {
                packet_type: PacketType::HostGrant,
                expected: Self::WIRE_BYTES,
                actual: payload.len(),
            });
        }
        if payload[29..32].iter().any(|byte| *byte != 0) {
            return Err(ProtocolError::NonZeroReserved);
        }
        Ok(Self {
            nonce_echo: le_u64(payload, 0).ok_or(ProtocolError::NonZeroReserved)?,
            host_id: le_u64(payload, 8).ok_or(ProtocolError::NonZeroReserved)?,
            host_epoch: le_u32(payload, 16).ok_or(ProtocolError::NonZeroReserved)?,
            lease_epoch: le_u32(payload, 20).ok_or(ProtocolError::NonZeroReserved)?,
            lease_ttl_ms: le_u16(payload, 24).ok_or(ProtocolError::NonZeroReserved)?,
            rx_port: le_u16(payload, 26).ok_or(ProtocolError::NonZeroReserved)?,
            status_bits: payload[28],
        })
    }

    /// 编码；`reserved[3]` 恒为 0。
    pub fn encode(&self) -> Result<[u8; Self::WIRE_BYTES], ProtocolError> {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0..8].copy_from_slice(&self.nonce_echo.to_le_bytes());
        out[8..16].copy_from_slice(&self.host_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.host_epoch.to_le_bytes());
        out[20..24].copy_from_slice(&self.lease_epoch.to_le_bytes());
        out[24..26].copy_from_slice(&self.lease_ttl_ms.to_le_bytes());
        out[26..28].copy_from_slice(&self.rx_port.to_le_bytes());
        out[28] = self.status_bits;
        Self::decode(&out)?;
        Ok(out)
    }
}

/// `HEARTBEAT` payload（8 B，§5.3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatPayload {
    pub lease_epoch: u32,
    pub last_audio_seq: u32,
}

impl HeartbeatPayload {
    pub const WIRE_BYTES: usize = 8;

    /// 解析。
    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::WIRE_BYTES {
            return Err(ProtocolError::InvalidPayloadLength {
                packet_type: PacketType::Heartbeat,
                expected: Self::WIRE_BYTES,
                actual: payload.len(),
            });
        }
        Ok(Self {
            lease_epoch: le_u32(payload, 0).ok_or(ProtocolError::NonZeroReserved)?,
            last_audio_seq: le_u32(payload, 4).ok_or(ProtocolError::NonZeroReserved)?,
        })
    }

    /// 编码。
    pub fn encode(&self) -> [u8; Self::WIRE_BYTES] {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0..4].copy_from_slice(&self.lease_epoch.to_le_bytes());
        out[4..8].copy_from_slice(&self.last_audio_seq.to_le_bytes());
        out
    }
}

/// `SESSION_RELEASE` payload（4 B，§5.3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionReleasePayload {
    pub reason: ReleaseReason,
}

impl SessionReleasePayload {
    pub const WIRE_BYTES: usize = 4;

    /// 解析并校验 `reserved[3]`。
    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::WIRE_BYTES {
            return Err(ProtocolError::InvalidPayloadLength {
                packet_type: PacketType::SessionRelease,
                expected: Self::WIRE_BYTES,
                actual: payload.len(),
            });
        }
        if payload[1..4].iter().any(|byte| *byte != 0) {
            return Err(ProtocolError::NonZeroReserved);
        }
        Ok(Self {
            reason: ReleaseReason::from_code(payload[0])?,
        })
    }

    /// 编码；`reserved[3]` 恒为 0。
    pub fn encode(&self) -> [u8; Self::WIRE_BYTES] {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0] = self.reason.code();
        out
    }
}

/// `BEACON` payload（16 B，§5.3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeaconPayload {
    pub host_id: u64,
    pub host_epoch: u32,
    pub port: u16,
    pub status_bits: u8,
}

impl BeaconPayload {
    pub const WIRE_BYTES: usize = 16;

    /// 解析并校验保留位。
    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        if payload.len() != Self::WIRE_BYTES {
            return Err(ProtocolError::InvalidPayloadLength {
                packet_type: PacketType::Beacon,
                expected: Self::WIRE_BYTES,
                actual: payload.len(),
            });
        }
        if payload[15] != 0 {
            return Err(ProtocolError::NonZeroReserved);
        }
        Ok(Self {
            host_id: le_u64(payload, 0).ok_or(ProtocolError::NonZeroReserved)?,
            host_epoch: le_u32(payload, 8).ok_or(ProtocolError::NonZeroReserved)?,
            port: le_u16(payload, 12).ok_or(ProtocolError::NonZeroReserved)?,
            status_bits: payload[14],
        })
    }

    /// 编码；保留位恒为 0。
    pub fn encode(&self) -> Result<[u8; Self::WIRE_BYTES], ProtocolError> {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0..8].copy_from_slice(&self.host_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.host_epoch.to_le_bytes());
        out[12..14].copy_from_slice(&self.port.to_le_bytes());
        out[14] = self.status_bits;
        Self::decode(&out)?;
        Ok(out)
    }

    /// `BEACON` 身份字段的只读视图。
    pub fn device_info(&self) -> DeviceInfo {
        DeviceInfo {
            host_id: self.host_id,
            host_epoch: self.host_epoch,
            port: self.port,
            status_bits: self.status_bits,
        }
    }
}

/// 一个已解析的 SABR v1 报文。`payload` 借用输入缓冲区。
///
/// v1.1 认证包的 16 B tag 单独保存在 `auth_tag`，不计入 `payload` 与
/// `payload_length`；无 `AUTH_TAG_PRESENT` 的 v1 包该字段为 `None`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    pub packet_type: PacketType,
    pub flags: PacketFlags,
    pub sample_format: SampleFormat,
    pub bridge_id: BridgeId,
    pub session_id: SessionId,
    pub sequence: Sequence,
    pub timestamp: u32,
    pub sample_count: u16,
    pub payload: &'a [u8],
    /// v1.1 HMAC-SHA256 左截断 tag（16 B）；v1 包为 `None`。
    pub auth_tag: Option<&'a [u8]>,
}

impl<'a> Packet<'a> {
    /// 构造报文；不做校验，编码/`validate` 时才校验。
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        packet_type: PacketType,
        flags: PacketFlags,
        sample_format: SampleFormat,
        bridge_id: BridgeId,
        session_id: SessionId,
        sequence: Sequence,
        timestamp: u32,
        sample_count: u16,
        payload: &'a [u8],
    ) -> Self {
        Self {
            packet_type,
            flags,
            sample_format,
            bridge_id,
            session_id,
            sequence,
            timestamp,
            sample_count,
            payload,
            auth_tag: None,
        }
    }

    /// 解析一个完整 UDP payload。所有失败路径都返回 `Err`，不 panic。
    ///
    /// v1.1 长度规则（先于任何 MAC 计算执行）：
    /// * `AUTH_TAG_PRESENT` 置位时必须精确等于 `32 + payload_length + 16`；
    /// * 未置位时仍精确等于 `32 + payload_length`（v1 兼容）。
    ///
    /// flag 置位但尾随字节不是 16 B（0/15/17 …）返回
    /// [`ProtocolError::InvalidAuthTagLength`]；未置位时的尾随字节仍是
    /// [`ProtocolError::TrailingBytes`]。
    pub fn decode(buf: &'a [u8]) -> Result<Self, ProtocolError> {
        if buf.len() < HEADER_BYTES {
            return Err(ProtocolError::TruncatedHeader { actual: buf.len() });
        }
        if buf.get(..4) != Some(&SABR_MAGIC[..]) {
            return Err(ProtocolError::BadMagic);
        }
        let version = buf[4];
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let packet_type = PacketType::from_code(buf[5])?;
        let flags = PacketFlags::from_bits(buf[6])?;
        let sample_format = SampleFormat::from_code(buf[7])?;
        let bridge_id =
            le_u64(buf, 8).ok_or(ProtocolError::TruncatedHeader { actual: buf.len() })?;
        let session_id =
            le_u32(buf, 16).ok_or(ProtocolError::TruncatedHeader { actual: buf.len() })?;
        let sequence =
            le_u32(buf, 20).ok_or(ProtocolError::TruncatedHeader { actual: buf.len() })?;
        let timestamp =
            le_u32(buf, 24).ok_or(ProtocolError::TruncatedHeader { actual: buf.len() })?;
        let sample_count =
            le_u16(buf, 28).ok_or(ProtocolError::TruncatedHeader { actual: buf.len() })?;
        let payload_length =
            le_u16(buf, 30).ok_or(ProtocolError::TruncatedHeader { actual: buf.len() })?;

        if usize::from(payload_length) > MAX_PAYLOAD_BYTES {
            return Err(ProtocolError::PayloadTooLarge(usize::from(payload_length)));
        }
        let payload_end = HEADER_BYTES + usize::from(payload_length);
        if buf.len() < payload_end {
            return Err(ProtocolError::TruncatedPayload {
                declared: payload_length,
                available: buf.len() - HEADER_BYTES,
            });
        }

        let auth_tag = if flags.contains(PacketFlags::AUTH_TAG_PRESENT) {
            let actual = buf.len() - payload_end;
            if actual != crate::wireless_bridge::auth::AUTH_TAG_BYTES {
                return Err(ProtocolError::InvalidAuthTagLength {
                    expected: crate::wireless_bridge::auth::AUTH_TAG_BYTES,
                    actual,
                });
            }
            Some(&buf[payload_end..payload_end + crate::wireless_bridge::auth::AUTH_TAG_BYTES])
        } else {
            if buf.len() > payload_end {
                return Err(ProtocolError::TrailingBytes {
                    declared: payload_length,
                    actual: buf.len() - HEADER_BYTES,
                });
            }
            None
        };

        let packet = Self {
            packet_type,
            flags,
            sample_format,
            bridge_id,
            session_id,
            sequence,
            timestamp,
            sample_count,
            payload: &buf[HEADER_BYTES..payload_end],
            auth_tag,
        };
        packet.validate()?;
        Ok(packet)
    }

    /// 校验头字段与 payload 的语义；不依赖方向。
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.payload.len() > MAX_PAYLOAD_BYTES {
            return Err(ProtocolError::PayloadTooLarge(self.payload.len()));
        }
        let tagged = self.flags.contains(PacketFlags::AUTH_TAG_PRESENT);
        match (tagged, self.auth_tag) {
            (true, Some(tag)) if tag.len() == crate::wireless_bridge::auth::AUTH_TAG_BYTES => {}
            (true, _) => {
                return Err(ProtocolError::InvalidAuthTagLength {
                    expected: crate::wireless_bridge::auth::AUTH_TAG_BYTES,
                    actual: self.auth_tag.map_or(0, <[u8]>::len),
                })
            }
            (false, Some(tag)) => {
                return Err(ProtocolError::InvalidAuthTagLength {
                    expected: 0,
                    actual: tag.len(),
                })
            }
            (false, None) => {}
        }

        if self.packet_type == PacketType::AudioPcm {
            if self.sample_format != SampleFormat::PcmS16Le16kMono {
                return Err(ProtocolError::AudioFormatRequired);
            }
            if self.session_id == 0 {
                return Err(ProtocolError::ZeroSessionId {
                    packet_type: self.packet_type,
                });
            }
            if self.sample_count == 0 || self.sample_count > MAX_SAMPLES_PER_PACKET {
                return Err(ProtocolError::InvalidSampleCount(self.sample_count));
            }
            let expected_bytes = usize::from(self.sample_count) * 2;
            if self.payload.len() != expected_bytes {
                return Err(ProtocolError::SampleCountMismatch {
                    sample_count: self.sample_count,
                    payload_bytes: self.payload.len(),
                });
            }
            return Ok(());
        }

        if self.sample_format != SampleFormat::None || self.sample_count != 0 {
            return Err(ProtocolError::UnexpectedAudioFields);
        }
        let Some(expected) = self.packet_type.fixed_payload_len() else {
            return Err(ProtocolError::UnexpectedAudioFields);
        };
        if self.payload.len() != expected {
            return Err(ProtocolError::InvalidPayloadLength {
                packet_type: self.packet_type,
                expected,
                actual: self.payload.len(),
            });
        }
        self.packet_type
            .validate_payload(self.payload, self.session_id)
    }

    /// 在 `validate` 之上校验 §5.3 的方向约束与 §5.2 的 `bridge_id` 规则。
    pub fn validate_for(&self, direction: Direction) -> Result<(), ProtocolError> {
        self.validate()?;
        let allowed = match direction {
            Direction::DeviceToPc => matches!(
                self.packet_type,
                PacketType::AudioPcm
                    | PacketType::KeyEvent
                    | PacketType::SessionLease
                    | PacketType::HostClaim
                    | PacketType::Heartbeat
                    | PacketType::SessionRelease
            ),
            Direction::PcToDevice => matches!(
                self.packet_type,
                PacketType::SessionLease
                    | PacketType::HostGrant
                    | PacketType::Heartbeat
                    | PacketType::SessionRelease
                    | PacketType::Beacon
            ),
        };
        if !allowed {
            return Err(ProtocolError::WrongDirection {
                packet_type: self.packet_type,
                direction,
            });
        }
        if direction == Direction::PcToDevice && self.bridge_id != 0 {
            return Err(ProtocolError::NonZeroPcBridgeId);
        }
        Ok(())
    }

    /// 编码为完整 UDP payload；非法报文返回 `Err`。
    ///
    /// 若 `auth_tag` 为 `Some`（只可能来自解码或显式构造的 v1.1 报文），tag
    /// 原样追加在 payload 之后，`payload_length` 仍只表示 payload 字节数。
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let payload_length = u16::try_from(self.payload.len())
            .map_err(|_| ProtocolError::PayloadTooLarge(self.payload.len()))?;
        let tag_len = self.auth_tag.map_or(0, <[u8]>::len);
        let mut out = Vec::with_capacity(HEADER_BYTES + self.payload.len() + tag_len);
        out.extend_from_slice(&SABR_MAGIC);
        out.push(PROTOCOL_VERSION);
        out.push(self.packet_type.code());
        out.push(self.flags.bits());
        out.push(self.sample_format.code());
        out.extend_from_slice(&self.bridge_id.to_le_bytes());
        out.extend_from_slice(&self.session_id.to_le_bytes());
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.sample_count.to_le_bytes());
        out.extend_from_slice(&payload_length.to_le_bytes());
        out.extend_from_slice(self.payload);
        if let Some(tag) = self.auth_tag {
            out.extend_from_slice(tag);
        }
        Ok(out)
    }

    /// 是否为一次新语音会话的开始（`SESSION_LEASE active`）。
    pub fn is_voice_start(&self) -> Result<bool, ProtocolError> {
        self.validate()?;
        if self.packet_type != PacketType::SessionLease {
            return Ok(false);
        }
        Ok(SessionLeasePayload::decode(self.payload)?.lease_state == LeaseState::Active)
    }

    /// 是否为结束信号（§5.6 的三种等价信号之一）。
    pub fn is_voice_end(&self) -> Result<bool, ProtocolError> {
        self.validate()?;
        match self.packet_type {
            PacketType::SessionRelease => Ok(true),
            PacketType::SessionLease => {
                Ok(SessionLeasePayload::decode(self.payload)?.lease_state == LeaseState::End)
            }
            PacketType::AudioPcm => Ok(self.flags.contains(PacketFlags::SESSION_END)),
            _ => Ok(false),
        }
    }
}

impl PacketType {
    fn validate_payload(self, payload: &[u8], session_id: SessionId) -> Result<(), ProtocolError> {
        match self {
            PacketType::AudioPcm => Ok(()),
            PacketType::KeyEvent => {
                KeyEventPayload::decode(payload)?;
                Ok(())
            }
            PacketType::SessionLease => {
                let lease = SessionLeasePayload::decode(payload)?;
                if lease.lease_state == LeaseState::Active && session_id == 0 {
                    return Err(ProtocolError::ZeroSessionId { packet_type: self });
                }
                Ok(())
            }
            PacketType::HostClaim => {
                HostClaimPayload::decode(payload)?;
                Ok(())
            }
            PacketType::HostGrant => {
                HostGrantPayload::decode(payload)?;
                Ok(())
            }
            PacketType::Heartbeat => {
                HeartbeatPayload::decode(payload)?;
                Ok(())
            }
            PacketType::SessionRelease => {
                SessionReleasePayload::decode(payload)?;
                Ok(())
            }
            PacketType::Beacon => {
                BeaconPayload::decode(payload)?;
                Ok(())
            }
        }
    }
}

/// `BEACON` 身份字段的只读视图；不是独立线上包。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceInfo {
    pub host_id: u64,
    pub host_epoch: u32,
    pub port: u16,
    pub status_bits: u8,
}

/// `Hello`：由 `BEACON 0x08` 派生。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelloEvent {
    pub info: DeviceInfo,
}

impl HelloEvent {
    /// `DeviceInfo` 视图。
    pub const fn device_info(&self) -> DeviceInfo {
        self.info
    }
}

/// `AudioPcm`：由 `AUDIO_PCM 0x01` 派生；`samples` 是原始 s16le 字节。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioPcmEvent<'a> {
    pub session_id: SessionId,
    pub sequence: Sequence,
    pub timestamp: u32,
    pub flags: PacketFlags,
    pub samples: &'a [u8],
}

impl AudioPcmEvent<'_> {
    /// 样本数。
    pub fn sample_count(&self) -> usize {
        self.samples.len() / 2
    }

    /// 按小端解码为 i16 序列。
    pub fn samples_i16(&self) -> impl Iterator<Item = i16> + '_ {
        self.samples
            .chunks_exact(2)
            .map(|chunk| i16::from_le_bytes([chunk[0], chunk[1]]))
    }
}

/// `VoiceStart`：由 `SESSION_LEASE active` 派生。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceStartEvent {
    pub session_id: SessionId,
    pub lease_epoch: u32,
    pub status_bits: u8,
    pub lease_ttl_ms: u16,
    pub rx_port: u16,
}

/// 结束信号的来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceEndSignal {
    SessionRelease,
    LeaseEnd,
    AudioSessionEnd,
}

/// `VoiceEnd`：由 `SESSION_RELEASE`、`SESSION_LEASE end` 或
/// 带 `SESSION_END` 标志的 `AUDIO_PCM` 派生。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceEndEvent {
    pub session_id: SessionId,
    pub reason: Option<ReleaseReason>,
    pub signal: VoiceEndSignal,
}

impl VoiceEndEvent {
    /// 如果该 `AUDIO_PCM` 带 `SESSION_END` 标志，返回结束事件。
    pub fn from_audio(packet: &Packet<'_>) -> Result<Option<Self>, ProtocolError> {
        if packet.packet_type != PacketType::AudioPcm {
            return Ok(None);
        }
        packet.validate()?;
        if !packet.flags.contains(PacketFlags::SESSION_END) {
            return Ok(None);
        }
        Ok(Some(Self {
            session_id: packet.session_id,
            reason: None,
            signal: VoiceEndSignal::AudioSessionEnd,
        }))
    }
}

/// `SessionReset`：会话层在 `VoiceEnd` 处理完、generation 递增时构造。
/// **没有独立的线上包**。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionReset {
    pub session_id: SessionId,
}

impl SessionReset {
    /// 会话边界事件。
    pub const fn after(end: &VoiceEndEvent) -> Self {
        Self {
            session_id: end.session_id,
        }
    }
}

/// 语义事件层：纯派生，不上线。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticEvent<'a> {
    Hello(HelloEvent),
    KeyEvent(KeyEventPayload),
    VoiceStart(VoiceStartEvent),
    AudioPcm(AudioPcmEvent<'a>),
    VoiceEnd(VoiceEndEvent),
    SessionReset(SessionReset),
}

impl<'a> SemanticEvent<'a> {
    /// 从已校验的报文派生一个语义事件。
    ///
    /// `SessionReset` 不会从这里返回：它由会话层在 `VoiceEnd` 之后构造。
    /// 带 `SESSION_END` 的 `AUDIO_PCM` 仍返回 `AudioPcm`，调用方应同时用
    /// [`VoiceEndEvent::from_audio`] 或 [`Packet::is_voice_end`] 处理结束边界。
    pub fn from_packet(packet: &Packet<'a>) -> Result<Option<Self>, ProtocolError> {
        packet.validate()?;
        let event = match packet.packet_type {
            PacketType::Beacon => Some(Self::Hello(HelloEvent {
                info: BeaconPayload::decode(packet.payload)?.device_info(),
            })),
            PacketType::KeyEvent => Some(Self::KeyEvent(KeyEventPayload::decode(packet.payload)?)),
            PacketType::SessionLease => {
                let lease = SessionLeasePayload::decode(packet.payload)?;
                match lease.lease_state {
                    LeaseState::Active => Some(Self::VoiceStart(VoiceStartEvent {
                        session_id: packet.session_id,
                        lease_epoch: lease.lease_epoch,
                        status_bits: lease.status_bits,
                        lease_ttl_ms: lease.lease_ttl_ms,
                        rx_port: lease.rx_port,
                    })),
                    LeaseState::End => Some(Self::VoiceEnd(VoiceEndEvent {
                        session_id: packet.session_id,
                        reason: None,
                        signal: VoiceEndSignal::LeaseEnd,
                    })),
                    LeaseState::Renew => None,
                }
            }
            PacketType::AudioPcm => Some(Self::AudioPcm(AudioPcmEvent {
                session_id: packet.session_id,
                sequence: packet.sequence,
                timestamp: packet.timestamp,
                flags: packet.flags,
                samples: packet.payload,
            })),
            PacketType::SessionRelease => Some(Self::VoiceEnd(VoiceEndEvent {
                session_id: packet.session_id,
                reason: Some(SessionReleasePayload::decode(packet.payload)?.reason),
                signal: VoiceEndSignal::SessionRelease,
            })),
            PacketType::HostClaim | PacketType::HostGrant | PacketType::Heartbeat => None,
        };
        Ok(event)
    }
}

/// 重放窗口键（§5.7）：设备→PC 用 `(bridge_id, boot_epoch, ...)`，
/// PC→设备用 `(host_id, host_epoch, ...)`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReplayKey {
    pub sender_id: u64,
    pub sender_epoch: u32,
    pub session_id: SessionId,
    pub packet_type: PacketType,
}

impl ReplayKey {
    /// 设备→PC 窗口键。
    pub const fn device(
        bridge_id: BridgeId,
        boot_epoch: u32,
        session_id: SessionId,
        packet_type: PacketType,
    ) -> Self {
        Self {
            sender_id: bridge_id,
            sender_epoch: boot_epoch,
            session_id,
            packet_type,
        }
    }

    /// PC→设备窗口键；`bridge_id` 恒为 0，不参与。
    pub const fn host(
        host_id: u64,
        host_epoch: u32,
        session_id: SessionId,
        packet_type: PacketType,
    ) -> Self {
        Self {
            sender_id: host_id,
            sender_epoch: host_epoch,
            session_id,
            packet_type,
        }
    }
}

/// 单个窗口的序号判定结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceDecision {
    Accepted,
    Duplicate,
    TooOld,
    TooFarAhead,
}

/// §5.7 的 u32 序号窗口，支持回绕。
#[derive(Debug, Clone, Default)]
pub struct SequenceWindow {
    highest: Option<Sequence>,
    seen: u64,
}

impl SequenceWindow {
    /// 新窗口；第一次 `accept` 接受任意序号。
    pub const fn new() -> Self {
        Self {
            highest: None,
            seen: 0,
        }
    }

    /// claim/grant 重置窗口；重置后允许从 0 重新开始。
    pub fn reset(&mut self) {
        self.highest = None;
        self.seen = 0;
    }

    /// 当前已接受的最高序号。
    pub const fn highest(&self) -> Option<Sequence> {
        self.highest
    }

    /// 判定并更新窗口：
    /// - `[highest-63, highest]` 内未见的序号可接受；
    /// - `highest+1..=highest+1024` 可接受；
    /// - 重复、过旧、跳跃过大均拒绝。
    pub fn accept(&mut self, sequence: Sequence) -> SequenceDecision {
        let Some(highest) = self.highest else {
            self.highest = Some(sequence);
            self.seen = 1;
            return SequenceDecision::Accepted;
        };

        let diff = sequence.wrapping_sub(highest);
        if diff == 0 {
            return SequenceDecision::Duplicate;
        }

        if diff < 0x8000_0000 {
            if diff > REPLAY_WINDOW_AHEAD {
                return SequenceDecision::TooFarAhead;
            }
            self.seen = if diff >= 64 { 0 } else { self.seen << diff };
            self.seen |= 1;
            self.highest = Some(sequence);
            return SequenceDecision::Accepted;
        }

        let behind = highest.wrapping_sub(sequence);
        if behind > REPLAY_WINDOW_BEHIND {
            return SequenceDecision::TooOld;
        }
        let bit = 1u64 << behind;
        if self.seen & bit != 0 {
            return SequenceDecision::Duplicate;
        }
        self.seen |= bit;
        SequenceDecision::Accepted
    }
}

/// 编解码错误。所有变体都是可匹配的结构化原因，不包含动态字符串。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProtocolError {
    #[error("packet shorter than {HEADER_BYTES}-byte header: {actual}")]
    TruncatedHeader { actual: usize },
    #[error("bad magic: expected \"SABR\"")]
    BadMagic,
    #[error("unsupported SABR version {0}")]
    UnsupportedVersion(u8),
    #[error("unknown packet type 0x{0:02X}")]
    UnknownPacketType(u8),
    #[error("reserved flag bits set: 0x{0:02X}")]
    ReservedFlags(u8),
    #[error("unsupported sample format 0x{0:02X}")]
    UnsupportedSampleFormat(u8),
    #[error("payload length {0} exceeds {MAX_PAYLOAD_BYTES}")]
    PayloadTooLarge(usize),
    #[error("truncated payload: declared {declared}, available {available}")]
    TruncatedPayload { declared: u16, available: usize },
    #[error("trailing bytes after payload: declared {declared}, actual {actual}")]
    TrailingBytes { declared: u16, actual: usize },
    #[error("invalid authentication tag length: expected {expected}, actual {actual}")]
    InvalidAuthTagLength { expected: usize, actual: usize },
    #[error("invalid payload length for {packet_type:?}: expected {expected}, actual {actual}")]
    InvalidPayloadLength {
        packet_type: PacketType,
        expected: usize,
        actual: usize,
    },
    #[error("sample_count {sample_count} does not match {payload_bytes} payload bytes")]
    SampleCountMismatch {
        sample_count: u16,
        payload_bytes: usize,
    },
    #[error("audio sample_count {0} is outside 1..=700")]
    InvalidSampleCount(u16),
    #[error("non-audio packet must use sample_format none and sample_count 0")]
    UnexpectedAudioFields,
    #[error("audio packet requires PCM s16le/16 kHz/mono")]
    AudioFormatRequired,
    #[error("{packet_type:?} requires a non-zero session_id")]
    ZeroSessionId { packet_type: PacketType },
    #[error("reserved field is not zero")]
    NonZeroReserved,
    #[error("invalid key code {0}")]
    InvalidKeyCode(u8),
    #[error("invalid key edge {0}")]
    InvalidKeyEdge(u8),
    #[error("key edge {edge:?} contradicts pressed_mask bit {key_code}")]
    InconsistentKeyMask { edge: KeyEdge, key_code: u8 },
    #[error("pressed_mask has reserved bits set: 0x{0:08X}")]
    ReservedPressedMask(u32),
    #[error("invalid lease state {0}")]
    InvalidLeaseState(u8),
    #[error("invalid release reason {0}")]
    InvalidReleaseReason(u8),
    #[error("packet type {packet_type:?} is not valid for {direction:?}")]
    WrongDirection {
        packet_type: PacketType,
        direction: Direction,
    },
    #[error("PC-to-device packets must carry bridge_id 0")]
    NonZeroPcBridgeId,
}

fn le_u16(buf: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(buf.get(at..at + 2)?.try_into().ok()?))
}

fn le_u32(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

fn le_u64(buf: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(buf.get(at..at + 8)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUDIO_PACKET: [u8; 40] = [
        0x53, 0x41, 0x42, 0x52, 0x01, 0x01, 0x00, 0x01, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02,
        0x01, 0x44, 0x33, 0x22, 0x11, 0x2A, 0x00, 0x00, 0x00, 0xE8, 0x03, 0x00, 0x00, 0x04, 0x00,
        0x08, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x01, 0x00, 0x02, 0x01,
    ];

    const KEY_PACKET: [u8; 40] = [
        0x53, 0x41, 0x42, 0x52, 0x01, 0x02, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0xD2, 0x04, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x02, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
    ];

    const LEASE_PACKET: [u8; 44] = [
        0x53, 0x41, 0x42, 0x52, 0x01, 0x03, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xDD, 0xCC, 0xBB, 0xAA, 0x09, 0x00, 0x00, 0x00, 0x88, 0x13, 0x00, 0x00, 0x00, 0x00,
        0x0C, 0x00, 0x01, 0x19, 0xE8, 0x03, 0x36, 0x82, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    const CLAIM_PACKET: [u8; 48] = [
        0x53, 0x41, 0x42, 0x52, 0x01, 0x04, 0x00, 0x00, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
        0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7B, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x10, 0x00, 0xEF, 0xBE, 0xAD, 0xDE, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x03,
        0x00, 0xD6, 0x00,
    ];

    const GRANT_PACKET: [u8; 64] = [
        0x53, 0x41, 0x42, 0x52, 0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x20, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x18, 0x17, 0x16, 0x15, 0x14,
        0x13, 0x12, 0x11, 0x2A, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xE8, 0x03, 0x36, 0x82,
        0x06, 0x00, 0x00, 0x00,
    ];

    const HEARTBEAT_PACKET: [u8; 40] = [
        0x53, 0x41, 0x42, 0x52, 0x01, 0x06, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x44, 0x33, 0x22, 0x11, 0x0A, 0x00, 0x00, 0x00, 0x70, 0x17, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x29, 0x00, 0x00, 0x00,
    ];

    const RELEASE_PACKET: [u8; 36] = [
        0x53, 0x41, 0x42, 0x52, 0x01, 0x07, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x44, 0x33, 0x22, 0x11, 0x0B, 0x00, 0x00, 0x00, 0xD4, 0x17, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    const BEACON_PACKET: [u8; 48] = [
        0x53, 0x41, 0x42, 0x52, 0x01, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x10, 0x00, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, 0x2A, 0x00, 0x00, 0x00, 0x36,
        0x82, 0x01, 0x00,
    ];

    #[test]
    fn audio_pcm_golden_vector_round_trips() {
        let packet = Packet::decode(&AUDIO_PACKET).unwrap();
        assert_eq!(packet.packet_type, PacketType::AudioPcm);
        assert_eq!(packet.flags, PacketFlags::default());
        assert_eq!(packet.sample_format, SampleFormat::PcmS16Le16kMono);
        assert_eq!(packet.bridge_id, 0x0102_0304_0506_0708);
        assert_eq!(packet.session_id, 0x1122_3344);
        assert_eq!(packet.sequence, 0x2A);
        assert_eq!(packet.timestamp, 1000);
        assert_eq!(packet.sample_count, 4);
        assert_eq!(
            packet.payload,
            &[0xFF, 0xFF, 0x00, 0x00, 0x01, 0x00, 0x02, 0x01]
        );
        assert_eq!(packet.encode().unwrap().as_slice(), &AUDIO_PACKET);
    }

    #[test]
    fn key_event_golden_vector_round_trips() {
        let packet = Packet::decode(&KEY_PACKET).unwrap();
        assert_eq!(packet.packet_type, PacketType::KeyEvent);
        assert_eq!(packet.flags, PacketFlags::KEY_STATE_SNAPSHOT);
        assert_eq!(packet.bridge_id, 1);
        assert_eq!(packet.session_id, 0);
        assert_eq!(packet.sequence, 7);
        assert_eq!(packet.timestamp, 1234);
        let event = KeyEventPayload::decode(packet.payload).unwrap();
        assert_eq!(event.key, BridgeKey::Home);
        assert_eq!(event.edge, KeyEdge::Snapshot);
        assert_eq!(event.pressed_mask, 0b101);
        assert_eq!(packet.encode().unwrap().as_slice(), &KEY_PACKET);
    }

    #[test]
    fn session_lease_golden_vector_round_trips() {
        let packet = Packet::decode(&LEASE_PACKET).unwrap();
        assert_eq!(packet.packet_type, PacketType::SessionLease);
        assert_eq!(packet.bridge_id, 1);
        assert_eq!(packet.session_id, 0xAABB_CCDD);
        assert_eq!(packet.sequence, 9);
        let lease = SessionLeasePayload::decode(packet.payload).unwrap();
        assert_eq!(lease.lease_state, LeaseState::Active);
        assert_eq!(lease.status_bits, 0x19);
        assert_eq!(lease.lease_ttl_ms, 1000);
        assert_eq!(lease.rx_port, UDP_PORT);
        assert_eq!(lease.lease_epoch, 2);
        assert!(packet.is_voice_start().unwrap());
        assert!(!packet.is_voice_end().unwrap());
        assert_eq!(packet.encode().unwrap().as_slice(), &LEASE_PACKET);
    }

    #[test]
    fn host_claim_golden_vector_round_trips() {
        let packet = Packet::decode(&CLAIM_PACKET).unwrap();
        assert_eq!(packet.packet_type, PacketType::HostClaim);
        assert_eq!(packet.bridge_id, 0x1122_3344_5566_7788);
        assert_eq!(packet.sequence, 0);
        let claim = HostClaimPayload::decode(packet.payload).unwrap();
        assert_eq!(claim.boot_epoch, 0xDEAD_BEEF);
        assert_eq!(claim.nonce, 0x0102_0304_0506_0708);
        assert_eq!(claim.caps, 0x0003);
        assert_eq!(claim.rssi, -42);
        packet.validate_for(Direction::DeviceToPc).unwrap();
        assert_eq!(packet.encode().unwrap().as_slice(), &CLAIM_PACKET);
    }

    #[test]
    fn host_grant_golden_vector_round_trips() {
        let packet = Packet::decode(&GRANT_PACKET).unwrap();
        assert_eq!(packet.packet_type, PacketType::HostGrant);
        assert_eq!(packet.bridge_id, 0);
        let grant = HostGrantPayload::decode(packet.payload).unwrap();
        assert_eq!(grant.nonce_echo, 0x0102_0304_0506_0708);
        assert_eq!(grant.host_id, 0x1112_1314_1516_1718);
        assert_eq!(grant.host_epoch, 0x2A);
        assert_eq!(grant.lease_epoch, 1);
        assert_eq!(grant.lease_ttl_ms, 1000);
        assert_eq!(grant.rx_port, UDP_PORT);
        assert_eq!(grant.status_bits, 0x06);
        packet.validate_for(Direction::PcToDevice).unwrap();
        assert_eq!(packet.encode().unwrap().as_slice(), &GRANT_PACKET);
    }

    #[test]
    fn heartbeat_golden_vector_round_trips() {
        let packet = Packet::decode(&HEARTBEAT_PACKET).unwrap();
        assert_eq!(packet.packet_type, PacketType::Heartbeat);
        let heartbeat = HeartbeatPayload::decode(packet.payload).unwrap();
        assert_eq!(heartbeat.lease_epoch, 2);
        assert_eq!(heartbeat.last_audio_seq, 41);
        assert_eq!(packet.encode().unwrap().as_slice(), &HEARTBEAT_PACKET);
    }

    #[test]
    fn session_release_golden_vector_round_trips() {
        let packet = Packet::decode(&RELEASE_PACKET).unwrap();
        assert_eq!(packet.packet_type, PacketType::SessionRelease);
        assert_eq!(packet.session_id, 0x1122_3344);
        let release = SessionReleasePayload::decode(packet.payload).unwrap();
        assert_eq!(release.reason, ReleaseReason::Normal);
        assert!(packet.is_voice_end().unwrap());
        assert_eq!(packet.encode().unwrap().as_slice(), &RELEASE_PACKET);
    }

    #[test]
    fn beacon_golden_vector_round_trips() {
        let packet = Packet::decode(&BEACON_PACKET).unwrap();
        assert_eq!(packet.packet_type, PacketType::Beacon);
        assert_eq!(packet.bridge_id, 0);
        let beacon = BeaconPayload::decode(packet.payload).unwrap();
        assert_eq!(beacon.host_id, 0x1112_1314_1516_1718);
        assert_eq!(beacon.host_epoch, 0x2A);
        assert_eq!(beacon.port, UDP_PORT);
        assert_eq!(beacon.status_bits, 0x01);
        assert_eq!(beacon.device_info().host_id, 0x1112_1314_1516_1718);
        packet.validate_for(Direction::PcToDevice).unwrap();
        assert_eq!(packet.encode().unwrap().as_slice(), &BEACON_PACKET);
    }

    #[test]
    fn rejects_short_header() {
        assert_eq!(
            Packet::decode(&AUDIO_PACKET[..HEADER_BYTES - 1]),
            Err(ProtocolError::TruncatedHeader {
                actual: HEADER_BYTES - 1
            })
        );
    }

    #[test]
    fn rejects_wrong_version() {
        let mut bytes = AUDIO_PACKET;
        bytes[4] = 2;
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn rejects_truncated_payload() {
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
    fn rejects_bad_magic_and_unknown_type() {
        let mut bytes = AUDIO_PACKET;
        bytes[0] = b'X';
        assert_eq!(Packet::decode(&bytes), Err(ProtocolError::BadMagic));

        let mut bytes = AUDIO_PACKET;
        bytes[5] = 0x09;
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::UnknownPacketType(0x09))
        );
    }

    #[test]
    fn rejects_oversized_trailing_and_mismatched_payloads() {
        let mut bytes = AUDIO_PACKET;
        bytes[30..32].copy_from_slice(&1401u16.to_le_bytes());
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::PayloadTooLarge(1401))
        );

        let mut bytes = AUDIO_PACKET.to_vec();
        bytes.push(0);
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::TrailingBytes {
                declared: 8,
                actual: 9
            })
        );

        let mut bytes = AUDIO_PACKET;
        bytes[28..30].copy_from_slice(&3u16.to_le_bytes());
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::SampleCountMismatch {
                sample_count: 3,
                payload_bytes: 8
            })
        );
    }

    #[test]
    fn accepts_exactly_sixteen_trailing_auth_tag_bytes() {
        let mut bytes = AUDIO_PACKET.to_vec();
        bytes[6] |= PacketFlags::AUTH_TAG_PRESENT.bits();
        let tag = [0xA5u8; 16];
        bytes.extend_from_slice(&tag);

        let packet = Packet::decode(&bytes).expect("32 B header + payload + 16 B tag");
        assert_eq!(packet.auth_tag, Some(&tag[..]));
        assert_eq!(packet.payload, &AUDIO_PACKET[HEADER_BYTES..]);
        assert_eq!(u16::from_le_bytes([bytes[30], bytes[31]]), 8);
        // 解码后再编码必须逐字节一致（tag 不计入 payload_length）。
        assert_eq!(packet.encode().unwrap(), bytes);
    }

    #[test]
    fn rejects_wrong_auth_tag_lengths_distinguishably() {
        for actual in [0usize, 15, 17] {
            let mut bytes = AUDIO_PACKET.to_vec();
            bytes[6] |= PacketFlags::AUTH_TAG_PRESENT.bits();
            bytes.extend(std::iter::repeat(0x5Au8).take(actual));
            assert_eq!(
                Packet::decode(&bytes),
                Err(ProtocolError::InvalidAuthTagLength {
                    expected: crate::wireless_bridge::auth::AUTH_TAG_BYTES,
                    actual,
                }),
                "trailing {actual} bytes must be rejected as a bad tag length"
            );
        }
    }

    #[test]
    fn v1_packets_without_auth_flag_keep_the_original_wire_format() {
        // 黄金向量回归：无 AUTH_TAG_PRESENT 时解析/编码与 v1 完全一致。
        let packet = Packet::decode(&AUDIO_PACKET).expect("v1 golden audio packet");
        assert_eq!(packet.auth_tag, None);
        assert_eq!(packet.encode().unwrap(), AUDIO_PACKET.to_vec());
        assert_eq!(
            Packet::decode(&BEACON_PACKET)
                .expect("v1 golden beacon")
                .auth_tag,
            None
        );
    }

    #[test]
    fn rejects_reserved_flags_and_unsupported_sample_format() {
        let mut bytes = AUDIO_PACKET;
        bytes[6] = 0x40;
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::ReservedFlags(0x40))
        );

        let mut bytes = AUDIO_PACKET;
        bytes[7] = 0x02;
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::UnsupportedSampleFormat(0x02))
        );

        let mut bytes = AUDIO_PACKET;
        bytes[7] = 0x00;
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::AudioFormatRequired)
        );

        let mut bytes = AUDIO_PACKET;
        bytes[16..20].fill(0);
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::ZeroSessionId {
                packet_type: PacketType::AudioPcm
            })
        );
    }

    #[test]
    fn rejects_invalid_key_events() {
        let mut bytes = KEY_PACKET;
        bytes[32] = 13;
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::InvalidKeyCode(13))
        );

        let mut bytes = KEY_PACKET;
        bytes[34] = 1;
        assert_eq!(Packet::decode(&bytes), Err(ProtocolError::NonZeroReserved));

        let mut bytes = KEY_PACKET;
        bytes[36..40].copy_from_slice(&(1u32 << 31).to_le_bytes());
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::ReservedPressedMask(1 << 31))
        );

        let mut bytes = KEY_PACKET;
        bytes[33] = 1;
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::InconsistentKeyMask {
                edge: KeyEdge::Press,
                key_code: 3
            })
        );
    }

    #[test]
    fn rejects_invalid_lease_and_release_payloads() {
        let mut bytes = LEASE_PACKET;
        bytes[32] = 3;
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::InvalidLeaseState(3))
        );

        let mut bytes = LEASE_PACKET;
        bytes[42] = 1;
        assert_eq!(Packet::decode(&bytes), Err(ProtocolError::NonZeroReserved));

        let mut bytes = LEASE_PACKET;
        bytes[16..20].fill(0);
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::ZeroSessionId {
                packet_type: PacketType::SessionLease
            })
        );

        let mut bytes = RELEASE_PACKET;
        bytes[32] = 6;
        assert_eq!(
            Packet::decode(&bytes),
            Err(ProtocolError::InvalidReleaseReason(6))
        );

        let mut bytes = RELEASE_PACKET;
        bytes[33] = 1;
        assert_eq!(Packet::decode(&bytes), Err(ProtocolError::NonZeroReserved));
    }

    #[test]
    fn enforces_direction_and_pc_bridge_id_rules() {
        let audio = Packet::decode(&AUDIO_PACKET).unwrap();
        assert_eq!(
            audio.validate_for(Direction::PcToDevice),
            Err(ProtocolError::WrongDirection {
                packet_type: PacketType::AudioPcm,
                direction: Direction::PcToDevice
            })
        );

        let mut bytes = GRANT_PACKET;
        bytes[8..16].copy_from_slice(&7u64.to_le_bytes());
        let grant = Packet::decode(&bytes).unwrap();
        assert_eq!(
            grant.validate_for(Direction::PcToDevice),
            Err(ProtocolError::NonZeroPcBridgeId)
        );

        let beacon = Packet::decode(&BEACON_PACKET).unwrap();
        assert_eq!(
            beacon.validate_for(Direction::DeviceToPc),
            Err(ProtocolError::WrongDirection {
                packet_type: PacketType::Beacon,
                direction: Direction::DeviceToPc
            })
        );
    }

    #[test]
    fn encode_rejects_invalid_payload_without_panicking() {
        let bad = Packet::new(
            PacketType::KeyEvent,
            PacketFlags::default(),
            SampleFormat::None,
            1,
            0,
            0,
            0,
            0,
            &[0u8; 7],
        );
        assert_eq!(
            bad.encode(),
            Err(ProtocolError::InvalidPayloadLength {
                packet_type: PacketType::KeyEvent,
                expected: 8,
                actual: 7
            })
        );
    }

    #[test]
    fn semantic_events_cover_the_seven_capabilities() {
        let beacon = Packet::decode(&BEACON_PACKET).unwrap();
        match SemanticEvent::from_packet(&beacon).unwrap() {
            Some(SemanticEvent::Hello(hello)) => {
                assert_eq!(hello.device_info().host_id, 0x1112_1314_1516_1718);
                assert_eq!(hello.info.port, UDP_PORT);
            }
            other => panic!("expected Hello, got {other:?}"),
        }

        let key = Packet::decode(&KEY_PACKET).unwrap();
        match SemanticEvent::from_packet(&key).unwrap() {
            Some(SemanticEvent::KeyEvent(event)) => {
                assert_eq!(event.key, BridgeKey::Home);
            }
            other => panic!("expected KeyEvent, got {other:?}"),
        }

        let lease = Packet::decode(&LEASE_PACKET).unwrap();
        match SemanticEvent::from_packet(&lease).unwrap() {
            Some(SemanticEvent::VoiceStart(event)) => {
                assert_eq!(event.session_id, 0xAABB_CCDD);
                assert_eq!(event.lease_epoch, 2);
            }
            other => panic!("expected VoiceStart, got {other:?}"),
        }

        let audio = Packet::decode(&AUDIO_PACKET).unwrap();
        match SemanticEvent::from_packet(&audio).unwrap() {
            Some(SemanticEvent::AudioPcm(event)) => {
                assert_eq!(event.sample_count(), 4);
                assert_eq!(event.samples_i16().collect::<Vec<_>>(), vec![-1, 0, 1, 258]);
            }
            other => panic!("expected AudioPcm, got {other:?}"),
        }

        let release = Packet::decode(&RELEASE_PACKET).unwrap();
        let end = match SemanticEvent::from_packet(&release).unwrap() {
            Some(SemanticEvent::VoiceEnd(event)) => event,
            other => panic!("expected VoiceEnd, got {other:?}"),
        };
        assert_eq!(end.signal, VoiceEndSignal::SessionRelease);
        assert_eq!(end.reason, Some(ReleaseReason::Normal));
        assert_eq!(SessionReset::after(&end).session_id, 0x1122_3344);

        let mut lease_end = LEASE_PACKET;
        lease_end[32] = 0x00;
        let lease_end = Packet::decode(&lease_end).unwrap();
        assert!(lease_end.is_voice_end().unwrap());
        assert_eq!(
            VoiceEndEvent::from_audio(&lease_end).unwrap(),
            None,
            "lease end is not an audio SESSION_END"
        );

        let mut audio_end = AUDIO_PACKET;
        audio_end[6] |= PacketFlags::SESSION_END.bits();
        let audio_end = Packet::decode(&audio_end).unwrap();
        assert!(audio_end.is_voice_end().unwrap());
        let event = VoiceEndEvent::from_audio(&audio_end).unwrap().unwrap();
        assert_eq!(event.signal, VoiceEndSignal::AudioSessionEnd);
        assert_eq!(event.session_id, 0x1122_3344);
    }

    #[test]
    fn sequence_window_accepts_in_order_and_rejects_duplicates() {
        let mut window = SequenceWindow::new();
        assert_eq!(window.accept(0), SequenceDecision::Accepted);
        assert_eq!(window.accept(1), SequenceDecision::Accepted);
        assert_eq!(window.accept(1), SequenceDecision::Duplicate);
        assert_eq!(window.accept(0), SequenceDecision::Duplicate);
        assert_eq!(window.highest(), Some(1));
    }

    #[test]
    fn sequence_window_accepts_reordering_within_the_behind_window() {
        let mut window = SequenceWindow::new();
        assert_eq!(window.accept(0), SequenceDecision::Accepted);
        assert_eq!(window.accept(100), SequenceDecision::Accepted);
        assert_eq!(window.accept(37), SequenceDecision::Accepted);
        assert_eq!(window.accept(36), SequenceDecision::TooOld);
        assert_eq!(window.accept(37), SequenceDecision::Duplicate);
        assert_eq!(window.accept(100), SequenceDecision::Duplicate);
    }

    #[test]
    fn sequence_window_rejects_jumps_beyond_ahead_window() {
        let mut window = SequenceWindow::new();
        assert_eq!(window.accept(0), SequenceDecision::Accepted);
        assert_eq!(window.accept(1025), SequenceDecision::TooFarAhead);
        assert_eq!(window.accept(1024), SequenceDecision::Accepted);
    }

    #[test]
    fn sequence_window_handles_u32_wraparound_and_reset() {
        let mut window = SequenceWindow::new();
        assert_eq!(window.accept(u32::MAX), SequenceDecision::Accepted);
        assert_eq!(window.accept(0), SequenceDecision::Accepted);
        assert_eq!(window.accept(u32::MAX), SequenceDecision::Duplicate);
        assert_eq!(window.accept(1), SequenceDecision::Accepted);
        window.reset();
        assert_eq!(window.highest(), None);
        assert_eq!(window.accept(0), SequenceDecision::Accepted);
    }

    #[test]
    fn every_packet_type_encodes_then_decodes() {
        fn assert_round_trip(packet: Packet<'_>) {
            let bytes = packet.encode().expect("encode");
            let decoded = Packet::decode(&bytes).expect("decode");
            assert_eq!(decoded, packet);
        }

        let audio = [0x00u8, 0x00, 0xFF, 0xFF];
        let key = KeyEventPayload {
            key: BridgeKey::Back,
            edge: KeyEdge::Press,
            pressed_mask: BridgeKey::Back.bit(),
        }
        .encode()
        .expect("key payload");
        let lease = SessionLeasePayload {
            lease_state: LeaseState::Active,
            status_bits: 0x19,
            lease_ttl_ms: 1000,
            rx_port: UDP_PORT,
            lease_epoch: 2,
        }
        .encode()
        .expect("lease payload");
        let claim = HostClaimPayload {
            boot_epoch: 1,
            nonce: 2,
            caps: 0x0003,
            rssi: -42,
        }
        .encode()
        .expect("claim payload");
        let grant = HostGrantPayload {
            nonce_echo: 2,
            host_id: 3,
            host_epoch: 4,
            lease_epoch: 5,
            lease_ttl_ms: 1000,
            rx_port: UDP_PORT,
            status_bits: 0x06,
        }
        .encode()
        .expect("grant payload");
        let heartbeat = HeartbeatPayload {
            lease_epoch: 2,
            last_audio_seq: 41,
        }
        .encode();
        let release = SessionReleasePayload {
            reason: ReleaseReason::Normal,
        }
        .encode();
        let beacon = BeaconPayload {
            host_id: 3,
            host_epoch: 4,
            port: UDP_PORT,
            status_bits: 0x01,
        }
        .encode()
        .expect("beacon payload");

        assert_round_trip(Packet::new(
            PacketType::AudioPcm,
            PacketFlags::default(),
            SampleFormat::PcmS16Le16kMono,
            1,
            1,
            1,
            0,
            2,
            &audio,
        ));
        assert_round_trip(Packet::new(
            PacketType::KeyEvent,
            PacketFlags::KEY_STATE_SNAPSHOT,
            SampleFormat::None,
            1,
            0,
            2,
            0,
            0,
            &key,
        ));
        assert_round_trip(Packet::new(
            PacketType::SessionLease,
            PacketFlags::default(),
            SampleFormat::None,
            1,
            1,
            3,
            0,
            0,
            &lease,
        ));
        assert_round_trip(Packet::new(
            PacketType::HostClaim,
            PacketFlags::default(),
            SampleFormat::None,
            1,
            0,
            0,
            0,
            0,
            &claim,
        ));
        assert_round_trip(Packet::new(
            PacketType::HostGrant,
            PacketFlags::default(),
            SampleFormat::None,
            0,
            0,
            0,
            0,
            0,
            &grant,
        ));
        assert_round_trip(Packet::new(
            PacketType::Heartbeat,
            PacketFlags::default(),
            SampleFormat::None,
            1,
            0,
            4,
            0,
            0,
            &heartbeat,
        ));
        assert_round_trip(Packet::new(
            PacketType::SessionRelease,
            PacketFlags::default(),
            SampleFormat::None,
            1,
            1,
            5,
            0,
            0,
            &release,
        ));
        assert_round_trip(Packet::new(
            PacketType::Beacon,
            PacketFlags::default(),
            SampleFormat::None,
            0,
            0,
            0,
            0,
            0,
            &beacon,
        ));
    }

    #[test]
    fn packet_type_codes_round_trip() {
        for packet_type in PacketType::ALL {
            assert_eq!(PacketType::from_code(packet_type.code()), Ok(packet_type));
        }
    }
}
