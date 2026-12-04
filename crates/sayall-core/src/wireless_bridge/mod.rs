//! SABR v1 无线桥接协议（SayAll Audio Bridge Protocol）。
//!
//! 线上格式只来自 `artifacts/research/sayall-rc003-wireless-bridge-plan.md` §5：
//! 32 B 公共头 + 8 种 `packet_type`，全部小端。`protocol.rs` 是唯一的字节级
//! 编解码实现；`keymap.rs` 提供与 Windows `RemoteButton` 顺序一致的 13 键表。
//!
//! **不要新增 `HELLO` / `DEVICE_INFO` / `VOICE_START` / `VOICE_END` /
//! `SESSION_RESET` 的 type code。** 它们是 [`protocol::SemanticEvent`] 的派生
//! 能力，映射关系：
//!
//! - `Hello` / `DeviceInfo` ← `BEACON 0x08`
//! - `KeyEvent` ← `KEY_EVENT 0x02`
//! - `VoiceStart` ← `SESSION_LEASE 0x03`，`lease_state = active`
//! - `AudioPcm` ← `AUDIO_PCM 0x01`
//! - `VoiceEnd` ← `SESSION_RELEASE 0x07`、`SESSION_LEASE end`，或
//!   带 `SESSION_END` 标志的 `AUDIO_PCM`
//! - `SessionReset` ← 会话层在 `VoiceEnd` 后递增 generation，没有独立包
//!
//! 线上格式与语义事件层必须保持这条边界：A2/B 按 §5 实现即可逐字节一致，
//! 接收端从 `AUDIO_PCM` 标志位与 `SESSION_RELEASE` 推导开始/结束语义。

pub mod auth;
pub mod keymap;
pub mod protocol;

use serde::{Deserialize, Serialize};

/// 无线桥接通道阶段。放在 core 是为了让 `PlatformSnapshot` 在非 Windows 主机
/// 上也能携带该状态，并与 `PassportPhase` 对称。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WirelessBridgePhase {
    #[default]
    Stopped,
    /// 已绑定 33334，等待 Bridge 设备。
    Listening,
    /// 已收到 HOST_CLAIM / 已下发 HOST_GRANT。
    DeviceLinked,
    /// 有活动语音会话。
    Streaming,
    Error,
}

/// 当前桥接通道的认证形态。
///
/// `HmacSha256` = 已配置 PSK 且开发开关关闭，所有业务包必须带有效 tag；
/// `None` = 显式开发模式（允许未认证 v1 包，界面必须明示）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WirelessBridgeAuthMode {
    HmacSha256,
    /// 未认证/开发模式；只在配置文件显式开启时出现。
    #[default]
    None,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WirelessBridgeSnapshot {
    pub phase: WirelessBridgePhase,
    /// 设备稳定身份，十六进制字符串（避免 JS u64 精度丢失）。
    pub bridge_id: Option<String>,
    /// 设备源地址 `ip:port`；仅诊断用。
    pub device: Option<String>,
    /// 桥接器是否已接受本机 HOST_GRANT（物理按钮配对后才为 true）。
    pub authorized: bool,
    /// 当前生效的认证形态；`none` 表示显式开发模式。
    pub auth: WirelessBridgeAuthMode,
    /// 验签失败丢弃计数（只读诊断；不区分原因，避免泄漏密钥信息）。
    pub auth_failures: u64,
    pub port: u16,
    pub packets: u64,
    pub audio_packets: u64,
    pub key_events: u64,
    pub bad_packets: u64,
    pub out_of_order: u64,
    /// 序号跳跃过大/链路丢包估算（Stage C 诊断）。
    pub lost_packets: u64,
    /// 会话结束/顶替后仍到达的迟到音频包。
    pub late_audio: u64,
    pub sessions: u64,
    pub audio_queue_drops: u64,
    pub generation: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WirelessBridgeError {
    #[error("wireless bridge is already running")]
    AlreadyRunning,
    #[error("wireless bridge is not running")]
    NotRunning,
    #[error("wireless bridge socket bind failed: {0}")]
    Bind(String),
    #[error("wireless bridge runtime failed: {0}")]
    Runtime(String),
}

pub use auth::{AuthError, Psk, AUTH_TAG_BYTES, PSK_BYTES};
pub use keymap::{BridgeKey, BRIDGE_KEY_COUNT, BRIDGE_KEY_MASK};
pub use protocol::{
    AudioPcmEvent, BeaconPayload, BridgeId, DeviceInfo, Direction, HeartbeatPayload, HelloEvent,
    HostClaimPayload, HostGrantPayload, KeyEdge, KeyEventPayload, LeaseState, Packet, PacketFlags,
    PacketType, ProtocolError, ReleaseReason, ReplayKey, SampleFormat, SemanticEvent, Sequence,
    SequenceDecision, SequenceWindow, SessionId, SessionLeasePayload, SessionReleasePayload,
    SessionReset, VoiceEndEvent, VoiceEndSignal, VoiceStartEvent, HEADER_BYTES, MAX_PACKET_BYTES,
    MAX_PAYLOAD_BYTES, MAX_SAMPLES_PER_PACKET, PROTOCOL_VERSION, RECOMMENDED_SAMPLES_PER_PACKET,
    REPLAY_WINDOW_AHEAD, REPLAY_WINDOW_BEHIND, SABR_MAGIC, SAMPLE_RATE_HZ, UDP_PORT,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_mode_wire_names_match_the_frontend_union() {
        assert_eq!(
            serde_json::to_string(&WirelessBridgeAuthMode::HmacSha256).unwrap(),
            "\"hmac_sha256\""
        );
        assert_eq!(
            serde_json::to_string(&WirelessBridgeAuthMode::None).unwrap(),
            "\"none\""
        );
    }
}
