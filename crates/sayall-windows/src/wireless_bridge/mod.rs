//! Wireless Bridge（SABR v1）主机端运行时。
//!
//! 与 Passport 完全平行：独立 UDP 端口 33334、独立 net/session 线程，复用唯一
//! `AudioRuntime`、按住说话热键与按键映射引擎。设备模式互斥由
//! [`crate::WindowsPlatform::switch_device_mode`] 保证。
//!
//! 生命周期规则：
//! - `start/stop` 幂等；重复 start 不重复绑定端口。
//! - 目标启动失败返回错误，模式由调用方保持原值（不写回）。
//! - 断连/租约过期只释放**本来源**按下的键，不发 `DeviceRemoved`。

mod net;
mod session;

use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use sayall_core::wireless_bridge::Psk;
pub use sayall_core::wireless_bridge::{
    WirelessBridgeAuthMode, WirelessBridgeError, WirelessBridgePhase, WirelessBridgeSnapshot,
};

use crate::button_mapping::EngineMessage;
use crate::PlatformError;

pub use session::{BridgeAudio, BridgeAudioError, BridgeHold, BridgeVoiceSession};

/// SABR v1 固定端口（与 Passport 33333 隔离）。
pub const PORT: u16 = sayall_core::wireless_bridge::UDP_PORT;

/// 桥接通道认证配置。PSK 只在内存持有，不落盘、不序列化、不写日志。
/// 故意不实现 `Debug`：避免任何 `{:?}` 把密钥带进日志。
#[derive(Clone, Copy, Default)]
pub(crate) struct AuthConfig {
    pub(crate) psk: Option<Psk>,
    /// 显式开发模式：允许未认证 v1 包（默认 false）。
    pub(crate) allow_unauthenticated: bool,
    /// 配置代次：每次设置/轮换递增，net 线程据此清空重放窗口并结束会话。
    pub(crate) generation: u64,
}

impl AuthConfig {
    /// 是否强制认证（配置了 PSK 且开发开关关闭）。
    pub(crate) fn enforced(&self) -> bool {
        self.psk.is_some() && !self.allow_unauthenticated
    }

    pub(crate) fn mode(&self) -> WirelessBridgeAuthMode {
        if self.enforced() {
            WirelessBridgeAuthMode::HmacSha256
        } else {
            WirelessBridgeAuthMode::None
        }
    }
}

pub struct WirelessBridgeConfig {
    pub audio: Arc<dyn BridgeAudio>,
    pub hold: Arc<dyn BridgeHold>,
    /// 按键边沿投递到现有映射引擎；`None` 时只记录统计。
    pub engine: Option<Sender<EngineMessage>>,
    /// 生产传 33334；测试传 0 让内核分配。
    pub port: u16,
    /// 32 B 预共享密钥；`None` 表示尚未配置。
    pub psk: Option<Psk>,
    /// 显式开发模式；默认必须为 `false`。
    pub allow_unauthenticated: bool,
}

pub(crate) struct Shared {
    running: AtomicBool,
    /// stop 已开始：net 线程立即停止 beacon/heartbeat，但继续活到
    /// `running=false` 以把最后一次 SESSION_RELEASE 发完。
    stop_requested: AtomicBool,
    failed: AtomicBool,
    streaming: AtomicBool,
    port: AtomicU16,
    device: Mutex<Option<String>>,
    bridge_id: Mutex<Option<u64>>,
    authorized: AtomicBool,
    /// PC 安装级 host_id；桥接器授权列表用它识别本机。
    host_id: AtomicU64,
    session_id: AtomicU32,
    generation: AtomicU64,
    last_audio_seq: AtomicU32,
    packets: AtomicU64,
    audio_packets: AtomicU64,
    key_events: AtomicU64,
    bad_packets: AtomicU64,
    auth_failures: AtomicU64,
    out_of_order: AtomicU64,
    lost_packets: AtomicU64,
    sessions: AtomicU64,
    queue_drops: AtomicU64,
    late_audio: AtomicU64,
    /// 认证配置（PSK 只在此内存态，不进入快照/IPC）。
    auth: Mutex<AuthConfig>,
    /// 认证配置文件载入失败原因（只含通用描述，不含密钥）；用于 fail-closed 错误文案。
    auth_error: Mutex<Option<String>>,
    /// 255 = 无待发送的 SESSION_RELEASE；否则为 SABR reason code。
    release_reason: AtomicU8,
    last_error: Mutex<Option<String>>,
}

impl Shared {
    fn new() -> Self {
        Self {
            running: AtomicBool::new(false),
            stop_requested: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            streaming: AtomicBool::new(false),
            port: AtomicU16::new(0),
            device: Mutex::new(None),
            bridge_id: Mutex::new(None),
            authorized: AtomicBool::new(false),
            host_id: AtomicU64::new(initial_host_id()),
            session_id: AtomicU32::new(0),
            generation: AtomicU64::new(0),
            last_audio_seq: AtomicU32::new(0),
            packets: AtomicU64::new(0),
            audio_packets: AtomicU64::new(0),
            key_events: AtomicU64::new(0),
            bad_packets: AtomicU64::new(0),
            auth_failures: AtomicU64::new(0),
            out_of_order: AtomicU64::new(0),
            lost_packets: AtomicU64::new(0),
            sessions: AtomicU64::new(0),
            queue_drops: AtomicU64::new(0),
            late_audio: AtomicU64::new(0),
            auth: Mutex::new(AuthConfig::default()),
            auth_error: Mutex::new(None),
            release_reason: AtomicU8::new(255),
            last_error: Mutex::new(None),
        }
    }

    pub(crate) fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    fn set_running(&self, running: bool) {
        if running {
            // 新一轮 start 清除上一轮 stop 标记（重复 stop/start 幂等）。
            self.stop_requested.store(false, Ordering::SeqCst);
        }
        self.running.store(running, Ordering::SeqCst);
    }

    /// 请求停止：net 线程从此不再发送 beacon/heartbeat，只负责把 pending
    /// SESSION_RELEASE 发完。必须在 join session 之前调用。
    pub(crate) fn request_stop(&self) {
        self.stop_requested.store(true, Ordering::SeqCst);
    }

    pub(crate) fn stop_requested(&self) -> bool {
        self.stop_requested.load(Ordering::SeqCst)
    }

    pub(crate) fn set_streaming(&self, streaming: bool) {
        self.streaming.store(streaming, Ordering::SeqCst);
    }

    pub(crate) fn set_session_id(&self, session_id: u32) {
        self.session_id.store(session_id, Ordering::SeqCst);
    }

    pub(crate) fn session_id(&self) -> u32 {
        self.session_id.load(Ordering::SeqCst)
    }

    pub(crate) fn set_generation(&self, generation: u64) {
        self.generation.store(generation, Ordering::SeqCst);
    }

    pub(crate) fn set_last_audio_seq(&self, sequence: u32) {
        self.last_audio_seq.store(sequence, Ordering::SeqCst);
    }

    pub(crate) fn last_audio_seq(&self) -> u32 {
        self.last_audio_seq.load(Ordering::SeqCst)
    }

    pub(crate) fn count_session(&self) {
        self.sessions.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_packet(&self) {
        self.packets.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_audio(&self) {
        self.audio_packets.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_key_edges(&self, edges: u64) {
        self.key_events.fetch_add(edges, Ordering::Relaxed);
    }

    pub(crate) fn count_bad_packet(&self) {
        self.bad_packets.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_out_of_order(&self) {
        self.out_of_order.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_queue_drop(&self) {
        self.queue_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_late_audio(&self) {
        self.late_audio.fetch_add(1, Ordering::Relaxed);
    }

    /// 验签失败计数；返回累计值供限频日志判断。
    pub(crate) fn count_auth_failure(&self) -> u64 {
        self.auth_failures.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub(crate) fn auth_failures(&self) -> u64 {
        self.auth_failures.load(Ordering::Relaxed)
    }

    pub(crate) fn auth(&self) -> AuthConfig {
        *lock(&self.auth)
    }

    /// 更新认证配置并递增代次；net 线程在下一个循环清空窗口/结束会话。
    pub(crate) fn set_auth(&self, psk: Option<Psk>, allow_unauthenticated: bool) {
        let mut auth = lock(&self.auth);
        auth.psk = psk;
        auth.allow_unauthenticated = allow_unauthenticated;
        auth.generation = auth.generation.wrapping_add(1);
        *lock(&self.auth_error) = None;
    }

    pub(crate) fn set_auth_error(&self, error: Option<String>) {
        *lock(&self.auth_error) = error;
    }

    pub(crate) fn auth_error(&self) -> Option<String> {
        lock(&self.auth_error).clone()
    }

    pub(crate) fn set_device(&self, device: Option<String>) {
        *lock(&self.device) = device;
    }

    pub(crate) fn set_bridge_id(&self, bridge_id: Option<u64>) {
        *lock(&self.bridge_id) = bridge_id;
    }

    pub(crate) fn host_id(&self) -> u64 {
        self.host_id.load(Ordering::SeqCst)
    }

    pub fn set_host_id(&self, host_id: u64) {
        if host_id != 0 {
            self.host_id.store(host_id, Ordering::SeqCst);
        }
    }

    pub(crate) fn set_authorized(&self, authorized: bool) {
        self.authorized.store(authorized, Ordering::SeqCst);
        // 双输入抑制：Bridge 授权在线时常驻抑制随 BLE 在线状态一起生效，
        // 避免同一物理键同时走 HID 原生透传与 UDP 映射注入。Bridge 停止/
        // 断连即回落，HID 仍可独立驱动映射（降级不关闭来源）。
        crate::key_gate::set_bridge_connected(authorized);
    }

    pub(crate) fn authorized(&self) -> bool {
        self.authorized.load(Ordering::SeqCst)
    }

    pub(crate) fn count_lost_packet(&self) {
        self.lost_packets.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn clear_binding(&self) {
        *lock(&self.device) = None;
        *lock(&self.bridge_id) = None;
        self.set_authorized(false);
        self.session_id.store(0, Ordering::SeqCst);
        self.streaming.store(false, Ordering::SeqCst);
        self.release_reason.store(255, Ordering::SeqCst);
    }

    pub(crate) fn set_error(&self, error: impl Into<String>) {
        *lock(&self.last_error) = Some(error.into());
        self.failed.store(true, Ordering::SeqCst);
    }

    pub(crate) fn clear_error(&self) {
        *lock(&self.last_error) = None;
        self.failed.store(false, Ordering::SeqCst);
    }

    pub(crate) fn request_session_release(&self, reason: u8) {
        self.release_reason.store(reason, Ordering::SeqCst);
    }

    pub(crate) fn take_session_release(&self) -> Option<u8> {
        let value = self.release_reason.swap(255, Ordering::SeqCst);
        (value != 255).then_some(value)
    }

    pub(crate) fn release_pending(&self) -> bool {
        self.release_reason.load(Ordering::SeqCst) != 255
    }

    fn phase(&self) -> WirelessBridgePhase {
        if self.failed.load(Ordering::SeqCst) {
            WirelessBridgePhase::Error
        } else if self.streaming.load(Ordering::SeqCst) {
            WirelessBridgePhase::Streaming
        } else if lock(&self.device).is_some() && self.authorized() {
            WirelessBridgePhase::DeviceLinked
        } else if self.running.load(Ordering::SeqCst) {
            WirelessBridgePhase::Listening
        } else {
            WirelessBridgePhase::Stopped
        }
    }

    fn snapshot(&self) -> WirelessBridgeSnapshot {
        WirelessBridgeSnapshot {
            phase: self.phase(),
            bridge_id: lock(&self.bridge_id).map(|id| format!("{id:016x}")),
            device: lock(&self.device).clone(),
            authorized: self.authorized(),
            auth: self.auth().mode(),
            auth_failures: self.auth_failures(),
            port: self.port.load(Ordering::SeqCst),
            packets: self.packets.load(Ordering::Relaxed),
            audio_packets: self.audio_packets.load(Ordering::Relaxed),
            key_events: self.key_events.load(Ordering::Relaxed),
            bad_packets: self.bad_packets.load(Ordering::Relaxed),
            out_of_order: self.out_of_order.load(Ordering::Relaxed),
            lost_packets: self.lost_packets.load(Ordering::Relaxed),
            late_audio: self.late_audio.load(Ordering::Relaxed),
            sessions: self.sessions.load(Ordering::Relaxed),
            audio_queue_drops: self.queue_drops.load(Ordering::Relaxed),
            generation: self.generation.load(Ordering::SeqCst),
            last_error: lock(&self.last_error).clone(),
        }
    }
}

pub struct WirelessBridgeRuntime {
    config: WirelessBridgeConfig,
    gain_db: Arc<Mutex<f32>>,
    shared: Arc<Shared>,
    lifecycle: Mutex<()>,
    commands: Mutex<Option<Sender<session::SessionCommand>>>,
    net: Mutex<Option<JoinHandle<()>>>,
    session: Mutex<Option<JoinHandle<()>>>,
}

impl WirelessBridgeRuntime {
    pub fn new(config: WirelessBridgeConfig) -> Self {
        let shared = Arc::new(Shared::new());
        shared.set_auth(config.psk, config.allow_unauthenticated);
        Self {
            config,
            gain_db: Arc::new(Mutex::new(0.0)),
            shared,
            lifecycle: Mutex::new(()),
            commands: Mutex::new(None),
            net: Mutex::new(None),
            session: Mutex::new(None),
        }
    }

    /// 更新 PSK / 显式开发开关。
    ///
    /// - `psk = None` 且开发开关关闭：fail closed，运行中的 bridge 立即停止；
    /// - 运行中轮换/切换：net 线程在下一个循环清空重放窗口、结束当前会话并
    ///   要求设备重新 lease（PSK 只留在内存，不写日志/快照）。
    pub fn set_auth(
        &self,
        psk: Option<Psk>,
        allow_unauthenticated: bool,
    ) -> Result<(), PlatformError> {
        if psk.is_none() && !allow_unauthenticated {
            if lock(&self.net).is_some() {
                self.stop()?;
            }
            self.shared.set_auth(None, false);
            let message = "Wireless Bridge 未配置配对密钥（PSK）；请先在桥接器网页生成密钥并在本页填写，或显式开启开发模式。".to_owned();
            self.shared.set_error(message.clone());
            return Err(PlatformError::WirelessBridge(message));
        }
        if allow_unauthenticated {
            crate::gatt_note(
                "wireless_bridge auth action=configure mode=none reason=allow_unauthenticated_v1"
                    .to_owned(),
            );
        } else {
            crate::gatt_note(
                "wireless_bridge auth action=configure mode=hmac_sha256 configured=true".to_owned(),
            );
        }
        self.shared.set_auth(psk, allow_unauthenticated);
        self.shared.clear_error();
        Ok(())
    }

    /// 记录认证配置文件载入失败原因；`start()` 会把它带进 fail-closed 错误。
    pub fn set_auth_error(&self, error: Option<String>) {
        self.shared.set_auth_error(error);
    }

    /// 复用设置里的语音增益（`AppSettings.gain_db`）。
    pub fn with_gain(mut self, gain_db: Arc<Mutex<f32>>) -> Self {
        self.gain_db = gain_db;
        self
    }

    /// 幂等：已在运行时直接返回 Ok。
    pub fn start(&self) -> Result<(), PlatformError> {
        let _guard = lock(&self.lifecycle);
        if lock(&self.net).is_some() {
            return Ok(());
        }

        // fail closed：没有 PSK 且未显式开启开发模式时不监听 33334。
        let auth = self.shared.auth();
        if auth.psk.is_none() && !auth.allow_unauthenticated {
            let message = match self.shared.auth_error() {
                Some(error) => {
                    format!("Wireless Bridge 配对密钥（PSK）配置无效：{error}")
                }
                None => {
                    "Wireless Bridge 未配置配对密钥（PSK）；请在桥接器网页生成密钥并在本页填写。"
                        .to_owned()
                }
            };
            self.shared.set_error(message.clone());
            return Err(PlatformError::WirelessBridge(message));
        }
        if auth.allow_unauthenticated {
            // 只在启动时写一次：显式开发模式 = 未认证流量可进入业务路径。
            crate::gatt_note(
                "wireless_bridge auth action=start mode=none warning=unauthenticated_bridge_allowed"
                    .to_owned(),
            );
        }
        let port = self.config.port;
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).map_err(|error| {
            let message = format!(
                "绑定 Wireless Bridge UDP {port} 失败：{error}（端口可能被占用，或需放行入站 UDP）"
            );
            self.shared.set_error(message.clone());
            PlatformError::WirelessBridge(message)
        })?;
        socket.set_broadcast(true).map_err(|error| {
            PlatformError::WirelessBridge(format!("开启 UDP 广播失败：{error}"))
        })?;
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .map_err(|error| {
                PlatformError::WirelessBridge(format!("设置 UDP 读超时失败：{error}"))
            })?;
        let local = socket
            .local_addr()
            .map_err(|error| PlatformError::WirelessBridge(format!("读取本地端口失败：{error}")))?;
        self.shared.port.store(local.port(), Ordering::SeqCst);
        self.shared.clear_error();
        self.shared.set_running(true);

        let (commands, command_rx) = mpsc::channel();
        let audio = Arc::clone(&self.config.audio);
        let hold = Arc::clone(&self.config.hold);
        let engine = self.config.engine.clone();
        let gain_db = Arc::clone(&self.gain_db);
        let shared = Arc::clone(&self.shared);
        let session = std::thread::Builder::new()
            .name("sayall-wireless-bridge-session".to_owned())
            .spawn(move || {
                let mut driver = session::SessionDriver::new(audio, hold, engine, gain_db, shared);
                driver.run(command_rx);
            })
            .map_err(|error| {
                self.shared.set_running(false);
                self.shared
                    .set_error(format!("启动 bridge 会话线程失败：{error}"));
                PlatformError::WirelessBridge(format!("启动 bridge 会话线程失败：{error}"))
            })?;

        let net_audio = Arc::clone(&self.config.audio);
        let net_hold = Arc::clone(&self.config.hold);
        let net_shared = Arc::clone(&self.shared);
        let net_commands = commands.clone();
        let net = match std::thread::Builder::new()
            .name("sayall-wireless-bridge-net".to_owned())
            .spawn(move || {
                net::run(
                    socket,
                    local.port(),
                    net_shared,
                    net_audio,
                    net_hold,
                    net_commands,
                );
            }) {
            Ok(net) => net,
            Err(error) => {
                let _ = commands.send(session::SessionCommand::Stop);
                let _ = session.join();
                self.shared.set_running(false);
                self.shared
                    .set_error(format!("启动 bridge 网络线程失败：{error}"));
                return Err(PlatformError::WirelessBridge(format!(
                    "启动 bridge 网络线程失败：{error}"
                )));
            }
        };

        *lock(&self.commands) = Some(commands);
        *lock(&self.session) = Some(session);
        *lock(&self.net) = Some(net);
        crate::gatt_note(format!(
            "wireless_bridge runtime action=start phase=completed result=passed port={}",
            local.port()
        ));
        Ok(())
    }

    /// 幂等；停止时释放按住键并中断本代际音频。
    pub fn stop(&self) -> Result<(), PlatformError> {
        let _guard = lock(&self.lifecycle);
        // 先钉住 stop 标记：net 线程立即停发 beacon/heartbeat，但保持存活，
        // 以便 session 线程产生的最后一帧 SESSION_RELEASE 仍能发出。
        self.shared.request_stop();
        let commands = lock(&self.commands).take();
        if let Some(commands) = commands {
            let _ = commands.send(session::SessionCommand::Stop);
        }
        // Session Stop 会释放热键并请求 SESSION_RELEASE；先 join session，再给
        // 网络线程一个短暂窗口把 release 发出去，最后才停 net（退出时 process::exit
        // 不会执行析构，顺序反了会留下按住的 chord / 未发送的结束信号）。
        if let Some(session) = lock(&self.session).take() {
            let _ = session.join();
        }
        // 没有 net 线程时不会有人消费 release_pending；重复 stop 不空等。
        let has_net = lock(&self.net).is_some();
        if has_net {
            let flush_deadline = std::time::Instant::now() + Duration::from_millis(500);
            while self.shared.release_pending() && std::time::Instant::now() < flush_deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        self.shared.set_running(false);
        if let Some(net) = lock(&self.net).take() {
            let _ = net.join();
        }
        self.shared.clear_binding();
        self.shared.clear_error();
        // 线程已全部 join；下一次 start() 会通过 set_running(true) 清 stop 标记。
        crate::gatt_note(
            "wireless_bridge runtime action=stop phase=completed result=passed".to_owned(),
        );
        Ok(())
    }

    pub fn snapshot(&self) -> WirelessBridgeSnapshot {
        self.shared.snapshot()
    }

    /// Persist/override the PC install identity used in HOST_GRANT.
    pub fn set_host_id(&self, host_id: u64) {
        self.shared.set_host_id(host_id);
    }

    /// 用于启动失败时把错误显示在连接页；成功启动后清空。
    pub fn last_error(&self) -> Option<String> {
        lock(&self.shared.last_error).clone()
    }
}

impl Drop for WirelessBridgeRuntime {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn initial_host_id() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(1)
        .max(1)
}

/// 把 core 端的错误映射保留给调用方（便于单测/诊断）。
pub fn map_error(error: WirelessBridgeError) -> PlatformError {
    PlatformError::WirelessBridge(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sayall_core::wireless_bridge::{
        HeartbeatPayload, HostClaimPayload, HostGrantPayload, KeyEdge, KeyEventPayload, LeaseState,
        Packet, PacketFlags, PacketType, ReleaseReason, SampleFormat, SessionLeasePayload,
        SessionReleasePayload,
    };
    use std::net::{Ipv4Addr, UdpSocket};
    use std::time::{Duration, Instant};

    use sayall_core::wireless_bridge::auth::append_tag;

    /// 仅测试使用的固定 PSK（0x00..0x1f），与 core auth 黄金向量一致。
    const TEST_PSK: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];

    #[derive(Default)]
    struct FakeAudio {
        begins: Mutex<Vec<u64>>,
        samples: Mutex<Vec<usize>>,
        finishes: Mutex<Vec<u64>>,
    }

    impl BridgeAudio for FakeAudio {
        fn begin(&self, generation: u64) -> Result<(), BridgeAudioError> {
            lock(&self.begins).push(generation);
            Ok(())
        }
        fn enqueue(&self, _generation: u64, samples: Vec<i16>) -> Result<(), BridgeAudioError> {
            lock(&self.samples).push(samples.len());
            Ok(())
        }
        fn finish(&self, generation: u64) -> Result<(), BridgeAudioError> {
            lock(&self.finishes).push(generation);
            Ok(())
        }
        fn interrupt_if_generation(&self, _generation: u64) -> Result<(), BridgeAudioError> {
            Ok(())
        }
        fn ready(&self) -> bool {
            true
        }
    }

    #[derive(Default)]
    struct FakeHold {
        presses: Mutex<u32>,
        releases: Mutex<u32>,
    }

    impl BridgeHold for FakeHold {
        fn press(&self) -> Result<(), String> {
            *lock(&self.presses) += 1;
            Ok(())
        }
        fn release(&self) -> Result<(), String> {
            *lock(&self.releases) += 1;
            Ok(())
        }
    }

    fn packet(
        packet_type: PacketType,
        bridge_id: u64,
        session_id: u32,
        sequence: u32,
        flags: PacketFlags,
        sample_count: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut bytes = Packet::new(
            packet_type,
            flags,
            if sample_count > 0 {
                SampleFormat::PcmS16Le16kMono
            } else {
                SampleFormat::None
            },
            bridge_id,
            session_id,
            sequence,
            0,
            sample_count,
            payload,
        )
        .encode()
        .unwrap();
        append_tag(&TEST_PSK, &mut bytes).unwrap();
        bytes
    }

    #[test]
    fn snapshot_phase_follows_binding_and_streaming() {
        let shared = Shared::new();
        assert_eq!(shared.phase(), WirelessBridgePhase::Stopped);
        shared.set_running(true);
        assert_eq!(shared.phase(), WirelessBridgePhase::Listening);
        shared.set_device(Some("192.0.2.10:33334".to_owned()));
        assert_eq!(
            shared.phase(),
            WirelessBridgePhase::Listening,
            "discovered but not paired must stay Listening"
        );
        shared.set_authorized(true);
        assert_eq!(shared.phase(), WirelessBridgePhase::DeviceLinked);
        shared.set_streaming(true);
        assert_eq!(shared.phase(), WirelessBridgePhase::Streaming);
        shared.clear_binding();
        assert_eq!(shared.phase(), WirelessBridgePhase::Listening);
        assert!(!shared.authorized());
    }

    #[test]
    fn session_release_is_a_one_shot_slot() {
        let shared = Shared::new();
        assert_eq!(shared.take_session_release(), None);
        shared.request_session_release(2);
        assert_eq!(shared.take_session_release(), Some(2));
        assert_eq!(shared.take_session_release(), None);
    }

    #[test]
    fn udp_device_flow_claims_keys_audio_and_releases() {
        let audio = Arc::new(FakeAudio::default());
        let hold = Arc::new(FakeHold::default());
        let (engine_tx, engine_rx) = mpsc::channel();
        let runtime = WirelessBridgeRuntime::new(WirelessBridgeConfig {
            audio: Arc::clone(&audio) as Arc<dyn BridgeAudio>,
            hold: Arc::clone(&hold) as Arc<dyn BridgeHold>,
            engine: Some(engine_tx),
            port: 0,
            psk: Some(TEST_PSK),
            allow_unauthenticated: false,
        });
        runtime
            .start()
            .expect("bridge runtime should bind an ephemeral port");
        let port = runtime.snapshot().port;
        assert_ne!(port, 0);

        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(1500)))
            .unwrap();
        let target = (Ipv4Addr::LOCALHOST, port);
        let bridge_id = 0x0102_0304_0506_0708;
        let boot_epoch = 7;
        let claim_payload = HostClaimPayload {
            boot_epoch,
            nonce: 0x1112_1314_1516_1718,
            caps: 3,
            rssi: -40,
        }
        .encode()
        .unwrap();
        socket
            .send_to(
                &packet(
                    PacketType::HostClaim,
                    bridge_id,
                    0,
                    0,
                    PacketFlags::default(),
                    0,
                    &claim_payload,
                ),
                target,
            )
            .unwrap();

        let mut buffer = [0u8; 2048];
        let mut grant = None;
        for _ in 0..8 {
            let (length, _) = socket.recv_from(&mut buffer).expect("expected HOST_GRANT");
            let decoded = Packet::decode(&buffer[..length]).unwrap();
            if decoded.packet_type == PacketType::HostGrant {
                grant = Some(HostGrantPayload::decode(decoded.payload).unwrap());
                break;
            }
        }
        let grant = grant.expect("bridge must grant a valid claim");
        assert_eq!(grant.nonce_echo, 0x1112_1314_1516_1718);
        let discovered = runtime.snapshot();
        assert!(!discovered.authorized, "claim alone must not authorize");
        assert_eq!(discovered.phase, WirelessBridgePhase::Listening);
        assert!(discovered.bridge_id.is_some());

        let lease_payload = SessionLeasePayload {
            lease_state: LeaseState::Active,
            status_bits: 0,
            lease_ttl_ms: 1000,
            rx_port: port,
            lease_epoch: grant.lease_epoch,
        }
        .encode()
        .unwrap();
        socket
            .send_to(
                &packet(
                    PacketType::SessionLease,
                    bridge_id,
                    42,
                    0,
                    PacketFlags::default(),
                    0,
                    &lease_payload,
                ),
                target,
            )
            .unwrap();

        let audio_payload = [0x01u8, 0x00, 0x02, 0x00];
        socket
            .send_to(
                &packet(
                    PacketType::AudioPcm,
                    bridge_id,
                    42,
                    0,
                    PacketFlags::default(),
                    2,
                    &audio_payload,
                ),
                target,
            )
            .unwrap();

        // 旧 session（41）的迟到 active lease 与音频都必须被丢弃，不能顶掉 42。
        socket
            .send_to(
                &packet(
                    PacketType::SessionLease,
                    bridge_id,
                    41,
                    1,
                    PacketFlags::default(),
                    0,
                    &lease_payload,
                ),
                target,
            )
            .unwrap();
        socket
            .send_to(
                &packet(
                    PacketType::AudioPcm,
                    bridge_id,
                    41,
                    0,
                    PacketFlags::default(),
                    2,
                    &audio_payload,
                ),
                target,
            )
            .unwrap();

        // 旧 session（41）的迟到 RELEASE 也不得结束当前 session 42。
        let stale_release = SessionReleasePayload {
            reason: ReleaseReason::Normal,
        }
        .encode();
        socket
            .send_to(
                &packet(
                    PacketType::SessionRelease,
                    bridge_id,
                    41,
                    0,
                    PacketFlags::default(),
                    0,
                    &stale_release,
                ),
                target,
            )
            .unwrap();
        // 旧 session 的迟到 lease_state=end 同样不得结束当前会话。
        let stale_lease_end = SessionLeasePayload {
            lease_state: LeaseState::End,
            status_bits: 0,
            lease_ttl_ms: 1000,
            rx_port: port,
            lease_epoch: grant.lease_epoch,
        }
        .encode()
        .unwrap();
        socket
            .send_to(
                &packet(
                    PacketType::SessionLease,
                    bridge_id,
                    41,
                    2,
                    PacketFlags::default(),
                    0,
                    &stale_lease_end,
                ),
                target,
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            lock(&audio.finishes).is_empty(),
            "stale SESSION_RELEASE/lease end must not end the active session"
        );

        let key_payload = KeyEventPayload {
            key: sayall_core::wireless_bridge::BridgeKey::Home,
            edge: KeyEdge::Press,
            pressed_mask: sayall_core::wireless_bridge::BridgeKey::Home.bit(),
        }
        .encode()
        .unwrap();
        socket
            .send_to(
                &packet(
                    PacketType::KeyEvent,
                    bridge_id,
                    0,
                    0,
                    PacketFlags::default(),
                    0,
                    &key_payload,
                ),
                target,
            )
            .unwrap();

        // Give the net + session threads time to process the three packets.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && lock(&audio.samples).is_empty() {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(*lock(&audio.begins), vec![1]);
        assert_eq!(*lock(&audio.samples), vec![2]);
        assert!(*lock(&hold.presses) >= 1);
        let authorized = runtime.snapshot();
        assert!(authorized.authorized, "lease/audio must confirm pairing");
        assert_eq!(authorized.phase, WirelessBridgePhase::Streaming);

        let mut edges = Vec::new();
        while let Ok(message) = engine_rx.recv_timeout(Duration::from_millis(200)) {
            if let EngineMessage::GateEdge(edge) = message {
                edges.push(edge);
            }
        }
        assert!(edges.iter().any(|edge| edge.is_pressed));

        let release_payload = SessionReleasePayload {
            reason: ReleaseReason::Normal,
        }
        .encode();
        let release_packet = packet(
            PacketType::SessionRelease,
            bridge_id,
            42,
            0,
            PacketFlags::default(),
            0,
            &release_payload,
        );
        // UDP loopback can drop under load; SESSION_RELEASE is idempotent, so
        // retransmit a few times like a real receiver's best-effort end signal.
        for _ in 0..3 {
            socket.send_to(&release_packet, target).unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && lock(&audio.finishes).is_empty() {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            *lock(&audio.finishes),
            vec![1],
            "session did not finish; snapshot={:?}",
            runtime.snapshot()
        );
        assert!(*lock(&hold.releases) >= 1);

        runtime.stop().expect("stop");
        assert_eq!(
            runtime.snapshot().phase,
            WirelessBridgePhase::Stopped,
            "stop must clear binding/streaming"
        );
    }

    #[test]
    fn stop_flushes_session_release_and_releases_hotkey() {
        let audio = Arc::new(FakeAudio::default());
        let hold = Arc::new(FakeHold::default());
        let runtime = WirelessBridgeRuntime::new(WirelessBridgeConfig {
            audio: Arc::clone(&audio) as Arc<dyn BridgeAudio>,
            hold: Arc::clone(&hold) as Arc<dyn BridgeHold>,
            engine: None,
            port: 0,
            psk: Some(TEST_PSK),
            allow_unauthenticated: false,
        });
        runtime.start().unwrap();
        let port = runtime.snapshot().port;
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let target = (Ipv4Addr::LOCALHOST, port);
        let bridge_id = 0x0102_0304_0506_0708;

        let claim = HostClaimPayload {
            boot_epoch: 3,
            nonce: 0x1112_1314_1516_1718,
            caps: 3,
            rssi: -40,
        }
        .encode()
        .unwrap();
        socket
            .send_to(
                &packet(
                    PacketType::HostClaim,
                    bridge_id,
                    0,
                    0,
                    PacketFlags::default(),
                    0,
                    &claim,
                ),
                target,
            )
            .unwrap();
        let mut buffer = [0u8; 2048];
        let mut grant = None;
        for _ in 0..8 {
            let (length, _) = socket.recv_from(&mut buffer).unwrap();
            let decoded = Packet::decode(&buffer[..length]).unwrap();
            if decoded.packet_type == PacketType::HostGrant {
                grant = Some(HostGrantPayload::decode(decoded.payload).unwrap());
                break;
            }
        }
        let grant = grant.expect("grant");
        let lease = SessionLeasePayload {
            lease_state: LeaseState::Active,
            status_bits: 0,
            lease_ttl_ms: 1000,
            rx_port: port,
            lease_epoch: grant.lease_epoch,
        }
        .encode()
        .unwrap();
        socket
            .send_to(
                &packet(
                    PacketType::SessionLease,
                    bridge_id,
                    9,
                    0,
                    PacketFlags::default(),
                    0,
                    &lease,
                ),
                target,
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && lock(&audio.begins).is_empty() {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(*lock(&audio.begins), vec![1]);

        runtime.stop().expect("stop must flush");

        // 退出/切换时 session 线程先 release，再由网络线程把 SESSION_RELEASE 发回设备。
        assert!(*lock(&hold.releases) >= 1);
        let mut released = false;
        for _ in 0..8 {
            let (length, _) = match socket.recv_from(&mut buffer) {
                Ok(value) => value,
                Err(_) => break,
            };
            let decoded = Packet::decode(&buffer[..length]).unwrap();
            if decoded.packet_type == PacketType::SessionRelease {
                let payload = SessionReleasePayload::decode(decoded.payload).unwrap();
                assert_eq!(decoded.session_id, 9);
                assert_eq!(payload.reason, ReleaseReason::HostSwitch);
                released = true;
                break;
            }
        }
        assert!(
            released,
            "stop must send SESSION_RELEASE before joining net"
        );
    }

    #[test]
    fn invalid_identity_is_not_bound() {
        let audio = Arc::new(FakeAudio::default());
        let hold = Arc::new(FakeHold::default());
        let runtime = WirelessBridgeRuntime::new(WirelessBridgeConfig {
            audio,
            hold,
            engine: None,
            port: 0,
            psk: Some(TEST_PSK),
            allow_unauthenticated: false,
        });
        runtime.start().unwrap();
        let port = runtime.snapshot().port;
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let payload = HeartbeatPayload {
            lease_epoch: 1,
            last_audio_seq: 0,
        }
        .encode();
        socket
            .send_to(
                &packet(
                    PacketType::Heartbeat,
                    1,
                    0,
                    0,
                    PacketFlags::default(),
                    0,
                    &payload,
                ),
                (Ipv4Addr::LOCALHOST, port),
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(runtime.snapshot().bridge_id.is_none());
        assert_eq!(runtime.snapshot().phase, WirelessBridgePhase::Listening);
        runtime.stop().unwrap();
    }

    #[test]
    fn start_fails_closed_without_psk_and_does_not_listen() {
        let runtime = WirelessBridgeRuntime::new(WirelessBridgeConfig {
            audio: Arc::new(FakeAudio::default()) as Arc<dyn BridgeAudio>,
            hold: Arc::new(FakeHold::default()) as Arc<dyn BridgeHold>,
            engine: None,
            port: 0,
            psk: None,
            allow_unauthenticated: false,
        });
        let error = runtime.start().expect_err("missing PSK must fail closed");
        assert!(error.to_string().contains("PSK"), "explicit error: {error}");
        assert_eq!(runtime.snapshot().phase, WirelessBridgePhase::Error);
        assert!(runtime.snapshot().last_error.is_some());
        assert_eq!(runtime.snapshot().port, 0, "must not bind UDP 33334");
        assert_eq!(runtime.snapshot().auth, WirelessBridgeAuthMode::None);
    }

    #[test]
    fn start_surfaces_a_corrupt_auth_file_error() {
        let runtime = WirelessBridgeRuntime::new(WirelessBridgeConfig {
            audio: Arc::new(FakeAudio::default()) as Arc<dyn BridgeAudio>,
            hold: Arc::new(FakeHold::default()) as Arc<dyn BridgeHold>,
            engine: None,
            port: 0,
            psk: None,
            allow_unauthenticated: false,
        });
        runtime.set_auth_error(Some("认证配置文件格式损坏，无法解析".to_owned()));
        let error = runtime
            .start()
            .expect_err("corrupt auth config must fail closed");
        let text = error.to_string();
        assert!(text.contains("PSK") && text.contains("配置无效"), "{text}");
        assert!(
            text.contains("格式损坏"),
            "must surface the load reason: {text}"
        );
    }

    #[test]
    fn snapshot_reports_authentication_mode() {
        let secured = WirelessBridgeRuntime::new(WirelessBridgeConfig {
            audio: Arc::new(FakeAudio::default()) as Arc<dyn BridgeAudio>,
            hold: Arc::new(FakeHold::default()) as Arc<dyn BridgeHold>,
            engine: None,
            port: 0,
            psk: Some(TEST_PSK),
            allow_unauthenticated: false,
        });
        secured.start().unwrap();
        assert_eq!(secured.snapshot().auth, WirelessBridgeAuthMode::HmacSha256);
        secured.stop().unwrap();

        let dev = WirelessBridgeRuntime::new(WirelessBridgeConfig {
            audio: Arc::new(FakeAudio::default()) as Arc<dyn BridgeAudio>,
            hold: Arc::new(FakeHold::default()) as Arc<dyn BridgeHold>,
            engine: None,
            port: 0,
            psk: None,
            allow_unauthenticated: true,
        });
        dev.start().unwrap();
        assert_eq!(dev.snapshot().auth, WirelessBridgeAuthMode::None);
        dev.stop().unwrap();
    }

    #[test]
    fn stop_is_idempotent_and_reaps_both_worker_threads() {
        let runtime = WirelessBridgeRuntime::new(WirelessBridgeConfig {
            audio: Arc::new(FakeAudio::default()) as Arc<dyn BridgeAudio>,
            hold: Arc::new(FakeHold::default()) as Arc<dyn BridgeHold>,
            engine: None,
            port: 0,
            psk: Some(TEST_PSK),
            allow_unauthenticated: false,
        });
        runtime.start().unwrap();
        assert!(lock(&runtime.net).is_some());
        assert!(lock(&runtime.session).is_some());

        runtime.stop().unwrap();
        assert!(lock(&runtime.net).is_none(), "net thread must be joined");
        assert!(
            lock(&runtime.session).is_none(),
            "session thread must be joined"
        );
        assert_eq!(runtime.snapshot().phase, WirelessBridgePhase::Stopped);
        // 重复 stop 幂等：worker 已不在，不得 panic / 卡住。
        runtime.stop().unwrap();
        runtime.stop().unwrap();
    }

    #[test]
    fn stop_requested_suppresses_traffic_until_restart() {
        let runtime = WirelessBridgeRuntime::new(WirelessBridgeConfig {
            audio: Arc::new(FakeAudio::default()) as Arc<dyn BridgeAudio>,
            hold: Arc::new(FakeHold::default()) as Arc<dyn BridgeHold>,
            engine: None,
            port: 0,
            psk: Some(TEST_PSK),
            allow_unauthenticated: false,
        });
        runtime.start().unwrap();
        let port = runtime.snapshot().port;
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let target = (Ipv4Addr::LOCALHOST, port);
        let claim = HostClaimPayload {
            boot_epoch: 3,
            nonce: 0x1112_1314_1516_1718,
            caps: 3,
            rssi: -40,
        }
        .encode()
        .unwrap();
        client
            .send_to(
                &packet(
                    PacketType::HostClaim,
                    0x0102_0304_0506_0708,
                    0,
                    1,
                    PacketFlags::default(),
                    0,
                    &claim,
                ),
                target,
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(150));

        // stop 标记置位后 net 线程不得再发 heartbeat/beacon；先排空在途数据，
        // 再观察一个心跳周期以上。
        runtime.shared.request_stop();
        std::thread::sleep(Duration::from_millis(100));
        let mut buf = [0u8; 2048];
        while client.recv_from(&mut buf).is_ok() {}
        runtime.stop().unwrap();

        let deadline = Instant::now() + Duration::from_millis(1200);
        let mut late = 0usize;
        while Instant::now() < deadline {
            if client.recv_from(&mut buf).is_ok() {
                late += 1;
            }
        }
        assert_eq!(late, 0, "old bridge task kept sending after stop");

        // 重新 start 会清除 stop 标记，后续 stop 仍幂等。
        runtime.start().unwrap();
        assert!(!runtime.shared.stop_requested());
        runtime.stop().unwrap();
    }
}
