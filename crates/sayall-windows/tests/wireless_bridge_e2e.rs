#![cfg(windows)]
//! G2.5 Wireless Bridge（SABR v1）真实 UDP 端到端与生命周期回归。
//!
//! 这里不 mock socket：每个用例都用 `std::net::UdpSocket` 绑定 `127.0.0.1:0`
//! 冒充桥接器，把真实数据报发给 `WirelessBridgeRuntime` 实际绑定的临时端口
//! （`port: 0`，绝不占用固定 33334）。运行时内部仍走真实收包线程、SABR 解码、
//! 序号/重放窗口、会话线程与按键输入通道；只把**播放设备**替换为
//! [`FakeAudio`]（实现同一个 `BridgeAudio` sink trait）以便观察入队样本数。
//!
//! 覆盖：
//! - 认证握手（HOST_CLAIM → HOST_GRANT）→ heartbeat 授权 → 按键 → PCM →
//!   SESSION_RELEASE，并断言事件分别进入 `EngineMessage` 通道、`BridgeAudio`
//!   入队路径和 voice session 生命周期。
//! - 旧 nonce 重放、错误 AUTH_TAG、未绑定/未授权会话的音频与按键。
//! - 正常结束、音频停滞超时结束、连续两次会话、断连释放按键、旧 generation
//!   的结束/中断不影响新会话。

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use sayall_core::wireless_bridge::auth::{self as bridge_auth, append_tag, Psk};
use sayall_core::wireless_bridge::{
    BridgeKey, HeartbeatPayload, HostClaimPayload, HostGrantPayload, KeyEdge, KeyEventPayload,
    LeaseState, Packet, PacketFlags, PacketType, ReleaseReason, SampleFormat, SessionLeasePayload,
    SessionReleasePayload,
};
use sayall_windows::button_mapping::EngineMessage;
use sayall_windows::raw_input::{ButtonEdge, RemoteButton};
use sayall_windows::wireless_bridge::{
    BridgeAudio, BridgeAudioError, BridgeHold, WirelessBridgeAuthMode, WirelessBridgeConfig,
    WirelessBridgePhase, WirelessBridgeRuntime,
};

/// 仅测试使用的固定 PSK（0x00..0x1f），与 core auth 黄金向量一致。
const TEST_PSK: Psk = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

const BRIDGE_ID: u64 = 0x0bad_c0de_1234_5678;
const OTHER_BRIDGE_ID: u64 = 0xdead_beef_0000_0001;
const BOOT_EPOCH: u32 = 7;
const CLAIM_NONCE: u64 = 0x1122_3344_5566_7788;
const SESSION_A: u32 = 0xA1;
const SESSION_B: u32 = 0xB2;
const SAMPLES_PER_PACKET: usize = 240;

/// 常规等待上限（UDP loopback 几乎不丢，但线程启动/调度需要余量）。
const WAIT: Duration = Duration::from_secs(3);
/// 音频停滞判定是 2.5s（生产构建）+ 500ms 轮询粒度。
const STALL_WAIT: Duration = Duration::from_secs(7);
/// 链路超时是 3×TTL = 3s（生产构建）+ 200ms 收包轮询粒度。
const LINK_LOSS_WAIT: Duration = Duration::from_secs(8);

// ---------------------------------------------------------------------------
// 播放设备替身（唯一允许的测试替身）
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FakeAudio {
    log: Mutex<AudioLog>,
}

#[derive(Default, Clone, Debug)]
struct AudioLog {
    begins: Vec<u64>,
    finishes: Vec<u64>,
    /// 真正命中当前 generation 的中断。
    interrupts: Vec<u64>,
    /// 旧 generation 的迟到 interrupt：必须被 sink 拒绝。
    skipped_interrupts: Vec<u64>,
    /// 旧 generation 的迟到 finish：必须被 sink 拒绝。
    stale_finishes: Vec<u64>,
    enqueues: Vec<(u64, usize)>,
    stale_enqueues: Vec<u64>,
    current: Option<u64>,
}

impl FakeAudio {
    /// 回调运行在会话线程上：取锁失败不 panic，只是丢一条统计。
    fn record(&self, update: impl FnOnce(&mut AudioLog)) {
        if let Ok(mut log) = self.log.lock() {
            update(&mut log);
        }
    }

    fn snapshot(&self) -> AudioLog {
        self.log.lock().map(|log| log.clone()).unwrap_or_default()
    }

    fn total_samples(&self) -> usize {
        self.snapshot()
            .enqueues
            .iter()
            .map(|(_, samples)| *samples)
            .sum()
    }
}

impl BridgeAudio for FakeAudio {
    fn begin(&self, generation: u64) -> Result<(), BridgeAudioError> {
        self.record(|log| {
            log.begins.push(generation);
            log.current = Some(generation);
        });
        Ok(())
    }

    fn enqueue(&self, generation: u64, samples: Vec<i16>) -> Result<(), BridgeAudioError> {
        self.record(|log| {
            if log.current == Some(generation) {
                log.enqueues.push((generation, samples.len()));
            } else {
                log.stale_enqueues.push(generation);
            }
        });
        Ok(())
    }

    fn finish(&self, generation: u64) -> Result<(), BridgeAudioError> {
        let mut stale = false;
        self.record(|log| {
            if log.current == Some(generation) {
                log.finishes.push(generation);
                log.current = None;
            } else {
                log.stale_finishes.push(generation);
                stale = true;
            }
        });
        if stale {
            // 与 AudioRuntime 的 generation 校验一致：迟到的 finish 不得顶掉新会话。
            Err(BridgeAudioError::Other(
                "stale generation finish rejected".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    fn interrupt_if_generation(&self, generation: u64) -> Result<(), BridgeAudioError> {
        self.record(|log| {
            if log.current == Some(generation) {
                log.interrupts.push(generation);
                log.current = None;
            } else {
                log.skipped_interrupts.push(generation);
            }
        });
        Ok(())
    }

    fn ready(&self) -> bool {
        true
    }
}

#[derive(Default)]
struct FakeHold {
    log: Mutex<HoldLog>,
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
struct HoldLog {
    presses: u32,
    releases: u32,
}

impl FakeHold {
    fn snapshot(&self) -> HoldLog {
        self.log.lock().map(|log| *log).unwrap_or_default()
    }
}

impl BridgeHold for FakeHold {
    fn press(&self) -> Result<(), String> {
        if let Ok(mut log) = self.log.lock() {
            log.presses += 1;
        }
        Ok(())
    }

    fn release(&self) -> Result<(), String> {
        if let Ok(mut log) = self.log.lock() {
            log.releases += 1;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 运行时夹具
// ---------------------------------------------------------------------------

struct BridgeHarness {
    runtime: WirelessBridgeRuntime,
    audio: Arc<FakeAudio>,
    hold: Arc<FakeHold>,
    engine: Receiver<EngineMessage>,
    port: u16,
}

impl BridgeHarness {
    fn start() -> Self {
        let audio = Arc::new(FakeAudio::default());
        let hold = Arc::new(FakeHold::default());
        let (engine_tx, engine) = mpsc::channel();
        let runtime = WirelessBridgeRuntime::new(WirelessBridgeConfig {
            audio: Arc::clone(&audio) as Arc<dyn BridgeAudio>,
            hold: Arc::clone(&hold) as Arc<dyn BridgeHold>,
            engine: Some(engine_tx),
            port: 0,
            psk: Some(TEST_PSK),
            allow_unauthenticated: false,
        });
        runtime.start().expect("start wireless bridge runtime");
        let port = runtime.snapshot().port;
        assert_ne!(port, 0, "runtime must publish the kernel-assigned port");
        assert_ne!(port, 33_334, "tests must not bind the fixed bridge port");
        Self {
            runtime,
            audio,
            hold,
            engine,
            port,
        }
    }

    fn addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.port))
    }
}

impl Drop for BridgeHarness {
    fn drop(&mut self) {
        // 用例失败/panic 时也必须停掉后台线程，避免拖住测试进程。
        let _ = self.runtime.stop();
    }
}

// ---------------------------------------------------------------------------
// 冒充桥接器的真实 UDP 端点
// ---------------------------------------------------------------------------

struct Device {
    socket: UdpSocket,
    psk: Psk,
    bridge_id: u64,
}

impl Device {
    fn connect(runtime: SocketAddr, bridge_id: u64) -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind fake bridge socket");
        socket.connect(runtime).expect("connect fake bridge socket");
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("set fake bridge read timeout");
        Self {
            socket,
            psk: TEST_PSK,
            bridge_id,
        }
    }

    fn send(&self, bytes: &[u8]) {
        self.socket.send(bytes).expect("send datagram to runtime");
    }

    fn claim(&self, boot_epoch: u32, nonce: u64, sequence: u32) -> Vec<u8> {
        let payload = HostClaimPayload {
            boot_epoch,
            nonce,
            caps: 0x0007,
            rssi: -40,
        }
        .encode()
        .expect("encode HOST_CLAIM");
        let bytes = sign(
            &self.psk,
            PacketType::HostClaim,
            PacketFlags::default(),
            self.bridge_id,
            0,
            sequence,
            0,
            &payload,
        );
        self.send(&bytes);
        bytes
    }

    fn heartbeat(&self, lease_epoch: u32, sequence: u32, last_audio_seq: u32) {
        let payload = HeartbeatPayload {
            lease_epoch,
            last_audio_seq,
        }
        .encode();
        self.send(&sign(
            &self.psk,
            PacketType::Heartbeat,
            PacketFlags::default(),
            self.bridge_id,
            0,
            sequence,
            0,
            &payload,
        ));
    }

    fn lease(
        &self,
        session_id: u32,
        sequence: u32,
        timestamp: u32,
        lease_state: LeaseState,
        lease_epoch: u32,
    ) {
        let payload = SessionLeasePayload {
            lease_state,
            status_bits: 0,
            lease_ttl_ms: 1_000,
            rx_port: 0,
            lease_epoch,
        }
        .encode()
        .expect("encode SESSION_LEASE");
        self.send(&sign(
            &self.psk,
            PacketType::SessionLease,
            PacketFlags::default(),
            self.bridge_id,
            session_id,
            sequence,
            timestamp,
            &payload,
        ));
    }

    fn key(&self, sequence: u32, key: BridgeKey, edge: KeyEdge, pressed_mask: u32) {
        let payload = KeyEventPayload {
            key,
            edge,
            pressed_mask,
        }
        .encode()
        .expect("encode KEY_EVENT");
        self.send(&sign(
            &self.psk,
            PacketType::KeyEvent,
            PacketFlags::KEY_STATE_SNAPSHOT,
            self.bridge_id,
            0,
            sequence,
            0,
            &payload,
        ));
    }

    fn audio(
        &self,
        session_id: u32,
        sequence: u32,
        timestamp: u32,
        samples: &[i16],
        session_end: bool,
    ) {
        let bytes = self.audio_bytes(session_id, sequence, timestamp, samples, session_end);
        self.send(&bytes);
    }

    fn audio_bytes(
        &self,
        session_id: u32,
        sequence: u32,
        timestamp: u32,
        samples: &[i16],
        session_end: bool,
    ) -> Vec<u8> {
        let mut payload = Vec::with_capacity(samples.len() * 2);
        for sample in samples {
            payload.extend_from_slice(&sample.to_le_bytes());
        }
        let flags = if session_end {
            PacketFlags::SESSION_END
        } else {
            PacketFlags::default()
        };
        sign(
            &self.psk,
            PacketType::AudioPcm,
            flags,
            self.bridge_id,
            session_id,
            sequence,
            timestamp,
            &payload,
        )
    }

    fn release(&self, session_id: u32, sequence: u32, timestamp: u32, reason: ReleaseReason) {
        let payload = SessionReleasePayload { reason }.encode();
        self.send(&sign(
            &self.psk,
            PacketType::SessionRelease,
            PacketFlags::default(),
            self.bridge_id,
            session_id,
            sequence,
            timestamp,
            &payload,
        ));
    }

    fn key_bytes(
        &self,
        sequence: u32,
        key: BridgeKey,
        edge: KeyEdge,
        pressed_mask: u32,
    ) -> Vec<u8> {
        let payload = KeyEventPayload {
            key,
            edge,
            pressed_mask,
        }
        .encode()
        .expect("encode KEY_EVENT");
        sign(
            &self.psk,
            PacketType::KeyEvent,
            PacketFlags::KEY_STATE_SNAPSHOT,
            self.bridge_id,
            0,
            sequence,
            0,
            &payload,
        )
    }

    fn recv_grant(&self) -> HostGrantPayload {
        let deadline = Instant::now() + WAIT;
        let mut buf = [0u8; 2048];
        loop {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for HOST_GRANT"
            );
            match self.socket.recv(&mut buf) {
                Ok(length) => {
                    let Ok(packet) = Packet::decode(&buf[..length]) else {
                        continue;
                    };
                    if packet.packet_type == PacketType::HostGrant {
                        bridge_auth::verify(&self.psk, &buf[..length])
                            .expect("HOST_GRANT must carry a valid auth tag");
                        return HostGrantPayload::decode(packet.payload)
                            .expect("decode HOST_GRANT payload");
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => panic!("recv HOST_GRANT failed: {error}"),
            }
        }
    }

    /// 统计给定窗口内收到的 HOST_GRANT 数量；用于证明重放/坏 tag 不产生新授权。
    fn grants_within(&self, within: Duration) -> usize {
        let deadline = Instant::now() + within;
        let mut grants = 0;
        let mut buf = [0u8; 2048];
        while Instant::now() < deadline {
            match self.socket.recv(&mut buf) {
                Ok(length) => {
                    if let Ok(packet) = Packet::decode(&buf[..length]) {
                        if packet.packet_type == PacketType::HostGrant {
                            grants += 1;
                        }
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => panic!("recv while waiting for silence failed: {error}"),
            }
        }
        grants
    }

    fn recv_release(&self, within: Duration) -> Option<(u32, ReleaseReason)> {
        let deadline = Instant::now() + within;
        let mut buf = [0u8; 2048];
        while Instant::now() < deadline {
            match self.socket.recv(&mut buf) {
                Ok(length) => {
                    let Ok(packet) = Packet::decode(&buf[..length]) else {
                        continue;
                    };
                    if packet.packet_type != PacketType::SessionRelease {
                        continue;
                    }
                    bridge_auth::verify(&self.psk, &buf[..length])
                        .expect("SESSION_RELEASE must carry a valid auth tag");
                    let payload = SessionReleasePayload::decode(packet.payload)
                        .expect("decode SESSION_RELEASE payload");
                    return Some((packet.session_id, payload.reason));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => panic!("recv SESSION_RELEASE failed: {error}"),
            }
        }
        None
    }
}

fn sign(
    psk: &Psk,
    packet_type: PacketType,
    flags: PacketFlags,
    bridge_id: u64,
    session_id: u32,
    sequence: u32,
    timestamp: u32,
    payload: &[u8],
) -> Vec<u8> {
    let (sample_format, sample_count) = if packet_type == PacketType::AudioPcm {
        (
            SampleFormat::PcmS16Le16kMono,
            u16::try_from(payload.len() / 2).expect("sample count fits u16"),
        )
    } else {
        (SampleFormat::None, 0)
    };
    let packet = Packet::new(
        packet_type,
        flags,
        sample_format,
        bridge_id,
        session_id,
        sequence,
        timestamp,
        sample_count,
        payload,
    );
    let mut bytes = packet.encode().expect("encode SABR packet");
    append_tag(psk, &mut bytes).expect("append auth tag");
    bytes
}

// ---------------------------------------------------------------------------
// 断言与流程辅助
// ---------------------------------------------------------------------------

fn wait_until(mut condition: impl FnMut() -> bool, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn collect_edges(
    engine: &Receiver<EngineMessage>,
    expected: usize,
    within: Duration,
) -> Vec<ButtonEdge> {
    let deadline = Instant::now() + within;
    let mut edges = Vec::new();
    while edges.len() < expected && Instant::now() < deadline {
        match engine.try_recv() {
            Ok(EngineMessage::GateEdge(edge)) => edges.push(edge),
            Ok(other) => panic!("wireless bridge emitted an unexpected engine message: {other:?}"),
            Err(TryRecvError::Empty) => thread::sleep(Duration::from_millis(5)),
            Err(TryRecvError::Disconnected) => break,
        }
    }
    edges
}

/// claim → grant → heartbeat（证明设备收到 GRANT）。
fn handshake(bridge: &BridgeHarness, device: &Device, nonce: u64) -> HostGrantPayload {
    device.claim(BOOT_EPOCH, nonce, 1);
    let grant = device.recv_grant();
    assert_eq!(grant.nonce_echo, nonce, "grant must echo the claim nonce");
    assert_eq!(
        grant.rx_port, bridge.port,
        "grant must advertise the runtime's bound port"
    );
    assert_ne!(grant.lease_epoch, 0, "grant must carry a lease epoch");
    device.heartbeat(grant.lease_epoch, 0, 0);
    assert!(
        wait_until(|| bridge.runtime.snapshot().authorized, WAIT),
        "heartbeat with the granted lease epoch must authorize the bridge"
    );
    grant
}

fn start_session(
    bridge: &BridgeHarness,
    device: &Device,
    session_id: u32,
    sequence: u32,
    timestamp: u32,
    lease_epoch: u32,
    expected_begins: usize,
) {
    device.lease(
        session_id,
        sequence,
        timestamp,
        LeaseState::Active,
        lease_epoch,
    );
    assert!(
        wait_until(
            || bridge.audio.snapshot().begins.len() == expected_begins,
            WAIT
        ),
        "voice session {session_id} did not reach the audio sink begin path"
    );
}

// ---------------------------------------------------------------------------
// A. 端到端：真实 UDP → 收包/会话路径
// ---------------------------------------------------------------------------

#[test]
fn bridge_flow_reaches_engine_audio_and_session_paths() {
    let bridge = BridgeHarness::start();
    let device = Device::connect(bridge.addr(), BRIDGE_ID);

    // 1. HOST_CLAIM → HOST_GRANT（认证握手）。
    device.claim(BOOT_EPOCH, CLAIM_NONCE, 1);
    let grant = device.recv_grant();
    assert_eq!(grant.nonce_echo, CLAIM_NONCE);
    assert_eq!(grant.rx_port, bridge.port);
    let claimed = bridge.runtime.snapshot();
    assert!(
        !claimed.authorized,
        "a claim alone must not authorize the bridge before the grant is accepted"
    );
    assert_eq!(claimed.phase, WirelessBridgePhase::Listening);
    assert_eq!(
        claimed.bridge_id.as_deref(),
        Some(format!("{BRIDGE_ID:016x}").as_str())
    );
    assert_eq!(claimed.auth, WirelessBridgeAuthMode::HmacSha256);

    // 2. 设备用 GRANT 里的 lease_epoch 发 heartbeat = 接受授权的证据。
    device.heartbeat(grant.lease_epoch, 0, 0);
    assert!(
        wait_until(|| bridge.runtime.snapshot().authorized, WAIT),
        "heartbeat must move the bridge into the authorized state"
    );
    assert_eq!(
        bridge.runtime.snapshot().phase,
        WirelessBridgePhase::DeviceLinked
    );

    // 3. 按键事件必须进入映射引擎的输入通道。
    device.key(1, BridgeKey::Ok, KeyEdge::Press, BridgeKey::Ok.bit());
    device.key(2, BridgeKey::Ok, KeyEdge::Release, 0);
    let edges = collect_edges(&bridge.engine, 2, WAIT);
    assert_eq!(
        edges,
        vec![
            ButtonEdge {
                button: RemoteButton::Ok,
                is_pressed: true,
            },
            ButtonEdge {
                button: RemoteButton::Ok,
                is_pressed: false,
            },
        ],
        "KEY_EVENT must arrive at ButtonMappingRuntime's input channel as GateEdge"
    );
    assert!(
        wait_until(|| bridge.runtime.snapshot().key_events == 2, WAIT),
        "both key edges must be consumed by the session driver"
    );

    // 4. SESSION_LEASE(active) 开启真实 voice session。
    start_session(&bridge, &device, SESSION_A, 1, 1_000, grant.lease_epoch, 1);
    assert!(
        wait_until(|| bridge.hold.snapshot().presses == 1, WAIT),
        "session start must press the hold shortcut"
    );
    let started = bridge.runtime.snapshot();
    assert_eq!(started.phase, WirelessBridgePhase::Streaming);
    assert_eq!(started.sessions, 1, "exactly one voice session started");
    assert_eq!(started.generation, 1);

    // 5. PCM 块必须进入 AudioRuntime 的入队路径（替身记录同一 sink trait）。
    device.audio(SESSION_A, 1, 1_100, &[1_000; SAMPLES_PER_PACKET], false);
    device.audio(SESSION_A, 2, 1_200, &[-1_000; SAMPLES_PER_PACKET], false);
    assert!(
        wait_until(
            || bridge.audio.total_samples() == 2 * SAMPLES_PER_PACKET,
            WAIT
        ),
        "both PCM blocks must be enqueued with their full sample counts"
    );
    let audio = bridge.audio.snapshot();
    assert_eq!(
        audio.enqueues,
        vec![(1, SAMPLES_PER_PACKET), (1, SAMPLES_PER_PACKET),],
        "samples must be enqueued under the session's generation"
    );
    assert!(audio.stale_enqueues.is_empty());

    // 6. SESSION_RELEASE 正常结束：begin/finish 各一次。
    device.release(SESSION_A, 1, 1_300, ReleaseReason::Normal);
    assert!(
        wait_until(|| bridge.audio.snapshot().finishes == vec![1], WAIT),
        "SESSION_RELEASE must finish the active voice session"
    );
    let finished = bridge.runtime.snapshot();
    assert_eq!(finished.sessions, 1, "exactly one voice session started");
    assert_eq!(finished.audio_packets, 2, "both PCM packets were accepted");
    assert_eq!(finished.key_events, 2, "both key edges were mapped");
    assert_eq!(finished.phase, WirelessBridgePhase::DeviceLinked);
    assert_eq!(
        finished.bridge_id.as_deref(),
        Some(format!("{BRIDGE_ID:016x}").as_str())
    );
    assert_eq!(
        bridge.hold.snapshot(),
        HoldLog {
            presses: 1,
            releases: 1
        },
        "hold shortcut must be released exactly once"
    );

    // 7. 会话结束后的迟到音频必须被丢弃，不能复活会话或再次入队。
    let late_before = bridge.runtime.snapshot().late_audio;
    device.audio(SESSION_A, 3, 1_400, &[7; 16], false);
    assert!(
        wait_until(
            || bridge.runtime.snapshot().late_audio == late_before + 1,
            WAIT
        ),
        "audio after SESSION_RELEASE must be counted as late and dropped"
    );
    assert_eq!(bridge.audio.total_samples(), 2 * SAMPLES_PER_PACKET);

    // 8. 收包计数覆盖整条认证链路（claim/heartbeat/key/lease/audio/release）。
    assert_eq!(finished.packets, 8);
}

// ---------------------------------------------------------------------------
// B. 安全与生命周期回归
// ---------------------------------------------------------------------------

#[test]
fn replayed_claim_nonce_is_rejected_even_with_new_sequence() {
    let bridge = BridgeHarness::start();
    let device = Device::connect(bridge.addr(), BRIDGE_ID);

    let claim = device.claim(BOOT_EPOCH, CLAIM_NONCE, 1);
    let grant = device.recv_grant();
    assert_eq!(grant.nonce_echo, CLAIM_NONCE);

    // 逐字节重放旧 claim：nonce 已见过，必须在序号窗口之前被拒。
    let out_of_order = bridge.runtime.snapshot().out_of_order;
    device.send(&claim);
    assert!(
        wait_until(
            || bridge.runtime.snapshot().out_of_order == out_of_order + 1,
            WAIT
        ),
        "byte-identical claim replay must be rejected by the nonce memory"
    );

    // 同一旧 nonce 换更高序号重新签名：新鲜度来自 nonce，不是序号。
    device.claim(BOOT_EPOCH, CLAIM_NONCE, 2);
    assert!(
        wait_until(
            || bridge.runtime.snapshot().out_of_order == out_of_order + 2,
            WAIT
        ),
        "old nonce must be rejected regardless of sequence number"
    );

    assert_eq!(
        device.grants_within(Duration::from_millis(600)),
        0,
        "replayed claims must not produce another HOST_GRANT"
    );
    assert!(
        !bridge.runtime.snapshot().authorized,
        "replay must not authorize the bridge"
    );

    // 重放没有破坏原绑定：原 GRANT 的 lease_epoch 仍能完成授权。
    device.heartbeat(grant.lease_epoch, 0, 0);
    assert!(
        wait_until(|| bridge.runtime.snapshot().authorized, WAIT),
        "the legitimate binding must survive rejected claim replays"
    );
}

#[test]
fn tampered_auth_tag_is_rejected_without_key_or_audio_side_effects() {
    let bridge = BridgeHarness::start();
    let device = Device::connect(bridge.addr(), BRIDGE_ID);
    let grant = handshake(&bridge, &device, CLAIM_NONCE);
    start_session(&bridge, &device, SESSION_A, 1, 1_000, grant.lease_epoch, 1);

    // 正确的模板只损坏 AUTH_TAG；包头/payload 仍然可解析，但必须验签失败。
    let mut bad_key = device.key_bytes(1, BridgeKey::Ok, KeyEdge::Press, BridgeKey::Ok.bit());
    *bad_key.last_mut().expect("key packet has a tag") ^= 0xA5;
    device.send(&bad_key);

    let mut bad_audio = device.audio_bytes(SESSION_A, 1, 1_100, &[42; SAMPLES_PER_PACKET], false);
    *bad_audio.last_mut().expect("audio packet has a tag") ^= 0x5A;
    device.send(&bad_audio);

    assert!(
        wait_until(|| bridge.runtime.snapshot().auth_failures == 2, WAIT),
        "both tampered packets must be counted as auth failures"
    );

    // 不产生任何按键/音频副作用。
    assert!(
        collect_edges(&bridge.engine, 1, Duration::from_millis(250)).is_empty(),
        "tampered KEY_EVENT must never reach the mapping engine"
    );
    assert!(
        bridge.audio.snapshot().enqueues.is_empty(),
        "tampered AUDIO_PCM must never reach the audio sink"
    );
    let after_bad = bridge.runtime.snapshot();
    assert_eq!(after_bad.key_events, 0);
    assert_eq!(after_bad.audio_packets, 0);

    // 坏包没有消耗序号窗口：同样序号的合法包必须被接受。
    device.key(1, BridgeKey::Ok, KeyEdge::Press, BridgeKey::Ok.bit());
    device.key(2, BridgeKey::Ok, KeyEdge::Release, 0);
    let edges = collect_edges(&bridge.engine, 2, WAIT);
    assert_eq!(
        edges,
        vec![
            ButtonEdge {
                button: RemoteButton::Ok,
                is_pressed: true,
            },
            ButtonEdge {
                button: RemoteButton::Ok,
                is_pressed: false,
            },
        ]
    );
    device.audio(SESSION_A, 1, 1_200, &[43; SAMPLES_PER_PACKET], false);
    assert!(
        wait_until(|| bridge.audio.total_samples() == SAMPLES_PER_PACKET, WAIT),
        "valid packets after rejected ones must still be processed"
    );
}

#[test]
fn packets_outside_an_authorized_bridge_are_dropped() {
    let bridge = BridgeHarness::start();
    let device = Device::connect(bridge.addr(), BRIDGE_ID);

    // 1) 从未 claim/grant 的来源：合法签名也不行，必须停在绑定检查之外。
    device.key(1, BridgeKey::Ok, KeyEdge::Press, BridgeKey::Ok.bit());
    device.audio(SESSION_A, 1, 1_000, &[9; SAMPLES_PER_PACKET], false);
    assert!(
        wait_until(|| bridge.runtime.snapshot().bad_packets == 2, WAIT),
        "unbound key/audio must be counted as bad packets"
    );
    assert!(
        collect_edges(&bridge.engine, 1, Duration::from_millis(250)).is_empty(),
        "unbound KEY_EVENT must not reach the engine"
    );
    let unbound = bridge.audio.snapshot();
    assert!(unbound.begins.is_empty());
    assert!(unbound.enqueues.is_empty());

    // 2) 已授权但未 SESSION_LEASE 的音频：没有活动会话，必须丢弃。
    let _grant = handshake(&bridge, &device, CLAIM_NONCE);
    let late_before = bridge.runtime.snapshot().late_audio;
    device.audio(SESSION_A, 1, 1_100, &[9; SAMPLES_PER_PACKET], false);
    assert!(
        wait_until(
            || bridge.runtime.snapshot().late_audio == late_before + 1,
            WAIT
        ),
        "audio for a session without an active lease must be dropped"
    );
    assert!(bridge.audio.snapshot().begins.is_empty());
    assert!(bridge.audio.snapshot().enqueues.is_empty());

    // 3) 另一个 bridge_id 的按键（即使签名正确）：绑定不匹配，必须丢弃。
    let impostor = Device::connect(bridge.addr(), OTHER_BRIDGE_ID);
    let bad_before = bridge.runtime.snapshot().bad_packets;
    impostor.key(1, BridgeKey::Ok, KeyEdge::Press, BridgeKey::Ok.bit());
    assert!(
        wait_until(
            || bridge.runtime.snapshot().bad_packets == bad_before + 1,
            WAIT
        ),
        "KEY_EVENT from a different bridge_id must be rejected"
    );
    assert!(
        collect_edges(&bridge.engine, 1, Duration::from_millis(250)).is_empty(),
        "impostor key must not reach the engine"
    );
}

#[test]
fn silent_session_ends_by_stall_and_emits_release() {
    let bridge = BridgeHarness::start();
    let device = Device::connect(bridge.addr(), BRIDGE_ID);
    let grant = handshake(&bridge, &device, CLAIM_NONCE);
    start_session(&bridge, &device, SESSION_A, 1, 1_000, grant.lease_epoch, 1);
    // 从发送最后一块 PCM 之前开始计时：音频停滞必须至少等满 2.5s。
    let started = Instant::now();
    device.audio(SESSION_A, 1, 1_100, &[5; SAMPLES_PER_PACKET], false);
    assert!(
        wait_until(|| bridge.audio.total_samples() == SAMPLES_PER_PACKET, WAIT),
        "first PCM block must be enqueued"
    );

    // 只发 heartbeat 保持链路存活，不再发音频：2.5s 后必须按音频停滞结束。
    let mut heartbeat_sequence = 1;
    while started.elapsed() < STALL_WAIT {
        if !bridge.audio.snapshot().interrupts.is_empty() {
            break;
        }
        device.heartbeat(grant.lease_epoch, heartbeat_sequence, 1);
        heartbeat_sequence = heartbeat_sequence.wrapping_add(1);
        thread::sleep(Duration::from_millis(250));
    }

    let audio = bridge.audio.snapshot();
    assert_eq!(
        audio.interrupts,
        vec![1],
        "audio stall must interrupt the current generation"
    );
    assert!(
        audio.finishes.is_empty(),
        "stall is an abnormal end and must not use the normal finish path"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(2_400),
        "session ended before the 2.5s audio-stall threshold"
    );
    assert!(
        wait_until(|| bridge.hold.snapshot().releases == 1, WAIT),
        "stalled session must release the hold shortcut"
    );

    // 运行时必须把结束原因回传给设备（而不是静默结束）。
    let release = device
        .recv_release(Duration::from_secs(2))
        .expect("stalled session must send SESSION_RELEASE to the bridge");
    assert_eq!(release.0, SESSION_A);
    assert_eq!(release.1, ReleaseReason::AudioFailure);
}

#[test]
fn two_consecutive_sessions_each_start_and_finish_once() {
    let bridge = BridgeHarness::start();
    let device = Device::connect(bridge.addr(), BRIDGE_ID);
    let grant = handshake(&bridge, &device, CLAIM_NONCE);

    start_session(&bridge, &device, SESSION_A, 1, 1_000, grant.lease_epoch, 1);
    device.audio(SESSION_A, 1, 1_100, &[11; SAMPLES_PER_PACKET], false);
    assert!(wait_until(
        || bridge.audio.total_samples() == SAMPLES_PER_PACKET,
        WAIT
    ));
    device.release(SESSION_A, 1, 1_200, ReleaseReason::Normal);
    assert!(
        wait_until(|| bridge.audio.snapshot().finishes == vec![1], WAIT),
        "first session must finish once"
    );

    start_session(&bridge, &device, SESSION_B, 2, 2_000, grant.lease_epoch, 2);
    device.audio(SESSION_B, 1, 2_100, &[22; SAMPLES_PER_PACKET], false);
    assert!(
        wait_until(
            || bridge.audio.total_samples() == 2 * SAMPLES_PER_PACKET,
            WAIT
        ),
        "second session must enqueue its own audio"
    );
    device.release(SESSION_B, 1, 2_200, ReleaseReason::Normal);
    assert!(
        wait_until(|| bridge.audio.snapshot().finishes == vec![1, 2], WAIT),
        "second session must finish once"
    );

    let audio = bridge.audio.snapshot();
    assert_eq!(audio.begins, vec![1, 2]);
    assert_eq!(audio.finishes, vec![1, 2]);
    assert_eq!(audio.interrupts, Vec::<u64>::new());
    assert_eq!(audio.stale_finishes, Vec::<u64>::new());
    assert_eq!(bridge.runtime.snapshot().sessions, 2);
    assert_eq!(
        bridge.hold.snapshot(),
        HoldLog {
            presses: 2,
            releases: 2
        },
        "each session must press/release the hold shortcut exactly once"
    );
}

#[test]
fn link_timeout_releases_pressed_key() {
    let bridge = BridgeHarness::start();
    let device = Device::connect(bridge.addr(), BRIDGE_ID);
    let _grant = handshake(&bridge, &device, CLAIM_NONCE);

    // 按下 Ok 后彻底静默：3×TTL 后运行时判定链路失效。
    device.key(1, BridgeKey::Ok, KeyEdge::Press, BridgeKey::Ok.bit());
    let pressed = collect_edges(&bridge.engine, 1, WAIT);
    assert_eq!(
        pressed,
        vec![ButtonEdge {
            button: RemoteButton::Ok,
            is_pressed: true,
        }]
    );

    let edges = collect_edges(&bridge.engine, 1, LINK_LOSS_WAIT);
    assert_eq!(
        edges,
        vec![ButtonEdge {
            button: RemoteButton::Ok,
            is_pressed: false,
        }],
        "link timeout must release keys pressed by this source"
    );
    assert!(
        wait_until(|| !bridge.runtime.snapshot().authorized, WAIT),
        "link timeout must clear the authorized state"
    );
    assert_eq!(
        bridge.audio.snapshot().begins,
        Vec::<u64>::new(),
        "this scenario must not create a voice session"
    );
}

#[test]
fn stale_session_release_and_audio_cannot_end_new_session() {
    let bridge = BridgeHarness::start();
    let device = Device::connect(bridge.addr(), BRIDGE_ID);
    let grant = handshake(&bridge, &device, CLAIM_NONCE);

    // 会话 A 建立并入队一块音频。
    start_session(&bridge, &device, SESSION_A, 1, 1_000, grant.lease_epoch, 1);
    device.audio(SESSION_A, 1, 1_100, &[10; SAMPLES_PER_PACKET], false);
    assert!(wait_until(
        || bridge.audio.total_samples() == SAMPLES_PER_PACKET,
        WAIT
    ));

    // 会话 B 直接顶替 A：驱动用 generation 中断旧 owner，再开始新 owner。
    start_session(&bridge, &device, SESSION_B, 2, 2_000, grant.lease_epoch, 2);
    assert!(
        wait_until(|| bridge.audio.snapshot().interrupts == vec![1], WAIT),
        "superseded session A must be interrupted with its own generation"
    );
    device.audio(SESSION_B, 1, 2_100, &[20; SAMPLES_PER_PACKET], false);
    assert!(
        wait_until(
            || bridge.audio.total_samples() == 2 * SAMPLES_PER_PACKET,
            WAIT
        ),
        "session B must survive the old generation's interrupt"
    );

    // 旧会话 A 的迟到 RELEASE 与 AUDIO：都不能结束/污染 B。
    let late_before = bridge.runtime.snapshot().late_audio;
    device.release(SESSION_A, 1, 2_200, ReleaseReason::Normal);
    device.audio(SESSION_A, 2, 2_300, &[30; SAMPLES_PER_PACKET], false);
    assert!(
        wait_until(
            || bridge.runtime.snapshot().late_audio == late_before + 1,
            WAIT
        ),
        "late audio for the superseded session must be dropped"
    );
    thread::sleep(Duration::from_millis(150));
    assert_eq!(
        bridge.audio.snapshot().finishes,
        Vec::<u64>::new(),
        "stale SESSION_RELEASE must not finish the new session"
    );

    // 会话 B 继续接收音频并正常结束：finish 只作用于 generation 2。
    device.audio(SESSION_B, 2, 2_400, &[21; SAMPLES_PER_PACKET], false);
    assert!(
        wait_until(
            || bridge.audio.total_samples() == 3 * SAMPLES_PER_PACKET,
            WAIT
        ),
        "new session must keep accepting audio after the stale release"
    );
    device.release(SESSION_B, 1, 2_500, ReleaseReason::Normal);
    assert!(
        wait_until(|| bridge.audio.snapshot().finishes == vec![2], WAIT),
        "only the current generation may finish"
    );

    let audio = bridge.audio.snapshot();
    assert_eq!(audio.begins, vec![1, 2]);
    assert_eq!(audio.finishes, vec![2]);
    assert_eq!(audio.interrupts, vec![1]);
    assert_eq!(
        audio.stale_finishes,
        Vec::<u64>::new(),
        "stale release must never reach the audio sink's finish path"
    );
    assert_eq!(
        audio.skipped_interrupts,
        Vec::<u64>::new(),
        "only the old generation's real interrupt was attempted"
    );
    // 断连/旧代际清理之外，B 的 generation 从未被旧包改写。
    assert_eq!(bridge.runtime.snapshot().sessions, 2);
}
