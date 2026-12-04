//! Wireless Bridge UDP 收包线程：BEACON/GRANT/HEARTBEAT、SABR 解析、序号、会话命令。
//!
//! 这里不碰音频设备：PCM 只转成命令交给 session 线程，避免网络抖动与 WASAPI
//! 重开互相拖死。所有发送都带失败容忍；BLE/网络回调里没有阻塞式 UDP。

use std::collections::{HashMap, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sayall_core::wireless_bridge::{
    auth, BeaconPayload, Direction, HeartbeatPayload, HostClaimPayload, HostGrantPayload,
    KeyEventPayload, LeaseState, Packet, PacketFlags, PacketType, ReleaseReason, ReplayKey,
    SampleFormat, SequenceDecision, SequenceWindow, SessionLeasePayload, SessionReleasePayload,
};

use super::session::{BridgeAudio, BridgeAudioError, BridgeHold, SessionCommand};
use super::{AuthConfig, Shared};

const BEACON_INTERVAL: Duration = Duration::from_secs(1);
const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(500);
const LEASE_TTL_MS: u16 = 1000;
/// 3×TTL 无包即判定设备/链路失效。
/// 单测进程跑 500+ 个并行用例时线程可能被饿 >3s，测试构建放宽到 30s；
/// 生产构建仍是 3s（协议 §5.6 的 3×TTL 语义不变）。
#[cfg(not(test))]
const LINK_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(test)]
const LINK_TIMEOUT: Duration = Duration::from_secs(30);
/// 会话结束后保留 session_id 墓碑，拒绝迟到音频。
const TOMBSTONE_TTL: Duration = Duration::from_secs(10);
/// 每个 bridge 记住多少条已接受的 claim nonce；claim 间隔 >= 2 s，
/// 32 条足以覆盖一次链路抖动，又不会无限增长。
const CLAIM_NONCE_MEMORY: usize = 32;

const STATUS_PCM: u8 = 0x01;
const STATUS_AUDIO_READY: u8 = 0x02;
const STATUS_HOTKEY_READY: u8 = 0x04;

struct BoundDevice {
    bridge_id: u64,
    boot_epoch: u32,
    addr: SocketAddr,
    lease_epoch: u32,
    last_seen: Instant,
    session: Option<u32>,
    /// Set only after a heartbeat/lease/audio/key proves the bridge accepted our grant.
    authorized: bool,
    /// 当前 `lease_epoch` 是否已被设备证实：只有设备确实收到并接受本次
    /// HOST_GRANT 后，才会用该 epoch 发送心跳/租约。claim 本身可被原样
    /// 重放，因此仅凭 claim 建立的绑定只是候选，不能独占 PC。
    lease_confirmed: bool,
    /// 本 boot_epoch 内见过的最大 session 时间戳（设备本地毫秒）。
    ///
    /// 不仅记录当前 session 的起点，也记录结束沿（End/Release/SESSION_END）
    /// 的时间戳。tombstone 只保 10 s；此高水位不随 TTL 过期，保证过期租约
    /// 不会被墓碑过期后的迟到/重复 Active 复活，也保证旧 owner 不能用更早
    /// 的时间戳覆盖新 owner（u32 回绕由 `timestamp_after` 处理）。
    session_high_water: Option<u32>,
    /// 已结束/被顶替的 session tombstone；同一 id 在 TTL 内不得复活。
    tombstones: Vec<(u32, Instant)>,
}

impl BoundDevice {
    /// 只抬高水位，不允许迟到包把高水位调低。
    fn note_session_timestamp(&mut self, timestamp: u32) {
        let raise = self
            .session_high_water
            .map_or(true, |current| timestamp_after(timestamp, current));
        if raise {
            self.session_high_water = Some(timestamp);
        }
    }
    fn is_tombstoned(&self, session_id: u32) -> bool {
        self.tombstones
            .iter()
            .any(|(ended, at)| *ended == session_id && at.elapsed() < TOMBSTONE_TTL)
    }

    fn add_tombstone(&mut self, session_id: u32) {
        if session_id == 0 {
            return;
        }
        self.tombstones
            .retain(|(_, at)| at.elapsed() < TOMBSTONE_TTL);
        if !self
            .tombstones
            .iter()
            .any(|(ended, _)| *ended == session_id)
        {
            self.tombstones.push((session_id, Instant::now()));
        }
    }
}

/// 链路超时后仍保留的最小租约记忆：同一 bridge/boot_epoch 重连时继承
/// 高水位与 tombstone，防止旧 session 的迟到 Active 在重连后被复活。
#[derive(Debug, Clone, Copy)]
struct RetiredLease {
    bridge_id: u64,
    boot_epoch: u32,
    lease_epoch: u32,
    session_id: Option<u32>,
    session_high_water: Option<u32>,
}

/// HOST_CLAIM 的单调序号跟踪。
///
/// claim 是周期广播、没有乱序价值；使用带 u32 回绕的“严格更新”规则即可
/// 拒绝重复/旧 claim 重放，同时避免 SABR 音频窗口的 +1024 上限在 PC 睡眠
/// （设备持续广播、序号持续增长）后永久拒绝新 claim。
#[derive(Debug, Clone, Copy, Default)]
struct MonotonicSequence {
    highest: Option<u32>,
}

impl MonotonicSequence {
    fn reset(&mut self) {
        self.highest = None;
    }

    fn accept(&mut self, sequence: u32) -> bool {
        match self.highest {
            None => {
                self.highest = Some(sequence);
                true
            }
            Some(highest) => {
                let diff = sequence.wrapping_sub(highest);
                if diff == 0 || diff >= 0x8000_0000 {
                    false
                } else {
                    self.highest = Some(sequence);
                    true
                }
            }
        }
    }
}

struct NetState {
    port: u16,
    host_epoch: u32,
    epoch: Instant,
    bound: Option<BoundDevice>,
    /// 上一次链路超时丢弃的租约记忆（同 bridge/boot_epoch 的 claim 会继承）。
    retired_lease: Option<RetiredLease>,
    /// 已切换掉的 boot_epoch；同一设备重放旧 boot_epoch 的 claim 不得改绑。
    retired_boot_epochs: Vec<u32>,
    /// HOST_CLAIM 序号（只拒绝重复/更旧，不限制超前）。
    claim_sequence: MonotonicSequence,
    /// 本 PC 会话已接受过的 claim nonce（按 `bridge_id`，FIFO 上限
    /// [`CLAIM_NONCE_MEMORY`]）。设备每条 claim 都换新 nonce，因此同 nonce
    /// 再次出现只能是逐字节重放；该缓存独立于 claim 序号窗口的 reset。
    claim_nonces: HashMap<u64, VecDeque<u64>>,
    windows: HashMap<ReplayKey, SequenceWindow>,
    /// 当前认证配置；generation 变化时清空窗口并结束会话。
    auth: AuthConfig,
    beacon_seq: u32,
    heartbeat_seq: u32,
    grant_seq: u32,
    release_seq: u32,
    /// 单调会话序号，作为 `SessionCommand::VoiceStart` 的 owner 代次，
    /// 保证网络层迟到命令不能顶掉更新的会话。
    session_epoch: u64,
}

pub(crate) fn run(
    socket: UdpSocket,
    port: u16,
    shared: Arc<Shared>,
    audio: Arc<dyn BridgeAudio>,
    hold: Arc<dyn BridgeHold>,
    commands: Sender<SessionCommand>,
) {
    let mut state = NetState {
        port,
        host_epoch: random_u32(),
        epoch: Instant::now(),
        bound: None,
        retired_lease: None,
        retired_boot_epochs: Vec::new(),
        claim_sequence: MonotonicSequence::default(),
        claim_nonces: HashMap::new(),
        windows: HashMap::new(),
        auth: shared.auth(),
        beacon_seq: 0,
        heartbeat_seq: 0,
        grant_seq: 0,
        release_seq: 0,
        session_epoch: 0,
    };
    let mut next_beacon = Instant::now();
    let mut next_heartbeat = Instant::now();
    let mut buffer = [0u8; 2048];

    while shared.is_running() {
        let now = Instant::now();
        let stopping = shared.stop_requested();

        // PSK 轮换 / 开发开关切换：清空窗口、结束当前会话、要求重新 lease。
        // 配置被清空到 fail-closed 状态时直接停止收包。
        let auth = state.sync_auth(&shared, &commands);
        if auth.psk.is_none() && !auth.allow_unauthenticated {
            shared.set_error("Wireless Bridge 未配置配对密钥（PSK）");
            shared.set_running(false);
            break;
        }

        // stop 已开始：不再发送 beacon/heartbeat（旧任务不得继续制造流量），
        // 但仍留在循环里，等 session join 产生的最后一帧 SESSION_RELEASE。
        if !stopping {
            if now >= next_beacon {
                let status = status_bits(&*audio, &*hold);
                if let Some(packet) = build_beacon(
                    state.beacon_seq,
                    now_ms(state.epoch),
                    shared.host_id(),
                    state.host_epoch,
                    port,
                    status,
                    auth.psk.as_ref(),
                ) {
                    let _ = socket.send_to(&packet, (std::net::Ipv4Addr::BROADCAST, port));
                    state.beacon_seq = state.beacon_seq.wrapping_add(1);
                }
                next_beacon = now + BEACON_INTERVAL;
            }

            let mut link_lost = false;
            if let Some(device) = state.bound.as_ref() {
                if now.duration_since(device.last_seen) > LINK_TIMEOUT {
                    link_lost = true;
                } else if now >= next_heartbeat {
                    if let Some(packet) = build_heartbeat(
                        state.heartbeat_seq,
                        now_ms(state.epoch),
                        device.lease_epoch,
                        shared.last_audio_seq(),
                        auth.psk.as_ref(),
                    ) {
                        let _ = socket.send_to(&packet, device.addr);
                        state.heartbeat_seq = state.heartbeat_seq.wrapping_add(1);
                    }
                    next_heartbeat = now + HEARTBEAT_INTERVAL;
                }
            }
            if link_lost {
                if let Some(device) = state.bound.take() {
                    // 保留高水位/租约记忆：同一 boot_epoch 重连后旧 Active 仍不可复活。
                    state.retired_lease = Some(RetiredLease {
                        bridge_id: device.bridge_id,
                        boot_epoch: device.boot_epoch,
                        lease_epoch: device.lease_epoch,
                        session_id: device.session,
                        session_high_water: device.session_high_water,
                    });
                    if let Some(session_id) = device.session {
                        let _ = commands.send(SessionCommand::VoiceEnd { session_id });
                    }
                    let _ = commands.send(SessionCommand::LinkLost);
                    shared.set_error("Wireless Bridge device link timed out");
                    crate::gatt_note(format!(
                        "wireless_bridge link action=timeout bridge_id={:016x}",
                        device.bridge_id
                    ));
                }
                shared.clear_binding();
                next_heartbeat = now;
            }
        }

        if let Some(reason) = shared.take_session_release() {
            let mut ended_session = None;
            if let Some(device) = state.bound.as_ref() {
                let session_id = device.session.unwrap_or(0);
                if session_id != 0 {
                    if let Some(packet) = build_session_release(
                        state.release_seq,
                        now_ms(state.epoch),
                        session_id,
                        reason,
                        auth.psk.as_ref(),
                    ) {
                        let _ = socket.send_to(&packet, device.addr);
                        state.release_seq = state.release_seq.wrapping_add(1);
                    }
                    ended_session = Some(session_id);
                }
            }
            if let Some(session_id) = ended_session {
                if let Some(device) = state.bound.as_mut() {
                    if device.session == Some(session_id) {
                        device.session = None;
                        device.add_tombstone(session_id);
                    }
                }
            }
        }

        if stopping {
            // stop 期间不阻塞在 recv：保持 5ms 轮询，既能及时发出 session
            // join 产生的 release，也能在 running=false 后立刻退出。
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }

        match socket.recv_from(&mut buffer) {
            Ok((length, address)) => {
                let _ = state.handle_datagram(
                    &socket,
                    &buffer[..length],
                    address,
                    &shared,
                    &*audio,
                    &*hold,
                    &commands,
                );
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => {
                shared.set_error(format!("Wireless Bridge UDP receive failed: {error}"));
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

impl NetState {
    /// 该 claim nonce 是否已经在本 PC 会话里被接受过。
    ///
    /// 设备每次 claim 都重新生成 nonce，所以重复 nonce 只能是逐字节重放。
    /// 与序号窗口不同，这个判断不依赖 `claim_sequence` 的复位状态。
    fn claim_nonce_seen(&self, bridge_id: u64, nonce: u64) -> bool {
        self.claim_nonces
            .get(&bridge_id)
            .is_some_and(|seen| seen.contains(&nonce))
    }

    fn remember_claim_nonce(&mut self, bridge_id: u64, nonce: u64) {
        let seen = self.claim_nonces.entry(bridge_id).or_default();
        if seen.len() >= CLAIM_NONCE_MEMORY {
            seen.pop_front();
        }
        seen.push_back(nonce);
    }

    /// 检测认证配置代次变化；返回当前配置。
    ///
    /// 轮换/切换时：清空全部重放窗口、结束当前会话（VoiceEnd）、撤销
    /// authorized 并要求设备重新发送 SESSION_LEASE(active)。
    fn sync_auth(&mut self, shared: &Arc<Shared>, commands: &Sender<SessionCommand>) -> AuthConfig {
        let auth = shared.auth();
        if auth.generation == self.auth.generation {
            return auth;
        }
        self.auth = auth;
        self.windows.clear();
        // 固件 reload_auth 会重置 PC→设备窗口；PC 侧心跳序号同步归零，
        // 避免设备 bootstrap（首包 <=63）拒绝长会话的下一个心跳。
        self.heartbeat_seq = 0;
        let mut ended = None;
        if let Some(device) = self.bound.as_mut() {
            ended = device.session.take();
            if let Some(session_id) = ended {
                // 轮换后旧 session 不得用新 key 的迟到包复活。
                device.add_tombstone(session_id);
            }
            // 保留 session_high_water：同一 boot_epoch 内旧租约仍不可复活。
            device.authorized = false;
            device.last_seen = Instant::now();
        }
        if let Some(session_id) = ended {
            let _ = commands.send(SessionCommand::VoiceEnd { session_id });
        }
        shared.set_authorized(false);
        shared.set_session_id(0);
        shared.set_streaming(false);
        crate::gatt_note(format!(
            "wireless_bridge auth action=reset generation={} mode={:?} sessions_reset=true",
            auth.generation,
            auth.mode()
        ));
        auth
    }

    /// 入站认证门禁：必须在 `count_packet`、序号窗口和任何 `handle_*` 之前执行。
    fn verify_inbound(
        packet: &Packet<'_>,
        data: &[u8],
        auth: &AuthConfig,
    ) -> Result<(), &'static str> {
        match (packet.auth_tag, auth.psk) {
            (Some(_), Some(psk)) => auth::verify(&psk, data).map_err(|_| "tag_mismatch"),
            (Some(_), None) => Err("tag_without_key"),
            (None, Some(_)) if !auth.allow_unauthenticated => Err("missing_tag"),
            // 显式开发模式：无 tag 的 v1 包可进入业务路径。
            (None, _) if auth.allow_unauthenticated => Ok(()),
            (None, Some(_)) => Err("missing_tag"),
            (None, None) => Err("not_configured"),
        }
    }

    fn handle_datagram(
        &mut self,
        socket: &UdpSocket,
        data: &[u8],
        address: SocketAddr,
        shared: &Arc<Shared>,
        audio: &dyn BridgeAudio,
        hold: &dyn BridgeHold,
        commands: &Sender<SessionCommand>,
    ) -> Option<()> {
        let packet = match Packet::decode(data) {
            Ok(packet) => packet,
            Err(error) => {
                shared.count_bad_packet();
                crate::gatt_note(format!(
                    "wireless_bridge packet action=reject reason=decode_error error={error}"
                ));
                return None;
            }
        };
        if matches!(
            packet.packet_type,
            PacketType::Beacon | PacketType::HostGrant
        ) {
            // Our own broadcast BEACON can loop back on the same socket; these
            // are PC->device types and must not inflate bad_packets.
            return None;
        }
        if packet.validate_for(Direction::DeviceToPc).is_err() {
            shared.count_bad_packet();
            return None;
        }
        // v1.1：先验签，再计包/重放窗口/业务。失败只计数丢弃，绝不改
        // bound/authorized/session，也不进入任何 handle_*。
        let auth = shared.auth();
        if let Err(reason) = Self::verify_inbound(&packet, data, &auth) {
            let failures = shared.count_auth_failure();
            if failures == 1 || failures % 100 == 0 {
                crate::gatt_note(format!(
                    "wireless_bridge auth action=reject reason={reason} failures={failures}"
                ));
            }
            return None;
        }
        shared.count_packet();
        // A non-claim packet only flows after the bridge accepted our HOST_GRANT
        // (its firmware stays unbound/unauthorized otherwise). Use it as the
        // pairing confirmation signal; no secret is inferred from it.
        if matches!(
            packet.packet_type,
            PacketType::Heartbeat
                | PacketType::SessionLease
                | PacketType::AudioPcm
                | PacketType::KeyEvent
                | PacketType::SessionRelease
        ) {
            if let Some(bound) = self.bound.as_mut() {
                if !bound.authorized {
                    bound.authorized = true;
                    shared.set_authorized(true);
                    crate::gatt_note(format!(
                        "wireless_bridge pairing action=confirmed bridge_id={:016x}",
                        bound.bridge_id
                    ));
                }
            }
        }

        match packet.packet_type {
            PacketType::HostClaim => {
                self.handle_claim(socket, &packet, address, shared, audio, hold, commands);
            }
            PacketType::Heartbeat => {
                self.handle_heartbeat(&packet, address, shared);
            }
            PacketType::SessionLease => {
                self.handle_lease(&packet, address, shared, commands);
            }
            PacketType::SessionRelease => {
                self.handle_release(&packet, address, shared, commands);
            }
            PacketType::AudioPcm => {
                self.handle_audio(&packet, address, shared, commands);
            }
            PacketType::KeyEvent => {
                self.handle_key(&packet, address, shared, commands);
            }
            PacketType::HostGrant | PacketType::Beacon => {}
        }

        Some(())
    }

    fn bound_matches(
        &mut self,
        packet: &Packet<'_>,
        address: SocketAddr,
    ) -> Option<&mut BoundDevice> {
        let bound = self.bound.as_mut()?;
        if bound.bridge_id != packet.bridge_id {
            return None;
        }
        if bound.addr.ip() != address.ip() {
            return None;
        }
        bound.last_seen = Instant::now();
        Some(bound)
    }

    fn handle_claim(
        &mut self,
        socket: &UdpSocket,
        packet: &Packet<'_>,
        address: SocketAddr,
        shared: &Arc<Shared>,
        audio: &dyn BridgeAudio,
        hold: &dyn BridgeHold,
        commands: &Sender<SessionCommand>,
    ) {
        if packet.bridge_id == 0 {
            shared.count_bad_packet();
            return;
        }
        let claim = match HostClaimPayload::decode(packet.payload) {
            Ok(claim) => claim,
            Err(_) => {
                shared.count_bad_packet();
                return;
            }
        };

        // 设备每条 claim 都重新生成 nonce（固件 send_host_claim），同 nonce
        // 再次出现只能是逐字节重放。该判断先于序号窗口，也不受
        // claim_sequence.reset() 影响——新鲜度必须来自 nonce/会话，而不是
        // “序号更大”。
        if self.claim_nonce_seen(packet.bridge_id, claim.nonce) {
            shared.count_out_of_order();
            crate::gatt_note("wireless_bridge claim action=reject reason=nonce_replay".to_owned());
            return;
        }

        // claim 可以被原样重放，所以“已绑定”只有等到设备用当前
        // lease_epoch 发来心跳/租约（证明确实收到并接受了我们的 GRANT）
        // 才成立。未证实的绑定只是候选：一条重放 claim 不能把 PC 钉在
        // 攻击者地址上，真实设备从自己的地址 claim 时必须能接管。
        let mut takeover = false;
        if let Some(bound) = self.bound.as_ref() {
            if bound.bridge_id != packet.bridge_id {
                crate::gatt_note(format!(
                    "wireless_bridge claim action=reject reason=busy bound={:016x} claimed={:016x}",
                    bound.bridge_id, packet.bridge_id
                ));
                return;
            }
            if bound.addr != address {
                if bound.lease_confirmed {
                    // 已证实绑定必须来自同一源地址：否则重放一条 HMAC 有效的
                    // claim 就能把 HOST_GRANT/心跳/音频重定向到攻击者地址。
                    shared.count_bad_packet();
                    let reason = if bound.addr.ip() != address.ip() {
                        "source_ip_mismatch"
                    } else {
                        "source_port_mismatch"
                    };
                    crate::gatt_note(format!(
                        "wireless_bridge claim action=reject reason={reason}"
                    ));
                    return;
                }
                takeover = true;
                crate::gatt_note(format!(
                    "wireless_bridge claim action=takeover reason=unconfirmed bound={} claimant={}",
                    bound.addr, address
                ));
            }
        }

        let existing = self.bound.as_ref().map(|bound| {
            (
                bound.boot_epoch,
                bound.lease_epoch,
                bound.session,
                bound.session_high_water,
                bound.authorized,
                bound.tombstones.clone(),
                bound.lease_confirmed,
            )
        });

        let retired_for_claim = self.retired_lease.filter(|retired| {
            retired.bridge_id == packet.bridge_id && retired.boot_epoch == claim.boot_epoch
        });
        let fresh_binding = existing.is_none() && retired_for_claim.is_none();

        // 新 boot_epoch = 设备重启。旧 boot_epoch 的 claim 重放不得改绑；
        // 真正的重启换新 epoch 时才清窗口，并记住旧 epoch 防再次重放。
        let reset_for_new_epoch =
            matches!(existing.as_ref(), Some((boot_epoch, ..)) if *boot_epoch != claim.boot_epoch);
        // 设备在 !s_bound / boot_epoch 变化时会重置心跳接收窗口；PC 必须在
        // 对应的新绑定上也把 heartbeat_seq 归零，否则长会话（>32s）的首个
        // 心跳会超过设备 bootstrap 上限而被永久拒绝。
        //
        // 同一 boot_epoch 的重新 claim 也一样：上一轮 grant 从未被心跳/租约
        // 证实，说明设备是在未绑定状态接受它的（lease 过期或 auth reload），
        // 心跳窗口已被清空；PC 必须退回 bootstrap 起点，否则会进入
        // “3 s 过期 → 重绑 → 高序号心跳被拒” 的无限循环。
        let previous_confirmed = existing.as_ref().map_or(true, |entry| entry.6);
        let reset_heartbeat = existing.is_none() || reset_for_new_epoch || !previous_confirmed;
        if reset_for_new_epoch {
            let old_boot_epoch = existing.as_ref().expect("checked above").0;
            if self.retired_boot_epochs.contains(&claim.boot_epoch) {
                shared.count_bad_packet();
                crate::gatt_note(
                    "wireless_bridge claim action=reject reason=retired_boot_epoch".to_owned(),
                );
                return;
            }
            self.windows.clear();
            self.claim_sequence.reset();
            self.retired_boot_epochs.push(old_boot_epoch);
            if self.retired_boot_epochs.len() > 8 {
                self.retired_boot_epochs.remove(0);
            }
            shared.set_session_id(0);
            shared.set_streaming(false);
        } else if fresh_binding {
            self.claim_sequence.reset();
        }
        let (lease_epoch, session, session_high_water, authorized, tombstones) = match existing {
            Some((
                boot_epoch,
                lease_epoch,
                session,
                session_high_water,
                authorized,
                tombstones,
                _,
            )) if boot_epoch == claim.boot_epoch => {
                // 同一 boot_epoch 的重复 claim 幂等：不重置窗口/会话/授权。
                // 候选绑定被真机接管时，旧绑定上的授权不能带到新地址。
                (
                    lease_epoch,
                    session,
                    session_high_water,
                    authorized && !takeover,
                    tombstones,
                )
            }
            Some((old_boot_epoch, lease_epoch, session, _, _, _, _)) => {
                let tombstones = session
                    .map(|session_id| vec![(session_id, Instant::now())])
                    .unwrap_or_default();
                if let Some(session_id) = session {
                    let _ = commands.send(SessionCommand::VoiceEnd { session_id });
                    crate::gatt_note(format!(
                        "wireless_bridge claim action=reset old_session={session_id} old_boot_epoch={old_boot_epoch} new_boot_epoch={}",
                        claim.boot_epoch
                    ));
                }
                (
                    lease_epoch.wrapping_add(1).max(1),
                    None,
                    None,
                    false,
                    tombstones,
                )
            }
            None => match retired_for_claim {
                // 链路超时后的同一 boot_epoch 重连：继承高水位/租约记忆，
                // 旧 session 的迟到 Active 仍被拒，必须用新 lease 重建。
                Some(retired) => {
                    let tombstones = retired
                        .session_id
                        .map(|session_id| vec![(session_id, Instant::now())])
                        .unwrap_or_default();
                    (
                        retired.lease_epoch.wrapping_add(1).max(1),
                        None,
                        retired.session_high_water,
                        false,
                        tombstones,
                    )
                }
                None => (1, None, None, false, Vec::new()),
            },
        };

        // 只有来源/boot_epoch 都通过校验的 claim 才推进序号；被拒绝的
        // 跨 IP/旧 epoch 重放不得污染后续合法 claim 的序号。
        // 单调序号拒绝重复/更旧，不限制超前：PC 睡眠期间设备持续广播，
        // 若用 +1024 上限会永久拒绝重连。
        if !self.claim_sequence.accept(packet.sequence) {
            shared.count_out_of_order();
            return;
        }

        self.retired_lease = None;
        if reset_heartbeat {
            self.heartbeat_seq = 0;
        }
        // 接受后才记 nonce；被拒绝/重放的 claim 不得污染后续判断。
        self.remember_claim_nonce(packet.bridge_id, claim.nonce);
        self.bound = Some(BoundDevice {
            bridge_id: packet.bridge_id,
            boot_epoch: claim.boot_epoch,
            addr: address,
            lease_epoch,
            last_seen: Instant::now(),
            session,
            authorized,
            lease_confirmed: false,
            session_high_water,
            tombstones,
        });
        shared.set_device(Some(address.to_string()));
        shared.set_bridge_id(Some(packet.bridge_id));
        shared.set_authorized(authorized);
        shared.clear_error();

        let grant = HostGrantPayload {
            nonce_echo: claim.nonce,
            host_id: shared.host_id(),
            host_epoch: self.host_epoch,
            lease_epoch,
            lease_ttl_ms: LEASE_TTL_MS,
            rx_port: self.port,
            status_bits: status_bits(audio, hold),
        };
        self.send_grant(socket, address, grant);
        crate::gatt_note(format!(
            "wireless_bridge claim action=accept bridge_id={:016x} boot_epoch={} lease_epoch={lease_epoch}",
            packet.bridge_id, claim.boot_epoch
        ));
    }

    fn send_grant(&mut self, socket: &UdpSocket, address: SocketAddr, grant: HostGrantPayload) {
        let payload = match grant.encode() {
            Ok(payload) => payload,
            Err(_) => return,
        };
        if let Some(packet) = build_packet(
            PacketType::HostGrant,
            0,
            self.grant_seq,
            now_ms(self.epoch),
            0,
            &payload,
            self.auth.psk.as_ref(),
        ) {
            let _ = socket.send_to(&packet, address);
            self.grant_seq = self.grant_seq.wrapping_add(1);
        }
    }

    fn handle_heartbeat(&mut self, packet: &Packet<'_>, address: SocketAddr, shared: &Arc<Shared>) {
        let (bridge_id, boot_epoch) = {
            let bound = match self.bound_matches(packet, address) {
                Some(bound) => bound,
                None => {
                    shared.count_bad_packet();
                    return;
                }
            };
            let heartbeat = match HeartbeatPayload::decode(packet.payload) {
                Ok(heartbeat) => heartbeat,
                Err(_) => {
                    shared.count_bad_packet();
                    return;
                }
            };
            if heartbeat.lease_epoch != bound.lease_epoch {
                return;
            }
            // 设备带着本次 grant 的 epoch 发心跳 = 它确实收到并接受了 GRANT。
            bound.lease_confirmed = true;
            // 设备上报的最后音频序号仅用于后续诊断扩展；序号校验以本端窗口为准。
            let _ = heartbeat.last_audio_seq;
            (bound.bridge_id, bound.boot_epoch)
        };
        let key = ReplayKey::device(
            bridge_id,
            boot_epoch,
            packet.session_id,
            PacketType::Heartbeat,
        );
        let decision = accept_sequence(&mut self.windows, key, packet.sequence);
        let _ = note_sequence(shared, decision);
    }

    fn handle_lease(
        &mut self,
        packet: &Packet<'_>,
        address: SocketAddr,
        shared: &Arc<Shared>,
        commands: &Sender<SessionCommand>,
    ) {
        let (session_id, state) = {
            let bound = match self.bound_matches(packet, address) {
                Some(bound) => bound,
                None => {
                    shared.count_bad_packet();
                    return;
                }
            };
            let lease = match SessionLeasePayload::decode(packet.payload) {
                Ok(lease) => lease,
                Err(_) => {
                    shared.count_bad_packet();
                    return;
                }
            };
            if lease.lease_epoch != bound.lease_epoch {
                return;
            }
            // 带当前 lease_epoch 的租约同样是“设备已接受本次 GRANT”的证据。
            bound.lease_confirmed = true;
            // 已结束/被顶替的 session 的迟到 active 不得复活旧会话。
            if bound.is_tombstoned(packet.session_id) {
                shared.count_out_of_order();
                return;
            }
            (packet.session_id, lease.lease_state)
        };

        let key = {
            let bound = self.bound.as_ref().expect("bound checked above");
            ReplayKey::device(
                bound.bridge_id,
                bound.boot_epoch,
                session_id,
                PacketType::SessionLease,
            )
        };
        let decision = if state == LeaseState::Active {
            // 只有验签通过的 SESSION_LEASE(active) 可以创建会话窗口。
            accept_sequence(&mut self.windows, key, packet.sequence)
        } else {
            // Renew/End 必须作用于已宣布的会话；没有窗口条目说明该 session
            // 从未 active 过（或窗口已被轮换清空）。
            match self.windows.get_mut(&key) {
                Some(window) => window.accept(packet.sequence),
                None => {
                    shared.count_out_of_order();
                    return;
                }
            }
        };
        if !note_sequence(shared, decision) {
            return;
        }

        match state {
            LeaseState::Active => {
                if session_id == 0 {
                    shared.count_bad_packet();
                    return;
                }
                let already_active =
                    self.bound.as_ref().and_then(|bound| bound.session) == Some(session_id);
                if already_active && shared.session_id() != 0 {
                    return; // 同一会话重复 lease：幂等，不重新 begin
                }
                // 不同 session 的 active 必须是"更晚"的：设备本地时间戳不晚于
                // 本 epoch 已见高水位的，视为迟到旧包，不能顶掉当前会话，也不能
                // 在 tombstone 过期后复活旧租约。同一 session 的重建不受此限。
                if let Some(bound) = self.bound.as_ref() {
                    if let Some(high_water) = bound.session_high_water {
                        let same_session = bound.session == Some(session_id);
                        if !same_session && !timestamp_after(packet.timestamp, high_water) {
                            shared.count_out_of_order();
                            return;
                        }
                    }
                }
                // 换 session_id：删除该 bridge/epoch 下其它语音 session 的全部
                // 窗口条目（包括已结束、bound.session 已清空的旧会话），避免
                // 旧窗口长期累积或把旧包判成 TooFarAhead。
                self.clear_other_session_windows(session_id);
                self.session_epoch = self.session_epoch.wrapping_add(1).max(1);
                let session_epoch = self.session_epoch;
                if let Some(bound) = self.bound.as_mut() {
                    if bound.session == Some(session_id) {
                        // 驱动已 abort 但设备仍在同一 session：允许重建，不 tombstone 自己。
                        bound.session = None;
                    } else if let Some(old_session) = bound.session.replace(session_id) {
                        bound.add_tombstone(old_session);
                    }
                    bound.session = Some(session_id);
                    bound.note_session_timestamp(packet.timestamp);
                    // 新 session 直接顶替：驱动用 generation/owner 处理旧会话，
                    // 不在这里先 VoiceEnd（那会让新会话等旧会话排空）。
                }
                let _ = commands.send(SessionCommand::VoiceStart {
                    session_id,
                    session_epoch,
                });
                shared.set_session_id(session_id);
            }
            LeaseState::Renew => {
                if let Some(bound) = self.bound.as_ref() {
                    if bound.session != Some(session_id) {
                        return; // 旧会话的 renew 不作用于新会话
                    }
                }
            }
            LeaseState::End => {
                if let Some(bound) = self.bound.as_mut() {
                    let current = bound.session;
                    if current.is_some() && current != Some(session_id) {
                        return; // 旧会话/无 session_id 的迟到 end 不得结束新会话
                    }
                    bound.session = None;
                    // 结束沿也抬高水位：tombstone 过期后的迟到 Active 仍被拒。
                    bound.note_session_timestamp(packet.timestamp);
                    bound.add_tombstone(session_id);
                }
                let _ = commands.send(SessionCommand::VoiceEnd { session_id });
            }
        }
    }

    fn handle_release(
        &mut self,
        packet: &Packet<'_>,
        address: SocketAddr,
        shared: &Arc<Shared>,
        commands: &Sender<SessionCommand>,
    ) {
        let (bridge_id, boot_epoch, was_active) = {
            let bound = match self.bound_matches(packet, address) {
                Some(bound) => bound,
                None => {
                    shared.count_bad_packet();
                    return;
                }
            };
            if SessionReleasePayload::decode(packet.payload).is_err() {
                shared.count_bad_packet();
                return;
            }
            // 旧会话的迟到 RELEASE 不得清掉当前新会话；active session 的
            // RELEASE 必须携带同一个 session_id（0 也不能结束活动会话）。
            if let Some(current) = bound.session {
                if packet.session_id != current {
                    return;
                }
            } else if bound.is_tombstoned(packet.session_id) {
                return;
            }
            (
                bound.bridge_id,
                bound.boot_epoch,
                bound.session == Some(packet.session_id),
            )
        };
        // RELEASE 只对已宣布的 session 生效；窗口不存在说明该 session 从未
        // active（或被轮换清空），直接丢弃。
        let key = ReplayKey::device(
            bridge_id,
            boot_epoch,
            packet.session_id,
            PacketType::SessionRelease,
        );
        let decision = if was_active {
            accept_sequence(&mut self.windows, key, packet.sequence)
        } else {
            match self.windows.get_mut(&key) {
                Some(window) => window.accept(packet.sequence),
                None => {
                    shared.count_out_of_order();
                    return;
                }
            }
        };
        if !note_sequence(shared, decision) {
            return;
        }
        if let Some(bound) = self.bound.as_mut() {
            if bound.session == Some(packet.session_id) {
                bound.session = None;
                bound.note_session_timestamp(packet.timestamp);
                bound.add_tombstone(packet.session_id);
            }
        }
        let _ = commands.send(SessionCommand::VoiceEnd {
            session_id: packet.session_id,
        });
    }

    fn handle_audio(
        &mut self,
        packet: &Packet<'_>,
        address: SocketAddr,
        shared: &Arc<Shared>,
        commands: &Sender<SessionCommand>,
    ) {
        let sequence = packet.sequence;
        let session_id = packet.session_id;
        let flags = packet.flags;
        {
            let bound = match self.bound_matches(packet, address) {
                Some(bound) => bound,
                None => {
                    shared.count_bad_packet();
                    return;
                }
            };
            if bound.is_tombstoned(session_id) {
                shared.count_late_audio();
                return;
            }
            // 音频只能属于已由 SESSION_LEASE(active) 宣布且仍活动的 session；
            // 没有 active lease 时旧 AUDIO（墓碑只保 10 s）不得重新开会话。
            // 这同时保证迟到旧 session 不会顶掉当前新会话。
            if bound.session != Some(session_id) {
                shared.count_late_audio();
                return;
            }
        }

        let key = {
            let bound = self.bound.as_ref().expect("bound checked above");
            ReplayKey::device(
                bound.bridge_id,
                bound.boot_epoch,
                session_id,
                PacketType::AudioPcm,
            )
        };
        let decision = accept_sequence(&mut self.windows, key, sequence);
        if !note_sequence(shared, decision) {
            return;
        }

        let samples: Vec<i16> = packet
            .payload
            .chunks_exact(2)
            .map(|pair| i16::from_le_bytes([pair[0], pair[1]]))
            .collect();

        let needs_start = {
            let bound = self.bound.as_ref().expect("bound checked above");
            bound.session != Some(session_id) || shared.session_id() == 0
        };
        let session_epoch = if needs_start {
            self.session_epoch = self.session_epoch.wrapping_add(1).max(1);
            self.session_epoch
        } else {
            0
        };
        if needs_start {
            let bound = self.bound.as_mut().expect("bound checked above");
            // session 驱动可能因音频停滞/失联已 abort，而设备仍在发同一 session；
            // 这里重新发 VoiceStart 让驱动重建会话。
            if bound.session == Some(session_id) {
                bound.session = None;
            }
            bound.session = Some(session_id);
            bound.note_session_timestamp(packet.timestamp);
            let _ = commands.send(SessionCommand::VoiceStart {
                session_id,
                session_epoch,
            });
            shared.set_session_id(session_id);
        }
        shared.count_audio();
        shared.set_last_audio_seq(sequence);
        let _ = commands.send(SessionCommand::Pcm {
            session_id,
            samples,
        });

        if flags.contains(PacketFlags::SESSION_END) {
            if let Some(bound) = self.bound.as_mut() {
                if bound.session == Some(session_id) {
                    bound.session = None;
                    // 结束沿也抬高水位：tombstone 过期后的迟到 Active 仍被拒。
                    bound.note_session_timestamp(packet.timestamp);
                    bound.add_tombstone(session_id);
                }
            }
            let _ = commands.send(SessionCommand::VoiceEnd { session_id });
        }
    }

    fn handle_key(
        &mut self,
        packet: &Packet<'_>,
        address: SocketAddr,
        shared: &Arc<Shared>,
        commands: &Sender<SessionCommand>,
    ) {
        let key = {
            let bound = match self.bound_matches(packet, address) {
                Some(bound) => bound,
                None => {
                    shared.count_bad_packet();
                    return;
                }
            };
            ReplayKey::device(bound.bridge_id, bound.boot_epoch, 0, PacketType::KeyEvent)
        };
        let decision = accept_sequence(&mut self.windows, key, packet.sequence);
        if !note_sequence(shared, decision) {
            return;
        }
        let event = match KeyEventPayload::decode(packet.payload) {
            Ok(event) => event,
            Err(_) => {
                shared.count_bad_packet();
                return;
            }
        };
        let _ = commands.send(SessionCommand::Key(event));
    }
    fn clear_other_session_windows(&mut self, session_id: u32) {
        let Some(bound) = self.bound.as_ref() else {
            return;
        };
        let bridge_id = bound.bridge_id;
        let boot_epoch = bound.boot_epoch;
        self.windows.retain(|key, _| {
            !(key.sender_id == bridge_id
                && key.sender_epoch == boot_epoch
                && key.session_id != 0
                && key.session_id != session_id)
        });
    }
}

fn accept_sequence(
    windows: &mut HashMap<ReplayKey, SequenceWindow>,
    key: ReplayKey,
    sequence: u32,
) -> SequenceDecision {
    windows.entry(key).or_default().accept(sequence)
}

/// Updates out-of-order/lost counters and returns whether the packet is usable.
fn note_sequence(shared: &Arc<Shared>, decision: SequenceDecision) -> bool {
    match decision {
        SequenceDecision::Accepted => true,
        SequenceDecision::TooFarAhead => {
            shared.count_lost_packet();
            shared.count_out_of_order();
            false
        }
        SequenceDecision::Duplicate | SequenceDecision::TooOld => {
            shared.count_out_of_order();
            false
        }
    }
}

/// 同一发送端/epoch 内比较设备本地毫秒；处理 u32 回绕。
fn timestamp_after(candidate: u32, reference: u32) -> bool {
    let diff = candidate.wrapping_sub(reference);
    diff != 0 && diff < 0x8000_0000
}

fn status_bits(audio: &dyn BridgeAudio, hold: &dyn BridgeHold) -> u8 {
    let mut status = STATUS_PCM;
    if audio.ready() {
        status |= STATUS_AUDIO_READY;
    }
    if hold.ready() {
        status |= STATUS_HOTKEY_READY;
    }
    status
}

fn build_packet(
    packet_type: PacketType,
    session_id: u32,
    sequence: u32,
    timestamp: u32,
    sample_count: u16,
    payload: &[u8],
    psk: Option<&sayall_core::wireless_bridge::Psk>,
) -> Option<Vec<u8>> {
    let mut out = Packet::new(
        packet_type,
        PacketFlags::default(),
        SampleFormat::None,
        0,
        session_id,
        sequence,
        timestamp,
        sample_count,
        payload,
    )
    .encode()
    .ok()?;
    if let Some(psk) = psk {
        auth::append_tag(psk, &mut out).ok()?;
    }
    Some(out)
}

fn build_beacon(
    sequence: u32,
    timestamp: u32,
    host_id: u64,
    host_epoch: u32,
    port: u16,
    status: u8,
    psk: Option<&sayall_core::wireless_bridge::Psk>,
) -> Option<Vec<u8>> {
    let payload = BeaconPayload {
        host_id,
        host_epoch,
        port,
        status_bits: status,
    }
    .encode()
    .ok()?;
    build_packet(PacketType::Beacon, 0, sequence, timestamp, 0, &payload, psk)
}

fn build_heartbeat(
    sequence: u32,
    timestamp: u32,
    lease_epoch: u32,
    last_audio_seq: u32,
    psk: Option<&sayall_core::wireless_bridge::Psk>,
) -> Option<Vec<u8>> {
    let payload = HeartbeatPayload {
        lease_epoch,
        last_audio_seq,
    }
    .encode();
    build_packet(
        PacketType::Heartbeat,
        0,
        sequence,
        timestamp,
        0,
        &payload,
        psk,
    )
}

fn build_session_release(
    sequence: u32,
    timestamp: u32,
    session_id: u32,
    reason: u8,
    psk: Option<&sayall_core::wireless_bridge::Psk>,
) -> Option<Vec<u8>> {
    let reason = ReleaseReason::from_code(reason).ok()?;
    let payload = SessionReleasePayload { reason }.encode();
    build_packet(
        PacketType::SessionRelease,
        session_id,
        sequence,
        timestamp,
        0,
        &payload,
        psk,
    )
}

fn now_ms(epoch: Instant) -> u32 {
    epoch.elapsed().as_millis() as u32
}

fn random_u32() -> u32 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    nanos.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_windows_are_per_packet_type_and_session() {
        let mut windows = HashMap::new();
        let audio = ReplayKey::device(7, 1, 42, PacketType::AudioPcm);
        assert_eq!(
            accept_sequence(&mut windows, audio, 0),
            SequenceDecision::Accepted
        );
        assert_eq!(
            accept_sequence(&mut windows, audio, 1),
            SequenceDecision::Accepted
        );
        assert_eq!(
            accept_sequence(&mut windows, audio, 1),
            SequenceDecision::Duplicate
        );
        assert_eq!(
            accept_sequence(
                &mut windows,
                ReplayKey::device(7, 1, 42, PacketType::KeyEvent),
                0
            ),
            SequenceDecision::Accepted
        );
        assert_eq!(
            accept_sequence(
                &mut windows,
                ReplayKey::device(7, 1, 43, PacketType::AudioPcm),
                0
            ),
            SequenceDecision::Accepted
        );
    }

    #[test]
    fn release_reason_code_is_carried_into_the_packet() {
        let bytes = build_session_release(3, 100, 0x1122_3344, 2, None).unwrap();
        let packet = Packet::decode(&bytes).unwrap();
        assert_eq!(packet.packet_type, PacketType::SessionRelease);
        assert_eq!(packet.session_id, 0x1122_3344);
        assert_eq!(
            SessionReleasePayload::decode(packet.payload)
                .unwrap()
                .reason,
            ReleaseReason::AudioFailure
        );
    }

    #[test]
    fn beacon_is_valid_and_pc_to_device() {
        let bytes = build_beacon(1, 2, 3, 4, 33334, STATUS_PCM, None).unwrap();
        let packet = Packet::decode(&bytes).unwrap();
        assert_eq!(packet.packet_type, PacketType::Beacon);
        packet.validate_for(Direction::PcToDevice).unwrap();
        assert_eq!(BeaconPayload::decode(packet.payload).unwrap().host_id, 3);

        // 配置 PSK 时 BEACON 也签名：设备据此可信地学习 host IP/port。
        let signed = build_beacon(1, 2, 3, 4, 33334, STATUS_PCM, Some(&TEST_PSK)).unwrap();
        assert!(auth::verify(&TEST_PSK, &signed).is_ok());
        assert!(Packet::decode(&signed).unwrap().auth_tag.is_some());
    }

    #[test]
    fn heartbeat_carries_lease_and_last_audio_sequence() {
        let bytes = build_heartbeat(9, 10, 5, 77, None).unwrap();
        let packet = Packet::decode(&bytes).unwrap();
        let heartbeat = HeartbeatPayload::decode(packet.payload).unwrap();
        assert_eq!(heartbeat.lease_epoch, 5);
        assert_eq!(heartbeat.last_audio_seq, 77);
    }

    #[test]
    fn device_timestamp_orders_sessions_within_the_same_epoch() {
        assert!(timestamp_after(11, 10));
        assert!(!timestamp_after(10, 10));
        assert!(!timestamp_after(9, 10));
        // u32 回绕：0 在 u32::MAX 之后。
        assert!(timestamp_after(0, u32::MAX));
        assert!(!timestamp_after(u32::MAX, 0));
    }

    // ------------------------------------------------------------------
    // SABR v1.1 认证 / 重放窗口 / 会话约束
    // ------------------------------------------------------------------

    use std::net::Ipv4Addr;
    use std::sync::mpsc;
    use std::sync::Mutex;

    use sayall_core::wireless_bridge::auth::{append_tag, Psk};
    use sayall_core::wireless_bridge::{BridgeKey, HostClaimPayload, KeyEdge};

    const BRIDGE_ID: u64 = 0x0102_0304_0506_0708;
    const BOOT_EPOCH: u32 = 7;
    const LEASE_EPOCH: u32 = 3;
    const PEER: &str = "127.0.0.1:40404";
    /// 设备侧 `artifacts/firmware/sayall-bridge/src/net/sabr.h:37` 的
    /// `SABR_REPLAY_WINDOW_BEHIND`：接受 GRANT 后设备会重置
    /// `s_pc_heartbeat_window`，首个心跳序号必须 <= 该值，否则进入
    /// bootstrap 拒绝循环。PC 必须在该代次里把 heartbeat_seq 退回到此范围。
    const DEVICE_BOOTSTRAP_MAX_SEQUENCE: u32 = 63;
    const TEST_PSK: Psk = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];

    #[derive(Default)]
    struct TestAudio {
        begins: Mutex<Vec<u64>>,
        samples: Mutex<usize>,
    }

    impl BridgeAudio for TestAudio {
        fn begin(&self, generation: u64) -> Result<(), BridgeAudioError> {
            self.begins.lock().unwrap().push(generation);
            Ok(())
        }
        fn enqueue(&self, _generation: u64, samples: Vec<i16>) -> Result<(), BridgeAudioError> {
            *self.samples.lock().unwrap() += samples.len();
            Ok(())
        }
        fn finish(&self, _generation: u64) -> Result<(), BridgeAudioError> {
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
    struct TestHold {
        presses: Mutex<u32>,
        releases: Mutex<u32>,
    }

    impl BridgeHold for TestHold {
        fn press(&self) -> Result<(), String> {
            *self.presses.lock().unwrap() += 1;
            Ok(())
        }
        fn release(&self) -> Result<(), String> {
            *self.releases.lock().unwrap() += 1;
            Ok(())
        }
    }

    struct Harness {
        state: NetState,
        shared: Arc<Shared>,
        audio: TestAudio,
        hold: TestHold,
        socket: UdpSocket,
        tx: mpsc::Sender<SessionCommand>,
        rx: mpsc::Receiver<SessionCommand>,
    }

    impl Harness {
        fn new(psk: Option<Psk>, allow: bool, session: Option<u32>) -> Self {
            let shared = Arc::new(Shared::new());
            shared.set_auth(psk, allow);
            shared.set_running(true);
            let state = NetState {
                port: 33334,
                host_epoch: 1,
                epoch: Instant::now(),
                bound: Some(BoundDevice {
                    bridge_id: BRIDGE_ID,
                    boot_epoch: BOOT_EPOCH,
                    addr: PEER.parse().unwrap(),
                    lease_epoch: LEASE_EPOCH,
                    last_seen: Instant::now(),
                    session,
                    authorized: false,
                    lease_confirmed: true,
                    session_high_water: Some(100),
                    tombstones: Vec::new(),
                }),
                retired_lease: None,
                retired_boot_epochs: Vec::new(),
                claim_sequence: MonotonicSequence::default(),
                claim_nonces: HashMap::new(),
                windows: HashMap::new(),
                auth: shared.auth(),
                beacon_seq: 0,
                heartbeat_seq: 0,
                grant_seq: 0,
                release_seq: 0,
                session_epoch: 0,
            };
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let (tx, rx) = mpsc::channel();
            Self {
                state,
                shared,
                audio: TestAudio::default(),
                hold: TestHold::default(),
                socket,
                tx,
                rx,
            }
        }

        fn feed(&mut self, bytes: &[u8]) {
            self.feed_from(bytes, PEER.parse().unwrap());
        }

        fn feed_from(&mut self, bytes: &[u8], address: SocketAddr) {
            self.state.handle_datagram(
                &self.socket,
                bytes,
                address,
                &self.shared,
                &self.audio,
                &self.hold,
                &self.tx,
            );
        }

        fn commands(&mut self) -> Vec<SessionCommand> {
            self.rx.try_iter().collect()
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            // 清理进程级 bridge-online 门控，避免并行用例互相污染。
            self.shared.clear_binding();
        }
    }

    fn signed(mut bytes: Vec<u8>, psk: Option<&Psk>) -> Vec<u8> {
        if let Some(psk) = psk {
            append_tag(psk, &mut bytes).unwrap();
        }
        bytes
    }

    fn audio_packet(session: u32, sequence: u32, psk: Option<&Psk>) -> Vec<u8> {
        let payload = [0x01, 0x00, 0x02, 0x00];
        let bytes = Packet::new(
            PacketType::AudioPcm,
            PacketFlags::default(),
            SampleFormat::PcmS16Le16kMono,
            BRIDGE_ID,
            session,
            sequence,
            200,
            2,
            &payload,
        )
        .encode()
        .unwrap();
        signed(bytes, psk)
    }

    fn lease_packet(session: u32, sequence: u32, timestamp: u32, psk: Option<&Psk>) -> Vec<u8> {
        lease_packet_with(session, sequence, timestamp, LeaseState::Active, psk)
    }

    fn lease_packet_with(
        session: u32,
        sequence: u32,
        timestamp: u32,
        state: LeaseState,
        psk: Option<&Psk>,
    ) -> Vec<u8> {
        lease_packet_epoch(session, sequence, timestamp, state, LEASE_EPOCH, psk)
    }

    fn lease_packet_epoch(
        session: u32,
        sequence: u32,
        timestamp: u32,
        state: LeaseState,
        lease_epoch: u32,
        psk: Option<&Psk>,
    ) -> Vec<u8> {
        let payload = SessionLeasePayload {
            lease_state: state,
            status_bits: 1,
            lease_ttl_ms: 1000,
            rx_port: 33334,
            lease_epoch,
        }
        .encode()
        .unwrap();
        let bytes = Packet::new(
            PacketType::SessionLease,
            PacketFlags::default(),
            SampleFormat::None,
            BRIDGE_ID,
            session,
            sequence,
            timestamp,
            0,
            &payload,
        )
        .encode()
        .unwrap();
        signed(bytes, psk)
    }

    fn heartbeat_packet(sequence: u32, psk: Option<&Psk>) -> Vec<u8> {
        heartbeat_packet_epoch(sequence, LEASE_EPOCH, psk)
    }

    fn heartbeat_packet_epoch(sequence: u32, lease_epoch: u32, psk: Option<&Psk>) -> Vec<u8> {
        let payload = HeartbeatPayload {
            lease_epoch,
            last_audio_seq: 0,
        }
        .encode();
        let bytes = Packet::new(
            PacketType::Heartbeat,
            PacketFlags::default(),
            SampleFormat::None,
            BRIDGE_ID,
            0,
            sequence,
            200,
            0,
            &payload,
        )
        .encode()
        .unwrap();
        signed(bytes, psk)
    }

    fn release_packet(session: u32, sequence: u32, psk: Option<&Psk>) -> Vec<u8> {
        let payload = SessionReleasePayload {
            reason: ReleaseReason::Normal,
        }
        .encode();
        let bytes = Packet::new(
            PacketType::SessionRelease,
            PacketFlags::default(),
            SampleFormat::None,
            BRIDGE_ID,
            session,
            sequence,
            200,
            0,
            &payload,
        )
        .encode()
        .unwrap();
        signed(bytes, psk)
    }

    fn key_packet(sequence: u32, psk: Option<&Psk>) -> Vec<u8> {
        let payload = KeyEventPayload {
            key: BridgeKey::Ok,
            edge: KeyEdge::Press,
            pressed_mask: 1 << 1,
        }
        .encode()
        .unwrap();
        let bytes = Packet::new(
            PacketType::KeyEvent,
            PacketFlags::default(),
            SampleFormat::None,
            BRIDGE_ID,
            0,
            sequence,
            200,
            0,
            &payload,
        )
        .encode()
        .unwrap();
        signed(bytes, psk)
    }

    /// 设备每次 claim 都会换一个新 nonce（固件 `send_host_claim` 的
    /// `s_claim_nonce = random_u64()`），所以测试必须能显式指定 nonce：
    /// 同 nonce 再次出现只可能是逐字节重放。
    fn claim_packet_nonce(
        boot_epoch: u32,
        sequence: u32,
        nonce: u64,
        psk: Option<&Psk>,
    ) -> Vec<u8> {
        let payload = HostClaimPayload {
            boot_epoch,
            nonce,
            caps: 3,
            rssi: -40,
        }
        .encode()
        .unwrap();
        let bytes = Packet::new(
            PacketType::HostClaim,
            PacketFlags::default(),
            SampleFormat::None,
            BRIDGE_ID,
            0,
            sequence,
            0,
            0,
            &payload,
        )
        .encode()
        .unwrap();
        signed(bytes, psk)
    }

    /// 默认 claim：nonce 由 sequence 派生，模拟固件“每条 claim 换新 nonce”。
    /// 相同参数重复调用会得到逐字节相同的包，用于重放测试。
    fn claim_packet(boot_epoch: u32, sequence: u32, psk: Option<&Psk>) -> Vec<u8> {
        claim_packet_nonce(
            boot_epoch,
            sequence,
            0x1112_0000_0000_0000u64 | u64::from(sequence),
            psk,
        )
    }

    #[test]
    fn psk_rejects_untagged_packets_for_every_gated_type() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        for packet in [
            audio_packet(0x44, 1, None),
            key_packet(1, None),
            lease_packet(0x55, 1, 200, None),
            release_packet(0x44, 1, None),
            heartbeat_packet(1, None),
            claim_packet(BOOT_EPOCH + 1, 1, None),
        ] {
            h.feed(&packet);
        }
        assert_eq!(h.shared.auth_failures(), 6);
        assert_eq!(h.shared.snapshot().packets, 0, "failed auth must not count");
        assert!(!h.shared.authorized(), "failed auth must not authorize");
        assert_eq!(
            h.state.bound.as_ref().unwrap().session,
            Some(0x44),
            "failed auth must not change session/binding"
        );
        assert!(
            h.commands().is_empty(),
            "no business command may be emitted"
        );
        assert!(
            h.state.windows.is_empty(),
            "failed auth must not touch windows"
        );
    }

    #[test]
    fn failed_auth_does_not_advance_the_replay_window() {
        let mut h = Harness::new(Some(TEST_PSK), false, None);
        let good = lease_packet(0x44, 10, 200, Some(&TEST_PSK));
        let mut tampered = good.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        h.feed(&tampered);
        assert_eq!(h.shared.auth_failures(), 1);
        assert!(h.state.windows.is_empty());

        // 同一 sequence 用正确 tag 重放仍被接受：窗口没有被失败包污染。
        h.feed(&good);
        assert_eq!(h.shared.auth_failures(), 1);
        assert_eq!(
            h.state.bound.as_ref().unwrap().session,
            Some(0x44),
            "valid lease after a failed forgery must be accepted"
        );
    }

    #[test]
    fn duplicate_too_old_and_too_far_ahead_are_dropped_before_business_logic() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        h.feed(&audio_packet(0x44, 100, Some(&TEST_PSK)));
        assert_eq!(h.shared.last_audio_seq(), 100);
        let commands_after_first = h.commands().len();
        assert!(
            commands_after_first > 0,
            "first audio must start the session"
        );

        h.feed(&audio_packet(0x44, 100, Some(&TEST_PSK))); // Duplicate
        h.feed(&audio_packet(0x44, 35, Some(&TEST_PSK))); // 落后 65
        h.feed(&audio_packet(0x44, 1125, Some(&TEST_PSK))); // 超前 1025
        assert_eq!(h.shared.snapshot().out_of_order, 3);
        assert_eq!(h.shared.last_audio_seq(), 100);
        assert!(
            h.commands().is_empty(),
            "rejected sequences must not reach the session driver"
        );
    }

    #[test]
    fn new_lease_session_clears_old_session_windows_and_old_audio() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        h.feed(&audio_packet(0x44, 5, Some(&TEST_PSK)));
        assert!(h
            .state
            .windows
            .keys()
            .any(|key| key.session_id == 0x44 && key.packet_type == PacketType::AudioPcm));

        h.feed(&lease_packet(0x55, 6, 300, Some(&TEST_PSK)));
        assert!(
            !h.state.windows.keys().any(|key| key.session_id == 0x44),
            "old session windows must be removed on session switch"
        );
        assert_eq!(h.state.bound.as_ref().unwrap().session, Some(0x55));

        let late = h.shared.snapshot().late_audio;
        h.feed(&audio_packet(0x44, 7, Some(&TEST_PSK)));
        assert_eq!(h.shared.snapshot().late_audio, late + 1);
        assert_eq!(
            h.state.bound.as_ref().unwrap().session,
            Some(0x55),
            "old session must not be resurrected"
        );
    }

    #[test]
    fn authenticated_audio_without_an_announced_session_is_dropped() {
        let mut h = Harness::new(Some(TEST_PSK), false, None);
        h.feed(&audio_packet(0x44, 1, Some(&TEST_PSK)));
        assert_eq!(h.shared.snapshot().late_audio, 1);
        assert_eq!(h.shared.last_audio_seq(), 0);
        assert!(h.commands().is_empty(), "must not emit VoiceStart/Pcm");
        assert!(
            !h.state
                .windows
                .keys()
                .any(|key| key.packet_type == PacketType::AudioPcm),
            "no audio window may be created without a lease"
        );
    }

    #[test]
    fn claim_resets_windows_only_for_a_new_boot_epoch() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        h.feed(&audio_packet(0x44, 5, Some(&TEST_PSK)));
        assert!(!h.state.windows.is_empty());

        // 同 boot_epoch 的重复 claim 幂等：窗口/会话保持。
        h.feed(&claim_packet(BOOT_EPOCH, 6, Some(&TEST_PSK)));
        assert!(!h.state.windows.is_empty());
        assert_eq!(h.state.bound.as_ref().unwrap().session, Some(0x44));

        // 新 boot_epoch 清空旧窗口并结束旧会话；claim 序号跟踪单独重置。
        h.feed(&claim_packet(BOOT_EPOCH + 1, 7, Some(&TEST_PSK)));
        assert!(h.state.windows.is_empty());
        assert_eq!(h.state.bound.as_ref().unwrap().session, None);
        assert_eq!(h.state.bound.as_ref().unwrap().boot_epoch, BOOT_EPOCH + 1);
    }

    #[test]
    fn psk_rotation_resets_windows_and_ends_the_session() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        h.feed(&audio_packet(0x44, 5, Some(&TEST_PSK)));
        assert!(!h.state.windows.is_empty());

        h.shared.set_auth(Some([0xAA; 32]), false);
        let auth = h.state.sync_auth(&h.shared, &h.tx);
        assert!(auth.enforced());
        assert!(h.state.windows.is_empty());
        assert_eq!(h.state.bound.as_ref().unwrap().session, None);
        assert!(!h.state.bound.as_ref().unwrap().authorized);
        assert!(!h.shared.authorized());
        assert!(matches!(
            h.commands().last(),
            Some(SessionCommand::VoiceEnd { session_id }) if *session_id == 0x44
        ));

        // 旧 key 的包验签失败，新 key 的包通过。
        h.feed(&heartbeat_packet(1, Some(&TEST_PSK)));
        assert_eq!(h.shared.auth_failures(), 1);
        let new_psk: Psk = [0xAA; 32];
        h.feed(&heartbeat_packet(2, Some(&new_psk)));
        assert_eq!(h.shared.auth_failures(), 1, "new key must be accepted");
    }

    #[test]
    fn development_mode_is_explicit_and_can_be_switched_off_immediately() {
        let mut h = Harness::new(None, true, None);
        assert_eq!(
            h.state.auth.mode(),
            sayall_core::wireless_bridge::WirelessBridgeAuthMode::None
        );
        h.feed(&heartbeat_packet(1, None));
        assert_eq!(h.shared.auth_failures(), 0, "untagged allowed in dev mode");
        assert_eq!(h.shared.snapshot().packets, 1);

        h.shared.set_auth(Some(TEST_PSK), false);
        h.state.sync_auth(&h.shared, &h.tx);
        assert_eq!(
            h.state.auth.mode(),
            sayall_core::wireless_bridge::WirelessBridgeAuthMode::HmacSha256
        );
        h.feed(&heartbeat_packet(2, None));
        assert_eq!(
            h.shared.auth_failures(),
            1,
            "dev off rejects untagged at once"
        );
    }

    #[test]
    fn expired_tombstone_does_not_revive_an_ended_lease() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        // 建立并结束 0x44：End 的时间戳抬高本 epoch 的高水位。
        h.feed(&lease_packet(0x44, 5, 100, Some(&TEST_PSK)));
        h.feed(&lease_packet_with(
            0x44,
            6,
            300,
            LeaseState::End,
            Some(&TEST_PSK),
        ));
        assert_eq!(h.state.bound.as_ref().unwrap().session, None);
        assert_eq!(
            h.state.bound.as_ref().unwrap().session_high_water,
            Some(300)
        );

        // 模拟 10 s tombstone TTL 已过：墓碑清空，但高水位仍在。
        h.state.bound.as_mut().unwrap().tombstones.clear();
        let out_of_order = h.shared.snapshot().out_of_order;
        h.feed(&lease_packet(0x44, 7, 250, Some(&TEST_PSK)));
        assert_eq!(
            h.state.bound.as_ref().unwrap().session,
            None,
            "expired lease must not be revived after tombstone TTL"
        );
        assert_eq!(h.shared.snapshot().out_of_order, out_of_order + 1);

        // 新 owner 用更晚的时间戳可正常重连。
        h.feed(&lease_packet(0x55, 8, 400, Some(&TEST_PSK)));
        assert_eq!(h.state.bound.as_ref().unwrap().session, Some(0x55));
        assert_eq!(
            h.state.bound.as_ref().unwrap().session_high_water,
            Some(400)
        );
    }

    #[test]
    fn old_owner_cannot_override_new_owner() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        h.feed(&lease_packet(0x55, 5, 200, Some(&TEST_PSK)));
        assert_eq!(h.state.bound.as_ref().unwrap().session, Some(0x55));

        // 旧 owner 的迟到 Active 即使序号更新，时间戳更早也必须拒绝。
        let out_of_order = h.shared.snapshot().out_of_order;
        h.feed(&lease_packet(0x44, 6, 150, Some(&TEST_PSK)));
        assert_eq!(h.state.bound.as_ref().unwrap().session, Some(0x55));
        assert_eq!(h.shared.snapshot().out_of_order, out_of_order + 1);

        // 更新的 owner 仍可接管（切换/重连不被高水位永久锁死）。
        h.feed(&lease_packet(0x66, 7, 250, Some(&TEST_PSK)));
        assert_eq!(h.state.bound.as_ref().unwrap().session, Some(0x66));
    }

    #[test]
    fn reconnect_after_link_loss_keeps_lease_high_water() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        h.feed(&lease_packet(0x44, 5, 300, Some(&TEST_PSK)));

        // 模拟链路超时：bound 被丢弃，但 NetState 保留最小租约记忆。
        let device = h.state.bound.take().unwrap();
        h.state.retired_lease = Some(RetiredLease {
            bridge_id: device.bridge_id,
            boot_epoch: device.boot_epoch,
            lease_epoch: device.lease_epoch,
            session_id: device.session,
            session_high_water: device.session_high_water,
        });
        h.shared.clear_binding();

        // 同一 boot_epoch 的 HOST_CLAIM 重连：高水位被继承。
        h.feed(&claim_packet(BOOT_EPOCH, 6, Some(&TEST_PSK)));
        let bound = h.state.bound.as_ref().unwrap();
        assert_eq!(bound.session_high_water, Some(300));
        assert_eq!(bound.session, None);
        // 模拟 tombstone TTL 已过，旧租约仍不能复活（新 grant 的 lease_epoch=4）。
        h.state.bound.as_mut().unwrap().tombstones.clear();
        h.feed(&lease_packet_epoch(
            0x44,
            7,
            250,
            LeaseState::Active,
            4,
            Some(&TEST_PSK),
        ));
        assert_eq!(h.state.bound.as_ref().unwrap().session, None);

        // 新 lease 用更晚时间戳正常重建会话。
        h.feed(&lease_packet_epoch(
            0x55,
            8,
            400,
            LeaseState::Active,
            4,
            Some(&TEST_PSK),
        ));
        assert_eq!(h.state.bound.as_ref().unwrap().session, Some(0x55));
    }

    #[test]
    fn claim_from_another_ip_cannot_rebind_or_get_a_grant() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        let grants_before = h.state.grant_seq;
        let bound_before = h.state.bound.as_ref().unwrap().addr;
        h.feed_from(
            &claim_packet(BOOT_EPOCH, 10, Some(&TEST_PSK)),
            "127.0.0.2:40404".parse().unwrap(),
        );
        assert_eq!(h.state.bound.as_ref().unwrap().addr, bound_before);
        assert_eq!(h.state.grant_seq, grants_before, "no grant to attacker");
        assert_eq!(h.shared.snapshot().bad_packets, 1);
    }

    #[test]
    fn replayed_claim_sequences_are_rejected_by_the_window() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        let grants_before = h.state.grant_seq;
        let claim = claim_packet(BOOT_EPOCH, 10, Some(&TEST_PSK));
        h.feed(&claim);
        assert_eq!(h.state.grant_seq, grants_before + 1);
        let out_of_order = h.shared.snapshot().out_of_order;

        // 同一 sequence 重放：拒绝，不再回 grant。
        h.feed(&claim);
        assert_eq!(h.state.grant_seq, grants_before + 1);
        assert_eq!(h.shared.snapshot().out_of_order, out_of_order + 1);

        // 更旧 sequence：拒绝，也不推进。
        h.feed(&claim_packet(BOOT_EPOCH, 9, Some(&TEST_PSK)));
        assert_eq!(h.state.grant_seq, grants_before + 1);
        assert_eq!(h.shared.snapshot().out_of_order, out_of_order + 2);

        // 远超前（PC 睡眠后的正常 claim）必须接受，不能永久锁死重连。
        h.feed(&claim_packet(BOOT_EPOCH, 5000, Some(&TEST_PSK)));
        assert_eq!(h.state.grant_seq, grants_before + 2);
    }

    #[test]
    fn claim_with_a_retired_boot_epoch_cannot_rebind() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        let grants_before = h.state.grant_seq;
        h.feed(&claim_packet(BOOT_EPOCH + 1, 1, Some(&TEST_PSK)));
        assert_eq!(h.state.bound.as_ref().unwrap().boot_epoch, BOOT_EPOCH + 1);
        assert!(h.state.retired_boot_epochs.contains(&BOOT_EPOCH));

        // 旧 boot_epoch 的 claim 重放（同 IP）也不能改回去。
        h.feed(&claim_packet(BOOT_EPOCH, 2, Some(&TEST_PSK)));
        assert_eq!(h.state.bound.as_ref().unwrap().boot_epoch, BOOT_EPOCH + 1);
        assert_eq!(h.state.grant_seq, grants_before + 1);
    }

    #[test]
    fn claim_after_link_loss_accepts_a_new_ip_only_with_a_fresh_claim() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        // 模拟断链前已经处理到 claim seq=100。
        h.state.claim_sequence = MonotonicSequence::default();
        assert!(h.state.claim_sequence.accept(100));
        let device = h.state.bound.take().unwrap();
        h.state.retired_lease = Some(RetiredLease {
            bridge_id: device.bridge_id,
            boot_epoch: device.boot_epoch,
            lease_epoch: device.lease_epoch,
            session_id: device.session,
            session_high_water: device.session_high_water,
        });
        h.shared.clear_binding();
        let grants_before = h.state.grant_seq;

        // 旧 claim 重放（同序/更旧）即使从新 IP 也不能改绑。
        h.feed_from(
            &claim_packet(BOOT_EPOCH, 100, Some(&TEST_PSK)),
            "127.0.0.2:40404".parse().unwrap(),
        );
        h.feed_from(
            &claim_packet(BOOT_EPOCH, 99, Some(&TEST_PSK)),
            "127.0.0.2:40404".parse().unwrap(),
        );
        assert!(h.state.bound.is_none());
        assert_eq!(h.state.grant_seq, grants_before);

        // DHCP/漫游换 IP 后的新 claim（序号更新）必须允许重连。
        h.feed_from(
            &claim_packet(BOOT_EPOCH, 101, Some(&TEST_PSK)),
            "127.0.0.2:40404".parse().unwrap(),
        );
        assert_eq!(
            h.state.bound.as_ref().unwrap().addr.ip().to_string(),
            "127.0.0.2"
        );
        assert_eq!(h.state.grant_seq, grants_before + 1);
    }

    /// 攻击路径 A：未绑定时，攻击者原样重放一条 HMAC 有效的 claim 抢先绑定。
    /// 仅凭 claim 的绑定只能是候选（claim 可被重放，不能证明新鲜）；
    /// 真实设备从自己的地址 claim 时必须能接管，并在心跳证实后锁死。
    #[test]
    fn replayed_claim_cannot_pin_an_unbound_pc_to_the_attacker_address() {
        let mut h = Harness::new(Some(TEST_PSK), false, None);
        h.state.bound = None;
        h.state.retired_lease = None;
        h.state.retired_boot_epochs.clear();
        h.state.claim_sequence.reset();
        h.shared.clear_binding();
        let attacker: SocketAddr = "127.0.0.2:40404".parse().unwrap();
        let device: SocketAddr = PEER.parse().unwrap();
        let grants_before = h.state.grant_seq;

        // 攻击者重放一条真机的合法 claim（不需要私钥，字节级重放）。
        let replayed = claim_packet_nonce(BOOT_EPOCH, 10, 0xA11CE, Some(&TEST_PSK));
        h.feed_from(&replayed, attacker);
        let provisional = h.state.bound.as_ref().expect("candidate binding");
        assert_eq!(provisional.addr, attacker);
        assert!(
            !provisional.lease_confirmed,
            "HOST_CLAIM alone must not count as proof of a fresh binding"
        );
        assert_eq!(h.state.grant_seq, grants_before + 1);

        // 真机从自己的地址发出新 nonce 的 claim：候选绑定必须允许被接管，
        // 否则一条重放 claim 就能把 PC 永久钉在攻击者地址上。
        h.feed_from(
            &claim_packet_nonce(BOOT_EPOCH, 11, 0xB0B, Some(&TEST_PSK)),
            device,
        );
        assert_eq!(h.state.bound.as_ref().unwrap().addr, device);
        assert_eq!(h.state.grant_seq, grants_before + 2);
        assert!(!h.state.bound.as_ref().unwrap().lease_confirmed);

        // 设备用当前 lease_epoch 心跳后，绑定才算被证实（这是本次会话里
        // 只有真实设备能回声的值；claim 序号做不到这一点）。
        let lease_epoch = h.state.bound.as_ref().unwrap().lease_epoch;
        h.feed_from(
            &heartbeat_packet_epoch(0, lease_epoch, Some(&TEST_PSK)),
            device,
        );
        assert!(h.state.bound.as_ref().unwrap().lease_confirmed);

        // 攻击者继续原样重放：必须被拒绝，不改绑定，也不再发 grant。
        let grants_after_confirm = h.state.grant_seq;
        h.feed_from(&replayed, attacker);
        assert_eq!(h.state.bound.as_ref().unwrap().addr, device);
        assert_eq!(h.state.grant_seq, grants_after_confirm);
    }

    /// claim nonce 是设备每次重新随机生成的会话值：同一 nonce 再次出现
    /// 只能是重放。该记忆独立于 claim 序号窗口的 reset，不能靠“序号更新”
    /// 证明新鲜。
    #[test]
    fn replayed_claim_nonce_is_rejected_after_the_claim_window_resets() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        let claim = claim_packet_nonce(BOOT_EPOCH, 42, 0xC0FFEE, Some(&TEST_PSK));
        h.feed(&claim);
        let grants = h.state.grant_seq;

        // 模拟链路中断后重新进入未绑定状态；序号窗口会 reset，nonce 记忆不会。
        let device = h.state.bound.take().unwrap();
        h.state.retired_lease = Some(RetiredLease {
            bridge_id: device.bridge_id,
            boot_epoch: device.boot_epoch,
            lease_epoch: device.lease_epoch,
            session_id: device.session,
            session_high_water: device.session_high_water,
        });
        h.shared.clear_binding();
        h.state.claim_sequence.reset();

        let out_of_order = h.shared.snapshot().out_of_order;
        h.feed(&claim);
        assert!(h.state.bound.is_none(), "replayed claim must not rebind");
        assert_eq!(
            h.state.grant_seq, grants,
            "replayed claim must not get a grant"
        );
        assert_eq!(h.shared.snapshot().out_of_order, out_of_order + 1);
    }

    /// 攻击路径 B（PC 侧兜底）：设备 lease 过期/认证重载后以同一 boot_epoch
    /// 重新 claim。上一次 grant 没有心跳证实，说明设备已进入 bootstrap
    /// （窗口为空，只接受首包 <= 63）；PC 必须把 heartbeat_seq 退回该范围，
    /// 否则心跳永久被拒，设备每 3 s 重新过期 → 无限循环。
    #[test]
    fn same_epoch_reclaim_after_unconfirmed_grant_rewinds_heartbeat_for_bootstrap() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        h.state.heartbeat_seq = 500;
        h.feed(&heartbeat_packet(1, Some(&TEST_PSK)));
        assert!(h.state.bound.as_ref().unwrap().lease_confirmed);

        // 设备重新 claim：PC 按旧代次回 grant，但这条 grant 再也等不到心跳。
        h.feed(&claim_packet_nonce(
            BOOT_EPOCH,
            200,
            0xD00D,
            Some(&TEST_PSK),
        ));
        assert!(!h.state.bound.as_ref().unwrap().lease_confirmed);
        assert_eq!(h.state.heartbeat_seq, 500, "grant alone must not rewind");

        // 下一次 claim 到达时必须识别出“设备已重建”，退回 bootstrap 起点。
        h.feed(&claim_packet_nonce(
            BOOT_EPOCH,
            201,
            0xD00E,
            Some(&TEST_PSK),
        ));
        assert!(
            h.state.heartbeat_seq <= DEVICE_BOOTSTRAP_MAX_SEQUENCE,
            "heartbeat_seq={} would be rejected by device bootstrap (<= {}); \
             the 3s expiry/regrant loop would persist",
            h.state.heartbeat_seq,
            DEVICE_BOOTSTRAP_MAX_SEQUENCE
        );
    }

    /// 攻击路径 B（设备侧）：固件在重新授权时推进 boot_epoch 并立即广播
    /// claim。PC 收到新代次后必须立刻重置心跳序号，使设备重置后的首个
    /// 心跳仍在 bootstrap 接受范围内，修复前会一直用旧的高序号被拒。
    #[test]
    fn device_rebind_epoch_advance_keeps_first_heartbeat_within_bootstrap() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        h.state.heartbeat_seq = 500;
        h.feed(&heartbeat_packet(1, Some(&TEST_PSK)));

        h.feed(&claim_packet_nonce(
            BOOT_EPOCH + 1,
            300,
            0xE0E0,
            Some(&TEST_PSK),
        ));
        assert_eq!(
            h.state.heartbeat_seq, 0,
            "new device epoch must reset heartbeat"
        );
        assert!(h.state.retired_boot_epochs.contains(&BOOT_EPOCH));
        let lease_epoch = h.state.bound.as_ref().unwrap().lease_epoch;
        assert_ne!(
            lease_epoch, LEASE_EPOCH,
            "rebind must use a new lease epoch"
        );

        // 设备窗口重置后的首个心跳（序号 0）必须被接受，循环不再发生。
        let out_of_order = h.shared.snapshot().out_of_order;
        h.feed(&heartbeat_packet_epoch(0, lease_epoch, Some(&TEST_PSK)));
        assert_eq!(h.shared.snapshot().out_of_order, out_of_order);
        assert!(h.state.bound.as_ref().unwrap().lease_confirmed);
    }

    #[test]
    fn claim_monotonic_sequence_rejects_duplicate_and_older_with_wrap() {
        let mut sequence = MonotonicSequence::default();
        assert!(sequence.accept(10));
        assert!(!sequence.accept(10));
        assert!(!sequence.accept(9));
        assert!(sequence.accept(11));
        sequence.reset();
        assert!(sequence.accept(0xFFFF_FFFE));
        assert!(sequence.accept(0xFFFF_FFFF));
        assert!(sequence.accept(0));
        assert!(!sequence.accept(0xFFFF_FFFF));
    }

    #[test]
    fn new_epoch_claim_resets_heartbeat_sequence() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        h.state.heartbeat_seq = 200;
        h.feed(&claim_packet(BOOT_EPOCH + 1, 1, Some(&TEST_PSK)));
        assert_eq!(h.state.heartbeat_seq, 0);
    }

    #[test]
    fn duplicate_same_epoch_claim_keeps_heartbeat_sequence() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        h.state.heartbeat_seq = 200;
        h.feed(&claim_packet(BOOT_EPOCH, 1, Some(&TEST_PSK)));
        assert_eq!(h.state.heartbeat_seq, 200);
    }

    #[test]
    fn auth_rotation_resets_heartbeat_sequence() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        h.state.heartbeat_seq = 200;
        h.shared.set_auth(Some([0xAA; 32]), false);
        let _ = h.state.sync_auth(&h.shared, &h.tx);
        assert_eq!(h.state.heartbeat_seq, 0);
    }

    #[test]
    fn link_loss_reconnect_resets_heartbeat_sequence() {
        let mut h = Harness::new(Some(TEST_PSK), false, Some(0x44));
        h.state.heartbeat_seq = 200;
        let device = h.state.bound.take().unwrap();
        h.state.retired_lease = Some(RetiredLease {
            bridge_id: device.bridge_id,
            boot_epoch: device.boot_epoch,
            lease_epoch: device.lease_epoch,
            session_id: device.session,
            session_high_water: device.session_high_water,
        });
        h.shared.clear_binding();
        h.feed(&claim_packet(BOOT_EPOCH, 101, Some(&TEST_PSK)));
        assert_eq!(h.state.heartbeat_seq, 0);
    }
}
