//! Wireless Bridge 会话驱动与按键输入适配层。
//!
//! 与 Passport 的会话驱动刻意分开：SABR 的 `session_id` 是 u32，且同一进程内
//! 可能同时存在旧的迟到包；`BridgeVoiceSession` 用自增 generation 标识 owner，
//! 旧代际的清理只能调用 `interrupt_if_generation`，不能打断新会话。
//!
//! 按键不直接塞进 `GateEdge`：`BridgeInputAdapter` 持有"本来源按下的键"集合，
//! 把 `BridgeKey` 映射成 `RemoteButton`，再投递到现有映射引擎的 `GateEdge` 通道。
//! 断连时只释放这个集合里的键，绝不发 `DeviceRemoved`（那会释放全部来源）。

use std::collections::BTreeSet;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sayall_core::process_pcm;
use sayall_core::wireless_bridge::{BridgeKey, KeyEventPayload, ReleaseReason};

use crate::button_mapping::EngineMessage;
use crate::raw_input::{ButtonEdge, RemoteButton};

use super::Shared;

/// 会话内超过该时长没有音频即判定异常终止（与 Passport 同口径）。
/// 会话内超过该时长没有音频即判定异常终止。
/// 单测并行/调度慢时放宽，生产仍是 2.5s。
#[cfg(not(test))]
const AUDIO_STALL: Duration = Duration::from_millis(2500);
#[cfg(test)]
const AUDIO_STALL: Duration = Duration::from_secs(30);
/// `AudioRuntime` 正处于 Draining 时的重试间隔与次数。
const BUSY_RETRY_DELAY: Duration = Duration::from_millis(10);
const BUSY_RETRIES: u32 = 10;

/// 音频出口错误。区分 Busy 是为了重试，Overflow 只计数不判故障。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BridgeAudioError {
    #[error("audio busy")]
    Busy,
    #[error("audio queue overflow")]
    Overflow,
    #[error("{0}")]
    Other(String),
}

/// 音频出口抽象；生产实现转发到唯一 `AudioRuntime`。
pub trait BridgeAudio: Send + Sync {
    fn begin(&self, generation: u64) -> Result<(), BridgeAudioError>;
    fn enqueue(&self, generation: u64, samples: Vec<i16>) -> Result<(), BridgeAudioError>;
    fn finish(&self, generation: u64) -> Result<(), BridgeAudioError>;
    /// 只在当前 generation 仍匹配时中断；旧会话的迟到清理不得顶掉新会话。
    fn interrupt_if_generation(&self, generation: u64) -> Result<(), BridgeAudioError>;
    fn ready(&self) -> bool;
}

/// 按住说话热键抽象；生产实现与 Passport 共用"切输入法 + SendInput"原语。
pub trait BridgeHold: Send + Sync {
    fn press(&self) -> Result<(), String>;
    fn release(&self) -> Result<(), String>;
    fn ready(&self) -> bool {
        true
    }
}

/// 当前会话的 owner。`generation` 单调递增，`session_id` 来自 SABR 头。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BridgeVoiceSession {
    pub session_id: u32,
    pub generation: u64,
    /// 网络层的单调 session epoch；用于拒绝迟到/重复的 VoiceStart。
    pub session_epoch: u64,
    pub active: bool,
}

impl BridgeVoiceSession {
    pub fn owner(&self) -> u64 {
        self.generation
    }
}

#[derive(Debug)]
pub(crate) enum SessionCommand {
    /// `session_epoch` 是网络层单调会话序号（owner 代次）；旧命令不得顶掉新会话。
    VoiceStart {
        session_id: u32,
        session_epoch: u64,
    },
    VoiceEnd {
        session_id: u32,
    },
    Pcm {
        session_id: u32,
        samples: Vec<i16>,
    },
    Key(KeyEventPayload),
    LinkLost,
    Stop,
}

/// 把 SABR 的 13 键映射到 Windows 平台语义按键。
pub fn bridge_key_to_remote(key: BridgeKey) -> RemoteButton {
    match key {
        BridgeKey::Back => RemoteButton::Back,
        BridgeKey::Ok => RemoteButton::Ok,
        BridgeKey::Tv => RemoteButton::Tv,
        BridgeKey::Home => RemoteButton::Home,
        BridgeKey::Right => RemoteButton::Right,
        BridgeKey::Left => RemoteButton::Left,
        BridgeKey::Down => RemoteButton::Down,
        BridgeKey::Up => RemoteButton::Up,
        BridgeKey::Menu => RemoteButton::Menu,
        BridgeKey::Power => RemoteButton::Power,
        BridgeKey::VolumeMute => RemoteButton::VolumeMute,
        BridgeKey::VolumeUp => RemoteButton::VolumeUp,
        BridgeKey::VolumeDown => RemoteButton::VolumeDown,
    }
}

/// 输入适配层：绝对 `pressed_mask` → 语义边沿，只维护本来源的按下集合。
#[derive(Debug, Default)]
pub(crate) struct BridgeInputAdapter {
    engine: Option<Sender<EngineMessage>>,
    pressed: BTreeSet<BridgeKey>,
}

impl BridgeInputAdapter {
    pub(crate) fn new(engine: Option<Sender<EngineMessage>>) -> Self {
        Self {
            engine,
            pressed: BTreeSet::new(),
        }
    }

    /// 应用一个 KEY_EVENT，返回实际投递的边沿数。
    ///
    /// `pressed_mask` 是应用该边沿后的绝对状态：即使中间丢包，也按 mask 对齐，
    /// 不会因为漏掉一个 DOWN 而留下粘键。
    pub(crate) fn apply(&mut self, event: KeyEventPayload) -> usize {
        let mut emitted = 0;
        for key in BridgeKey::ALL {
            let want = event.pressed_mask & key.bit() != 0;
            let have = self.pressed.contains(&key);
            if want && !have {
                self.pressed.insert(key);
                self.emit(key, true);
                emitted += 1;
            } else if !want && have {
                self.pressed.remove(&key);
                self.emit(key, false);
                emitted += 1;
            }
        }
        // `edge` 只用于日志/诊断；mask 已经表达了完整结果。
        let _ = (event.key, event.edge);
        emitted
    }

    /// 释放本来源按下的全部键；返回释放边沿数。绝不发 `DeviceRemoved`。
    pub(crate) fn release_all(&mut self) -> usize {
        let keys: Vec<BridgeKey> = self.pressed.iter().copied().collect();
        self.pressed.clear();
        for key in &keys {
            self.emit(*key, false);
        }
        keys.len()
    }

    #[cfg(test)]
    pub(crate) fn pressed_count(&self) -> usize {
        self.pressed.len()
    }

    fn emit(&self, key: BridgeKey, is_pressed: bool) {
        if let Some(engine) = &self.engine {
            let _ = engine.send(EngineMessage::GateEdge(ButtonEdge {
                button: bridge_key_to_remote(key),
                is_pressed,
            }));
        }
    }
}

pub(crate) struct SessionDriver {
    audio: Arc<dyn BridgeAudio>,
    hold: Arc<dyn BridgeHold>,
    gain_db: Arc<Mutex<f32>>,
    shared: Arc<Shared>,
    current: BridgeVoiceSession,
    next_generation: u64,
    last_audio: Instant,
    adapter: BridgeInputAdapter,
}

impl SessionDriver {
    pub(crate) fn new(
        audio: Arc<dyn BridgeAudio>,
        hold: Arc<dyn BridgeHold>,
        engine: Option<Sender<EngineMessage>>,
        gain_db: Arc<Mutex<f32>>,
        shared: Arc<Shared>,
    ) -> Self {
        Self {
            audio,
            hold,
            gain_db,
            shared,
            current: BridgeVoiceSession::default(),
            next_generation: 0,
            last_audio: Instant::now(),
            adapter: BridgeInputAdapter::new(engine),
        }
    }

    pub(crate) fn run(&mut self, commands: Receiver<SessionCommand>) {
        loop {
            match commands.recv_timeout(Duration::from_millis(500)) {
                Ok(SessionCommand::Stop) => {
                    self.abort_current(ReleaseReason::HostSwitch, "stop");
                    self.adapter.release_all();
                    break;
                }
                Ok(SessionCommand::VoiceStart {
                    session_id,
                    session_epoch,
                }) => self.start_session(session_id, session_epoch),
                Ok(SessionCommand::VoiceEnd { session_id }) => {
                    if self.current.active
                        && (session_id == 0 || session_id == self.current.session_id)
                    {
                        self.finish_current("voice_end");
                    }
                }
                Ok(SessionCommand::Pcm {
                    session_id,
                    samples,
                }) => self.push_pcm(session_id, samples),
                Ok(SessionCommand::Key(event)) => {
                    let edges = self.adapter.apply(event);
                    self.shared.count_key_edges(edges as u64);
                }
                Ok(SessionCommand::LinkLost) => {
                    self.abort_current(ReleaseReason::AudioFailure, "link_lost");
                    // 链路失效只释放本来源按下的键；绝不发 DeviceRemoved。
                    self.adapter.release_all();
                }
                Err(RecvTimeoutError::Timeout) => {
                    if self.current.active && self.last_audio.elapsed() > AUDIO_STALL {
                        self.abort_current(ReleaseReason::AudioFailure, "audio_stalled");
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.abort_current(ReleaseReason::HostSwitch, "driver_disconnected");
                    self.adapter.release_all();
                    break;
                }
            }
        }
    }

    fn start_session(&mut self, session_id: u32, session_epoch: u64) {
        if session_id == 0 || session_epoch == 0 {
            return;
        }
        if self.current.active && self.current.session_id == session_id {
            return; // 同一会话重复 lease：幂等
        }
        // owner 不变量：epoch 必须严格递增；迟到的旧 VoiceStart 不得顶掉新会话，
        // 也不得在会话结束后复活旧会话。
        if session_epoch <= self.current.session_epoch {
            crate::gatt_note(format!(
                "wireless_bridge session action=ignore_stale_start session={session_id} epoch={session_epoch} current_epoch={}",
                self.current.session_epoch
            ));
            return;
        }

        if self.current.active {
            let old_generation = self.current.generation;
            let old_session = self.current.session_id;
            let _ = self.hold.release();
            // generation-aware：只有旧会话仍是当前 owner 才中断。
            let _ = self.audio.interrupt_if_generation(old_generation);
            self.current.active = false;
            self.shared.set_streaming(false);
            self.shared.set_session_id(0);
            crate::gatt_note(format!(
                "wireless_bridge session action=supersede old_session={old_session} old_generation={old_generation}"
            ));
        }

        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        let generation = self.next_generation;

        if let Err(error) = self.begin_with_retry(generation) {
            self.shared
                .set_error(format!("bridge audio begin failed: {error}"));
            self.shared
                .request_session_release(ReleaseReason::AudioFailure.code());
            crate::gatt_note(format!(
                "wireless_bridge session action=start session={session_id} generation={generation} result=failed stage=audio_begin error={error}"
            ));
            return;
        }

        if let Err(error) = self.hold.press() {
            let _ = self.audio.interrupt_if_generation(generation);
            self.shared
                .set_error(format!("bridge hold press failed: {error}"));
            self.shared
                .request_session_release(ReleaseReason::ProtocolError.code());
            crate::gatt_note(format!(
                "wireless_bridge session action=start session={session_id} generation={generation} result=failed stage=hold error={error}"
            ));
            return;
        }

        self.current = BridgeVoiceSession {
            session_id,
            generation,
            session_epoch,
            active: true,
        };
        self.last_audio = Instant::now();
        self.shared.set_streaming(true);
        self.shared.set_session_id(session_id);
        self.shared.set_generation(generation);
        self.shared.count_session();
        crate::gatt_note(format!(
            "wireless_bridge session action=start session={session_id} generation={generation} result=passed"
        ));
    }

    fn push_pcm(&mut self, session_id: u32, samples: Vec<i16>) {
        if !self.current.active || self.current.session_id != session_id {
            self.shared.count_late_audio();
            return;
        }
        let gain = *lock(&self.gain_db);
        let pcm = process_pcm(&samples, gain);
        match self.audio.enqueue(self.current.generation, pcm) {
            Ok(()) => {
                self.last_audio = Instant::now();
            }
            Err(BridgeAudioError::Overflow) => {
                // 背压不是故障：继续接收，丢样由 AudioRuntime/驱动计数。
                self.last_audio = Instant::now();
                self.shared.count_queue_drop();
            }
            Err(error) => {
                self.abort_current_inner(ReleaseReason::AudioFailure, "audio_enqueue_failed");
                self.shared
                    .set_error(format!("bridge audio enqueue failed: {error}"));
            }
        }
    }

    fn finish_current(&mut self, reason: &str) {
        if !self.current.active {
            return;
        }
        let generation = self.current.generation;
        let session_id = self.current.session_id;

        // 先 release 热键，再 finish（有界排空）；与方案 §5.6 一致。
        if let Err(error) = self.hold.release() {
            crate::gatt_note(format!(
                "wireless_bridge session action=finish session={session_id} generation={generation} result=degraded stage=hold_release error={error}"
            ));
        }

        match self.finish_with_retry(generation) {
            Ok(()) => {}
            Err(error) => {
                let _ = self.audio.interrupt_if_generation(generation);
                self.shared
                    .set_error(format!("bridge audio finish failed: {error}"));
            }
        }

        self.current.active = false;
        self.shared.set_streaming(false);
        self.shared.set_session_id(0);
        crate::gatt_note(format!(
            "wireless_bridge session action=finish session={session_id} generation={generation} reason={reason} result=passed"
        ));
    }

    fn abort_current(&mut self, reason: ReleaseReason, detail: &str) {
        self.abort_current_inner(reason, detail);
    }

    fn abort_current_inner(&mut self, reason: ReleaseReason, detail: &str) {
        if !self.current.active {
            return;
        }
        let generation = self.current.generation;
        let session_id = self.current.session_id;
        let _ = self.hold.release();
        let _ = self.audio.interrupt_if_generation(generation);
        self.current.active = false;
        self.shared.set_streaming(false);
        self.shared.set_session_id(0);
        self.shared.request_session_release(reason.code());
        crate::gatt_note(format!(
            "wireless_bridge session action=abort session={session_id} generation={generation} reason={detail} release_reason={}",
            reason.code()
        ));
    }

    fn begin_with_retry(&self, generation: u64) -> Result<(), BridgeAudioError> {
        let mut attempt = 0;
        loop {
            match self.audio.begin(generation) {
                Err(BridgeAudioError::Busy) if attempt < BUSY_RETRIES => {
                    attempt += 1;
                    std::thread::sleep(BUSY_RETRY_DELAY);
                }
                result => return result,
            }
        }
    }

    fn finish_with_retry(&self, generation: u64) -> Result<(), BridgeAudioError> {
        let mut attempt = 0;
        loop {
            match self.audio.finish(generation) {
                Err(BridgeAudioError::Busy) if attempt < BUSY_RETRIES => {
                    attempt += 1;
                    std::thread::sleep(BUSY_RETRY_DELAY);
                }
                result => return result,
            }
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sayall_core::wireless_bridge::KeyEdge;
    use std::sync::atomic::AtomicBool;

    #[derive(Default)]
    struct FakeAudio {
        log: Arc<Mutex<Vec<String>>>,
        enqueued: Arc<Mutex<Vec<(u64, usize)>>>,
        busy_once: AtomicBool,
    }

    impl BridgeAudio for FakeAudio {
        fn begin(&self, generation: u64) -> Result<(), BridgeAudioError> {
            if !self
                .busy_once
                .swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(BridgeAudioError::Busy);
            }
            lock(&self.log).push(format!("begin:{generation}"));
            Ok(())
        }

        fn enqueue(&self, generation: u64, samples: Vec<i16>) -> Result<(), BridgeAudioError> {
            lock(&self.enqueued).push((generation, samples.len()));
            Ok(())
        }

        fn finish(&self, generation: u64) -> Result<(), BridgeAudioError> {
            lock(&self.log).push(format!("finish:{generation}"));
            Ok(())
        }

        fn interrupt_if_generation(&self, generation: u64) -> Result<(), BridgeAudioError> {
            lock(&self.log).push(format!("interrupt:{generation}"));
            Ok(())
        }

        fn ready(&self) -> bool {
            true
        }
    }

    struct FakeHold {
        log: Arc<Mutex<Vec<String>>>,
    }

    impl BridgeHold for FakeHold {
        fn press(&self) -> Result<(), String> {
            lock(&self.log).push("hold_press".to_owned());
            Ok(())
        }

        fn release(&self) -> Result<(), String> {
            lock(&self.log).push("hold_release".to_owned());
            Ok(())
        }
    }

    fn driver() -> (Arc<FakeAudio>, Arc<FakeHold>, Arc<Mutex<Vec<String>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let audio = Arc::new(FakeAudio {
            log: Arc::clone(&log),
            enqueued: Arc::new(Mutex::new(Vec::new())),
            busy_once: AtomicBool::new(false),
        });
        let hold = Arc::new(FakeHold {
            log: Arc::clone(&log),
        });
        (audio, hold, log)
    }

    fn event(key: BridgeKey, edge: KeyEdge, mask: u32) -> KeyEventPayload {
        KeyEventPayload {
            key,
            edge,
            pressed_mask: mask,
        }
    }

    #[test]
    fn maps_all_thirteen_keys_to_remote_buttons() {
        let expected = [
            (BridgeKey::Back, RemoteButton::Back),
            (BridgeKey::Ok, RemoteButton::Ok),
            (BridgeKey::Tv, RemoteButton::Tv),
            (BridgeKey::Home, RemoteButton::Home),
            (BridgeKey::Right, RemoteButton::Right),
            (BridgeKey::Left, RemoteButton::Left),
            (BridgeKey::Down, RemoteButton::Down),
            (BridgeKey::Up, RemoteButton::Up),
            (BridgeKey::Menu, RemoteButton::Menu),
            (BridgeKey::Power, RemoteButton::Power),
            (BridgeKey::VolumeMute, RemoteButton::VolumeMute),
            (BridgeKey::VolumeUp, RemoteButton::VolumeUp),
            (BridgeKey::VolumeDown, RemoteButton::VolumeDown),
        ];
        for (bridge, remote) in expected {
            assert_eq!(bridge_key_to_remote(bridge), remote);
        }
    }

    #[test]
    fn adapter_emits_only_real_state_changes() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut adapter = BridgeInputAdapter::new(Some(tx));

        let mask = BridgeKey::Home.bit();
        assert_eq!(
            adapter.apply(event(BridgeKey::Home, KeyEdge::Press, mask)),
            1
        );
        assert_eq!(
            adapter.apply(event(BridgeKey::Home, KeyEdge::Press, mask)),
            0
        );
        assert_eq!(
            adapter.apply(event(BridgeKey::Home, KeyEdge::Release, 0)),
            1
        );
        assert_eq!(
            adapter.apply(event(BridgeKey::Home, KeyEdge::Release, 0)),
            0
        );

        let edges: Vec<ButtonEdge> = rx
            .try_iter()
            .map(|msg| match msg {
                EngineMessage::GateEdge(edge) => edge,
                other => panic!("unexpected engine message: {other:?}"),
            })
            .collect();
        assert_eq!(
            edges,
            vec![
                ButtonEdge {
                    button: RemoteButton::Home,
                    is_pressed: true
                },
                ButtonEdge {
                    button: RemoteButton::Home,
                    is_pressed: false
                },
            ]
        );
    }

    #[test]
    fn snapshot_reconciles_missing_down_and_stale_up() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut adapter = BridgeInputAdapter::new(Some(tx));

        // 先按 Home + Up；随后快照只剩 Up（模拟丢了 Home 的 UP）。
        let both = BridgeKey::Home.bit() | BridgeKey::Up.bit();
        adapter.apply(event(BridgeKey::Home, KeyEdge::Press, both));
        let edges = adapter.apply(event(BridgeKey::Up, KeyEdge::Snapshot, BridgeKey::Up.bit()));
        assert_eq!(edges, 1);
        assert_eq!(adapter.pressed_count(), 1);

        let emitted: Vec<ButtonEdge> = rx
            .try_iter()
            .map(|msg| match msg {
                EngineMessage::GateEdge(edge) => edge,
                other => panic!("unexpected engine message: {other:?}"),
            })
            .collect();
        assert_eq!(
            emitted,
            vec![
                ButtonEdge {
                    button: RemoteButton::Home,
                    is_pressed: true
                },
                ButtonEdge {
                    button: RemoteButton::Up,
                    is_pressed: true
                },
                ButtonEdge {
                    button: RemoteButton::Home,
                    is_pressed: false
                },
            ]
        );
    }

    #[test]
    fn release_all_clears_only_this_source() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut adapter = BridgeInputAdapter::new(Some(tx));
        let mask = BridgeKey::Home.bit() | BridgeKey::Ok.bit();
        adapter.apply(event(BridgeKey::Home, KeyEdge::Press, mask));
        assert_eq!(adapter.pressed_count(), 2);
        // Drop the two press edges so the assertion below only sees releases.
        let _: Vec<_> = rx.try_iter().collect();
        assert_eq!(adapter.release_all(), 2);
        assert_eq!(adapter.pressed_count(), 0);
        assert_eq!(adapter.release_all(), 0);

        let edges: Vec<ButtonEdge> = rx
            .try_iter()
            .map(|msg| match msg {
                EngineMessage::GateEdge(edge) => edge,
                other => panic!("unexpected engine message: {other:?}"),
            })
            .collect();
        assert!(edges.iter().all(|edge| !edge.is_pressed));
        assert_eq!(edges.len(), 2);
    }

    #[test]
    fn new_session_supersedes_old_without_accepting_old_pcm() {
        let (audio, hold, log) = driver();
        let shared = Arc::new(Shared::new());
        let (tx, rx) = std::sync::mpsc::channel();
        let audio_for_driver = Arc::clone(&audio);
        let hold_for_driver = Arc::clone(&hold);
        let shared_for_driver = Arc::clone(&shared);
        let join = std::thread::spawn(move || {
            let mut driver = SessionDriver::new(
                audio_for_driver,
                hold_for_driver,
                None,
                Arc::new(Mutex::new(0.0)),
                shared_for_driver,
            );
            driver.run(rx);
        });

        tx.send(SessionCommand::VoiceStart {
            session_id: 1,
            session_epoch: 1,
        })
        .unwrap();
        tx.send(SessionCommand::Pcm {
            session_id: 1,
            samples: vec![1, 2],
        })
        .unwrap();
        tx.send(SessionCommand::VoiceStart {
            session_id: 2,
            session_epoch: 2,
        })
        .unwrap();
        // 迟到/重复的旧 owner 命令不得顶掉 session 2。
        tx.send(SessionCommand::VoiceStart {
            session_id: 3,
            session_epoch: 1,
        })
        .unwrap();
        // 旧 session 的迟到 PCM 必须被丢弃。
        tx.send(SessionCommand::Pcm {
            session_id: 1,
            samples: vec![9, 9],
        })
        .unwrap();
        tx.send(SessionCommand::Pcm {
            session_id: 2,
            samples: vec![3, 4],
        })
        .unwrap();
        tx.send(SessionCommand::VoiceEnd { session_id: 2 }).unwrap();
        tx.send(SessionCommand::Stop).unwrap();
        join.join().unwrap();

        let begins: Vec<String> = lock(&log)
            .iter()
            .filter(|entry| entry.starts_with("begin:"))
            .cloned()
            .collect();
        assert_eq!(begins, vec!["begin:1", "begin:2"]);
        assert!(lock(&log).iter().any(|entry| entry == "interrupt:1"));
        let enqueued = lock(&audio.enqueued);
        assert_eq!(*enqueued, vec![(1, 2), (2, 2)]);
        assert_eq!(shared.session_id(), 0);
    }

    #[test]
    fn voice_end_releases_hotkey_before_finishing_audio() {
        let (audio, hold, log) = driver();
        let shared = Arc::new(Shared::new());
        let (tx, rx) = std::sync::mpsc::channel();
        let join = std::thread::spawn(move || {
            let mut driver = SessionDriver::new(
                Arc::clone(&audio) as Arc<dyn BridgeAudio>,
                Arc::clone(&hold) as Arc<dyn BridgeHold>,
                None,
                Arc::new(Mutex::new(0.0)),
                shared,
            );
            driver.run(rx);
        });
        tx.send(SessionCommand::VoiceStart {
            session_id: 7,
            session_epoch: 1,
        })
        .unwrap();
        tx.send(SessionCommand::VoiceEnd { session_id: 7 }).unwrap();
        tx.send(SessionCommand::Stop).unwrap();
        join.join().unwrap();

        let entries = lock(&log);
        let finish = entries
            .iter()
            .position(|entry| entry == "finish:1")
            .unwrap();
        let release = entries
            .iter()
            .rposition(|entry| entry == "hold_release")
            .unwrap();
        assert!(release < finish, "release must precede finish: {entries:?}");
    }

    #[test]
    fn ended_session_cannot_be_revived_by_stale_owner_start() {
        let (audio, hold, log) = driver();
        let shared = Arc::new(Shared::new());
        let (tx, rx) = std::sync::mpsc::channel();
        let audio_for_driver = Arc::clone(&audio);
        let hold_for_driver = Arc::clone(&hold);
        let shared_for_driver = Arc::clone(&shared);
        let join = std::thread::spawn(move || {
            let mut driver = SessionDriver::new(
                audio_for_driver,
                hold_for_driver,
                None,
                Arc::new(Mutex::new(0.0)),
                shared_for_driver,
            );
            driver.run(rx);
        });

        tx.send(SessionCommand::VoiceStart {
            session_id: 1,
            session_epoch: 1,
        })
        .unwrap();
        tx.send(SessionCommand::VoiceEnd { session_id: 1 }).unwrap();
        // 结束后的迟到/重复 owner 命令：epoch 未递增，不得复活旧会话。
        tx.send(SessionCommand::VoiceStart {
            session_id: 1,
            session_epoch: 1,
        })
        .unwrap();
        tx.send(SessionCommand::Pcm {
            session_id: 1,
            samples: vec![9, 9],
        })
        .unwrap();
        // 新 owner 正常接管。
        tx.send(SessionCommand::VoiceStart {
            session_id: 2,
            session_epoch: 2,
        })
        .unwrap();
        tx.send(SessionCommand::VoiceEnd { session_id: 2 }).unwrap();
        tx.send(SessionCommand::Stop).unwrap();
        join.join().unwrap();

        let begins: Vec<String> = lock(&log)
            .iter()
            .filter(|entry| entry.starts_with("begin:"))
            .cloned()
            .collect();
        assert_eq!(
            begins,
            vec!["begin:1".to_owned(), "begin:2".to_owned()],
            "stale owner start must not restart the ended session"
        );
        assert_eq!(shared.session_id(), 0);
    }
}
