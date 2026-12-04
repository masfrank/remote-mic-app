//! SABR v1 `KEY_EVENT` 的平台无关按键表。
//!
//! 键位顺序必须与 Windows 平台层 `RemoteButton` 一致（方案 §5.4）：
//! 0 Back、1 Ok、2 Tv、3 Home、4 Right、5 Left、6 Down、7 Up、8 Menu、
//! 9 Power、10 VolumeMute、11 VolumeUp、12 VolumeDown。
//!
//! 语音键不在此表：它由 `SESSION_LEASE` / `SESSION_RELEASE` 表示，
//! `KEY_EVENT` 不重复发送语音键。

/// 13 个可由 Bridge 转发的语义按键。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum BridgeKey {
    Back = 0,
    Ok = 1,
    Tv = 2,
    Home = 3,
    Right = 4,
    Left = 5,
    Down = 6,
    Up = 7,
    Menu = 8,
    Power = 9,
    VolumeMute = 10,
    VolumeUp = 11,
    VolumeDown = 12,
}

/// `BridgeKey` 的数量；`pressed_mask` 只使用低 13 位。
pub const BRIDGE_KEY_COUNT: usize = 13;

/// `pressed_mask` 的合法位集合（bit0..bit12）。
pub const BRIDGE_KEY_MASK: u32 = (1 << BRIDGE_KEY_COUNT) - 1;

impl BridgeKey {
    /// 与 `RemoteButton` 顺序一致的稳定表。
    pub const ALL: [BridgeKey; BRIDGE_KEY_COUNT] = [
        BridgeKey::Back,
        BridgeKey::Ok,
        BridgeKey::Tv,
        BridgeKey::Home,
        BridgeKey::Right,
        BridgeKey::Left,
        BridgeKey::Down,
        BridgeKey::Up,
        BridgeKey::Menu,
        BridgeKey::Power,
        BridgeKey::VolumeMute,
        BridgeKey::VolumeUp,
        BridgeKey::VolumeDown,
    ];

    /// 线上 `key_code`。
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// `pressed_mask` 中对应的位。
    pub const fn bit(self) -> u32 {
        1u32 << (self as u32)
    }

    /// 从线上 `key_code` 还原；`13..=255` 一律拒绝。
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(BridgeKey::Back),
            1 => Some(BridgeKey::Ok),
            2 => Some(BridgeKey::Tv),
            3 => Some(BridgeKey::Home),
            4 => Some(BridgeKey::Right),
            5 => Some(BridgeKey::Left),
            6 => Some(BridgeKey::Down),
            7 => Some(BridgeKey::Up),
            8 => Some(BridgeKey::Menu),
            9 => Some(BridgeKey::Power),
            10 => Some(BridgeKey::VolumeMute),
            11 => Some(BridgeKey::VolumeUp),
            12 => Some(BridgeKey::VolumeDown),
            _ => None,
        }
    }

    /// 从单个掩码位还原；未定义位或多位返回 `None`。
    pub const fn from_bit(bit: u32) -> Option<Self> {
        if bit.count_ones() != 1 {
            return None;
        }
        match bit.trailing_zeros() {
            code if code < BRIDGE_KEY_COUNT as u32 => Self::from_code(code as u8),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_match_the_frozen_remote_button_order() {
        let expected = [
            (BridgeKey::Back, 0),
            (BridgeKey::Ok, 1),
            (BridgeKey::Tv, 2),
            (BridgeKey::Home, 3),
            (BridgeKey::Right, 4),
            (BridgeKey::Left, 5),
            (BridgeKey::Down, 6),
            (BridgeKey::Up, 7),
            (BridgeKey::Menu, 8),
            (BridgeKey::Power, 9),
            (BridgeKey::VolumeMute, 10),
            (BridgeKey::VolumeUp, 11),
            (BridgeKey::VolumeDown, 12),
        ];
        assert_eq!(BridgeKey::ALL.len(), BRIDGE_KEY_COUNT);
        for (key, code) in expected {
            assert_eq!(key.code(), code);
            assert_eq!(BridgeKey::from_code(code), Some(key));
            assert_eq!(key.bit(), 1u32 << code);
            assert_eq!(BridgeKey::from_bit(1u32 << code), Some(key));
        }
    }

    #[test]
    fn rejects_out_of_range_codes_and_ambiguous_bits() {
        assert_eq!(BridgeKey::from_code(13), None);
        assert_eq!(BridgeKey::from_code(u8::MAX), None);
        assert_eq!(BridgeKey::from_bit(0), None);
        assert_eq!(BridgeKey::from_bit(1 << 13), None);
        assert_eq!(BridgeKey::from_bit((1 << 3) | (1 << 4)), None);
    }

    #[test]
    fn mask_covers_exactly_the_thirteen_keys() {
        let mut mask = 0;
        for key in BridgeKey::ALL {
            mask |= key.bit();
        }
        assert_eq!(mask, BRIDGE_KEY_MASK);
        assert_eq!(BRIDGE_KEY_MASK.count_ones(), 13);
    }
}
