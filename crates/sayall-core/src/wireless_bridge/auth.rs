//! SABR v1.1 报文认证。
//!
//! 认证包 = 32 B 固定头 + `payload_length` B payload + 16 B tag。tag 不计入
//! `payload_length`，因此 32 B 头的字段偏移与 v1 完全相同；唯一的线上一字节
//! 差异是 `flags` 的 bit5 [`PacketFlags::AUTH_TAG_PRESENT`]。
//!
//! MAC 输入固定为 `header[0..32] || payload[0..payload_length]`（按线上原样，
//! 不掩码、不归零、不重排）。末尾 16 B tag 本身不参与 MAC：
//!
//! ```text
//! M      = buf[0..32] || buf[32..32+payload_length]
//! tag    = HMAC-SHA256(PSK, M)[0..16]     (RFC 2104 左截断)
//! ```
//!
//! 32 B 头全部进入 MAC，因此 `flags`（SESSION_END / DISCONTINUITY /
//! KEY_STATE_SNAPSHOT / AUTH_TAG_PRESENT）、`packet_type`、`bridge_id`、
//! `session_id`、`sequence`、`payload_length` 都不能被篡改。
//!
//! 本模块是 core 中唯一构造 MAC 输入的地方；Rust 侧用 RustCrypto
//! `hmac::Hmac<Sha256>`，固件侧用 mbedTLS `mbedtls_md_hmac`，两端算法与
//! 截断方式逐字节一致。

use hmac::{Hmac, Mac};
use sha2::Sha256;

use super::protocol::{PacketFlags, HEADER_BYTES, MAX_PAYLOAD_BYTES};

/// 预共享密钥长度（固定 32 B）。
pub const PSK_BYTES: usize = 32;

/// HMAC-SHA256 左截断长度。
pub const AUTH_TAG_BYTES: usize = 16;

/// 固定长度的预共享密钥。
pub type Psk = [u8; PSK_BYTES];

/// 认证失败原因。变体不含动态字符串，避免把密钥材料带进日志/错误链。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("authentication key is not configured")]
    MissingKey,
    #[error("packet is missing the authentication tag")]
    MissingTag,
    #[error("authentication tag verification failed")]
    InvalidTag,
    #[error("malformed authenticated packet")]
    MalformedPacket,
    #[error("authentication key must be exactly 32 bytes")]
    InvalidKeyLength,
}

/// 把 SABR 报文切成 MAC 覆盖范围 `(header, payload)`。
///
/// 只读取 32 B 头里的 `payload_length`（偏移 30..32，u16le）；payload 之后的
/// 任何字节（包括 16 B tag）都不进入 MAC。调用方仍需在解析阶段执行精确长度
/// 判定（见 `Packet::decode`）。
pub fn mac_input(datagram: &[u8]) -> Result<(&[u8], &[u8]), AuthError> {
    if datagram.len() < HEADER_BYTES {
        return Err(AuthError::MalformedPacket);
    }
    let payload_length = u16::from_le_bytes([datagram[30], datagram[31]]) as usize;
    if payload_length > MAX_PAYLOAD_BYTES {
        return Err(AuthError::MalformedPacket);
    }
    let payload_end = HEADER_BYTES + payload_length;
    if datagram.len() < payload_end {
        return Err(AuthError::MalformedPacket);
    }
    Ok((
        &datagram[..HEADER_BYTES],
        &datagram[HEADER_BYTES..payload_end],
    ))
}

/// 构造 HMAC 实例并喂入 MAC 输入。
fn hmac_for(psk: &Psk, header: &[u8], payload: &[u8]) -> Result<Hmac<Sha256>, AuthError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(psk).map_err(|_| AuthError::InvalidKeyLength)?;
    mac.update(header);
    mac.update(payload);
    Ok(mac)
}

/// 计算并返回 16 B tag（不修改报文）。`datagram` 必须是 32 B 头 + payload，
/// 末尾不能带 tag。
pub fn compute_tag(psk: &Psk, datagram: &[u8]) -> Result<[u8; AUTH_TAG_BYTES], AuthError> {
    let (header, payload) = mac_input(datagram)?;
    if datagram.len() != HEADER_BYTES + payload.len() {
        return Err(AuthError::MalformedPacket);
    }
    let digest = hmac_for(psk, header, payload)?.finalize().into_bytes();
    let mut tag = [0u8; AUTH_TAG_BYTES];
    tag.copy_from_slice(&digest[..AUTH_TAG_BYTES]);
    Ok(tag)
}

/// 出站：置位 `AUTH_TAG_PRESENT`，计算 tag 并追加到报文末尾。
///
/// 置位发生在计算 MAC 之前，因此 flags 字节以最终线上形态参与认证。调用方
/// 必须传入**恰好** 32 B 头 + payload 的缓冲；函数不会修改 `payload_length`。
pub fn append_tag(psk: &Psk, datagram: &mut Vec<u8>) -> Result<(), AuthError> {
    let (_, payload) = mac_input(datagram)?;
    if datagram.len() != HEADER_BYTES + payload.len() {
        return Err(AuthError::MalformedPacket);
    }
    datagram[6] |= PacketFlags::AUTH_TAG_PRESENT.bits();
    let tag = compute_tag(psk, datagram)?;
    datagram.extend_from_slice(&tag);
    Ok(())
}

/// 入站：校验一个完整认证包（32 B 头 + payload + 16 B tag）。
///
/// 先要求长度精确等于 `32 + payload_length + 16`，再用
/// [`Mac::verify_truncated_left`] 做常量时间比较——它对 HMAC 输出的左侧
/// `tag.len()` 字节做 subtle 常量时间比较（等价于对 16 B 截断 tag 的
/// `verify_slice`），不会提前返回。
pub fn verify(psk: &Psk, datagram: &[u8]) -> Result<(), AuthError> {
    let (header, payload) = mac_input(datagram)?;
    if header[6] & PacketFlags::AUTH_TAG_PRESENT.bits() == 0 {
        return Err(AuthError::MissingTag);
    }
    let payload_end = HEADER_BYTES + payload.len();
    if datagram.len() != payload_end + AUTH_TAG_BYTES {
        return Err(AuthError::MalformedPacket);
    }
    let tag = &datagram[payload_end..];
    hmac_for(psk, header, payload)?
        .verify_truncated_left(tag)
        .map_err(|_| AuthError::InvalidTag)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 仅测试使用的固定 PSK：0x00..0x1f。不得出现在生产路径。
    const TEST_PSK: Psk = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];

    /// 与 `protocol.rs` 的 AUDIO 黄金向量相同，仅把 flags 置为 0x20。
    const AUTH_AUDIO: [u8; 40] = [
        0x53, 0x41, 0x42, 0x52, 0x01, 0x01, 0x20, 0x01, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02,
        0x01, 0x44, 0x33, 0x22, 0x11, 0x2A, 0x00, 0x00, 0x00, 0xE8, 0x03, 0x00, 0x00, 0x04, 0x00,
        0x08, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x01, 0x00, 0x02, 0x01,
    ];

    /// 独立实现交叉验证值：
    /// `printf <AUTH_AUDIO hex> | xxd -r -p > m.bin`
    /// `openssl dgst -sha256 -mac HMAC -macopt hexkey:<TEST_PSK hex> m.bin`
    /// 输出左 16 B = d66763a59b5a9129a94f603152cd81c6。
    const GOLDEN_TAG: [u8; AUTH_TAG_BYTES] = [
        0xd6, 0x67, 0x63, 0xa5, 0x9b, 0x5a, 0x91, 0x29, 0xa9, 0x4f, 0x60, 0x31, 0x52, 0xcd, 0x81,
        0xc6,
    ];

    fn signed() -> Vec<u8> {
        let mut bytes = AUTH_AUDIO.to_vec();
        append_tag(&TEST_PSK, &mut bytes).expect("append tag");
        bytes
    }

    #[test]
    fn golden_vector_matches_openssl_hmac_sha256_left_truncation() {
        assert_eq!(compute_tag(&TEST_PSK, &AUTH_AUDIO).unwrap(), GOLDEN_TAG);
        let bytes = signed();
        assert_eq!(&bytes[40..], &GOLDEN_TAG);
        assert_eq!(bytes[6] & PacketFlags::AUTH_TAG_PRESENT.bits(), 0x20);
        verify(&TEST_PSK, &bytes).expect("golden tag must verify");
    }

    #[test]
    fn mac_covers_every_header_byte() {
        let original = signed();
        for offset in 0..HEADER_BYTES {
            let mut tampered = original.clone();
            tampered[offset] ^= 0x01;
            let result = verify(&TEST_PSK, &tampered);
            assert!(
                result.is_err(),
                "header byte {offset} must be authenticated, got {result:?}"
            );
            if offset < 30 {
                assert_eq!(result, Err(AuthError::InvalidTag));
            }
        }
    }

    #[test]
    fn mac_covers_payload_first_middle_last_byte() {
        let original = signed();
        assert_eq!(original.len(), 40 + AUTH_TAG_BYTES);
        for offset in [40 - 8, 40 - 4, 40 - 1] {
            let mut tampered = original.clone();
            tampered[offset] ^= 0x80;
            assert_eq!(
                verify(&TEST_PSK, &tampered),
                Err(AuthError::InvalidTag),
                "payload byte {offset} must be authenticated"
            );
        }
    }

    #[test]
    fn truncated_tags_are_constant_time_compared_and_rejected() {
        let bytes = signed();
        let tag = &bytes[40..];
        let mut first = tag.to_vec();
        first[0] ^= 1;
        let mut last = tag.to_vec();
        last[AUTH_TAG_BYTES - 1] ^= 1;
        let all_different = [0xFFu8; AUTH_TAG_BYTES];

        for bad in [first, last, all_different.to_vec()] {
            let mut packet = bytes.clone();
            packet[40..].copy_from_slice(&bad);
            assert_eq!(verify(&TEST_PSK, &packet), Err(AuthError::InvalidTag));
        }
    }

    #[test]
    fn rejects_missing_or_malformed_tag() {
        let mut untagged = AUTH_AUDIO;
        untagged[6] &= !PacketFlags::AUTH_TAG_PRESENT.bits();
        assert_eq!(verify(&TEST_PSK, &untagged), Err(AuthError::MissingTag));

        assert_eq!(
            verify(&TEST_PSK, &AUTH_AUDIO),
            Err(AuthError::MalformedPacket)
        );

        let mut short = signed();
        short.pop();
        assert_eq!(verify(&TEST_PSK, &short), Err(AuthError::MalformedPacket));

        let mut long = signed();
        long.push(0);
        assert_eq!(verify(&TEST_PSK, &long), Err(AuthError::MalformedPacket));
    }

    #[test]
    fn tag_append_does_not_change_payload_length_or_payload() {
        let mut bytes = AUTH_AUDIO.to_vec();
        append_tag(&TEST_PSK, &mut bytes).unwrap();
        assert_eq!(&bytes[..40], &AUTH_AUDIO);
        assert_eq!(u16::from_le_bytes([bytes[30], bytes[31]]), 8);
        assert_eq!(bytes[32..40], AUTH_AUDIO[32..40]);
    }
}
