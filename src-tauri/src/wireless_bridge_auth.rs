//! SABR v1.1 认证配置文件的读写。
//!
//! 密钥独立存放在 `<app_config_dir>/wireless-bridge-auth.json`，**不写进
//! settings.json**（设置会被导出/portable library/导入合并，密钥不能随设置
//! 流转）。文件内容最小化：
//!
//! ```json
//! { "formatVersion": 1, "pskHex": "<64 hex>", "allowUnauthenticatedV1": false }
//! ```
//!
//! 约束：
//! * PSK 固定 32 B（64 个小写/大写十六进制字符）；
//! * 文件缺失 = 未配置（桥接通道 fail closed，不是开发模式）；
//! * JSON 损坏 / 版本不符 / 长度不符 = 明确错误，绝不静默降级；
//! * 本模块的公开状态类型永不包含密钥；错误信息也不包含文件内容。

use serde::{Deserialize, Serialize};
use std::path::Path;

/// 认证配置文件名；与 settings.json 同目录。
pub const FILE_NAME: &str = "wireless-bridge-auth.json";

/// 当前文件格式版本。
pub const FORMAT_VERSION: u32 = 1;

/// 32 B PSK 的十六进制字符数。
const PSK_HEX_CHARS: usize = 64;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthFile {
    format_version: u32,
    psk_hex: String,
    allow_unauthenticated_v1: bool,
}

/// 启动时载入结果。`Err` 必须让 bridge fail closed，不能当作无认证模式。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BridgeAuthLoad {
    Configured {
        psk: [u8; 32],
        allow_unauthenticated: bool,
    },
    Unconfigured {
        allow_unauthenticated: bool,
    },
}

/// 手写 Debug：即使被误打进日志，也只显示 `<redacted>`，不输出密钥。
impl std::fmt::Debug for BridgeAuthLoad {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BridgeAuthLoad::Configured {
                allow_unauthenticated,
                ..
            } => formatter
                .debug_struct("Configured")
                .field("psk", &"<redacted>")
                .field("allow_unauthenticated", allow_unauthenticated)
                .finish(),
            BridgeAuthLoad::Unconfigured {
                allow_unauthenticated,
            } => formatter
                .debug_struct("Unconfigured")
                .field("allow_unauthenticated", allow_unauthenticated)
                .finish(),
        }
    }
}

/// 面向 UI 的状态；永远不包含密钥。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WirelessBridgeAuthStatus {
    pub configured: bool,
    pub allow_unauthenticated: bool,
    /// 文件损坏/长度不符时的可读原因（不含密钥或文件内容）。
    pub error: Option<String>,
}

/// 解析 64 个十六进制字符为 32 B。错误信息只说明格式，不回显输入。
pub fn parse_psk_hex(input: &str) -> Result<[u8; 32], String> {
    let trimmed = input.trim();
    if trimmed.len() != PSK_HEX_CHARS {
        return Err(format!(
            "配对密钥必须是 {PSK_HEX_CHARS} 个十六进制字符（32 字节）"
        ));
    }
    let mut out = [0u8; 32];
    for (index, pair) in trimmed.as_bytes().chunks_exact(2).enumerate() {
        let high = hex_value(pair[0]).ok_or_else(|| "配对密钥包含非十六进制字符".to_owned())?;
        let low = hex_value(pair[1]).ok_or_else(|| "配对密钥包含非十六进制字符".to_owned())?;
        out[index] = (high << 4) | low;
    }
    Ok(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_file(contents: &str) -> Result<BridgeAuthLoad, String> {
    let file: AuthFile =
        serde_json::from_str(contents).map_err(|_| "认证配置文件格式损坏，无法解析".to_owned())?;
    if file.format_version != FORMAT_VERSION {
        return Err(format!(
            "认证配置文件版本不受支持：{}（需要 {FORMAT_VERSION}）",
            file.format_version
        ));
    }
    if file.psk_hex.trim().is_empty() {
        return Ok(BridgeAuthLoad::Unconfigured {
            allow_unauthenticated: file.allow_unauthenticated_v1,
        });
    }
    let psk = parse_psk_hex(&file.psk_hex)?;
    Ok(BridgeAuthLoad::Configured {
        psk,
        allow_unauthenticated: file.allow_unauthenticated_v1,
    })
}

/// 读取配置文件。文件缺失返回未配置；损坏/长度不符返回 `Err`。
pub fn load(path: &Path) -> Result<BridgeAuthLoad, String> {
    match std::fs::read_to_string(path) {
        Ok(contents) => parse_file(&contents),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(BridgeAuthLoad::Unconfigured {
                allow_unauthenticated: false,
            })
        }
        Err(_) => Err("认证配置文件无法读取".to_owned()),
    }
}

/// 读取状态供 UI 展示（不含密钥）。
pub fn status(path: &Path) -> WirelessBridgeAuthStatus {
    match load(path) {
        Ok(BridgeAuthLoad::Configured {
            allow_unauthenticated,
            ..
        }) => WirelessBridgeAuthStatus {
            configured: true,
            allow_unauthenticated,
            error: None,
        },
        Ok(BridgeAuthLoad::Unconfigured {
            allow_unauthenticated,
        }) => WirelessBridgeAuthStatus {
            configured: false,
            allow_unauthenticated,
            error: None,
        },
        Err(error) => WirelessBridgeAuthStatus {
            configured: false,
            allow_unauthenticated: false,
            error: Some(error),
        },
    }
}

/// 写入密钥（调用方必须已校验 64 hex；这里再校验一次）。
pub fn save(path: &Path, psk_hex: &str, allow_unauthenticated: bool) -> Result<(), String> {
    let psk = parse_psk_hex(psk_hex)?;
    let file = AuthFile {
        format_version: FORMAT_VERSION,
        psk_hex: psk
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        allow_unauthenticated_v1: allow_unauthenticated,
    };
    let contents =
        serde_json::to_string_pretty(&file).map_err(|_| "认证配置序列化失败".to_owned())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|_| "认证配置目录创建失败".to_owned())?;
    }
    std::fs::write(path, contents).map_err(|_| "认证配置写入失败".to_owned())
}

/// 清除密钥：先零覆盖再删除文件，避免明文残留。
pub fn clear(path: &Path) -> Result<(), String> {
    match std::fs::metadata(path) {
        Ok(metadata) => {
            if metadata.len() > 0 {
                let zeros = vec![0u8; metadata.len() as usize];
                let _ = std::fs::write(path, zeros);
            }
            std::fs::remove_file(path).map_err(|_| "认证配置删除失败".to_owned())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("认证配置无法访问".to_owned()),
    }
}

/// 桥接宿主 ID 文件名；与 settings.json 同目录，**不写入 settings.json**。
///
/// 2026-12-26 CI 教训：启动时把生成的宿主 ID 写进 settings.json，会让
/// `test-windows-install-lifecycle-matrix.ps1` 的"启动应用不改设置文件"断言失败
/// （静默降级检查里 settings 哈希变化）。宿主 ID 与认证配置同属安装级持久化，
/// 用独立文件承载。
pub const HOST_ID_FILE_NAME: &str = "wireless-bridge-host-id.json";

/// 读取宿主 ID；文件缺失或损坏时用 `generate` 生成并落盘。
///
/// 落盘失败返回 `Err`，调用方可用生成的 ID 继续运行（身份本次有效，下次再试）。
pub fn load_or_create_host_id(path: &Path, generate: impl FnOnce() -> u64) -> Result<u64, String> {
    if let Ok(text) = std::fs::read_to_string(path) {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(id) = value.get("hostId").and_then(|value| value.as_u64()) {
                if id != 0 {
                    return Ok(id);
                }
            }
        }
    }
    let id = generate().max(1);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| format!("创建配置目录失败：{error}"))?;
    }
    let body = serde_json::json!({ "formatVersion": 1, "hostId": id }).to_string();
    std::fs::write(path, body).map_err(|error| format!("写入桥接宿主 ID 失败：{error}"))?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "sayall-bridge-auth-test-{}-{name}.json",
            std::process::id()
        ))
    }

    #[test]
    fn parses_32_byte_hex_and_rejects_wrong_lengths() {
        let psk = parse_psk_hex(TEST_HEX).unwrap();
        assert_eq!(psk[0], 0x00);
        assert_eq!(psk[31], 0x1f);
        assert!(parse_psk_hex("00").is_err());
        assert!(parse_psk_hex(&"g".repeat(64)).is_err());
        assert!(!parse_psk_hex("zz").unwrap_err().contains(TEST_HEX));
    }

    #[test]
    fn missing_file_is_unconfigured_not_development_mode() {
        let path = temp_path("missing");
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            load(&path).unwrap(),
            BridgeAuthLoad::Unconfigured {
                allow_unauthenticated: false
            }
        );
        let status = status(&path);
        assert!(!status.configured);
        assert!(!status.allow_unauthenticated);
        assert!(status.error.is_none());
    }

    #[test]
    fn round_trips_and_clears_without_exposing_the_key() {
        let path = temp_path("roundtrip");
        let _ = std::fs::remove_file(&path);
        save(&path, TEST_HEX, false).unwrap();
        assert_eq!(
            load(&path).unwrap(),
            BridgeAuthLoad::Configured {
                psk: parse_psk_hex(TEST_HEX).unwrap(),
                allow_unauthenticated: false,
            }
        );
        let status = status(&path);
        assert!(status.configured);
        let rendered = serde_json::to_string(&status).unwrap();
        assert!(!rendered.contains("00010203"));

        clear(&path).unwrap();
        assert!(!path.exists());
        assert_eq!(
            load(&path).unwrap(),
            BridgeAuthLoad::Unconfigured {
                allow_unauthenticated: false
            }
        );
    }

    #[test]
    fn debug_never_prints_the_key() {
        let loaded = BridgeAuthLoad::Configured {
            psk: [0xAB; 32],
            allow_unauthenticated: false,
        };
        let rendered = format!("{loaded:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("171"), "key bytes must not be rendered");
    }

    #[test]
    fn corrupt_or_short_key_is_an_explicit_error() {
        let path = temp_path("corrupt");
        std::fs::write(&path, "{not json").unwrap();
        assert!(load(&path).is_err());
        let status = status(&path);
        assert!(!status.configured);
        assert!(status.error.is_some());

        let short = temp_path("short");
        std::fs::write(
            &short,
            r#"{"formatVersion":1,"pskHex":"00112233","allowUnauthenticatedV1":false}"#,
        )
        .unwrap();
        assert!(load(&short).is_err());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&short);
    }

    #[test]
    fn host_id_is_stable_across_reads_and_regenerates_when_missing() {
        let path = temp_path("host-id");
        let _ = std::fs::remove_file(&path);
        assert_eq!(load_or_create_host_id(&path, || 42).unwrap(), 42);
        // 已落盘时必须复用，即使生成器给别的值。
        assert_eq!(load_or_create_host_id(&path, || 99).unwrap(), 42);
        // 损坏文件重新生成。
        std::fs::write(&path, "{broken").unwrap();
        assert_eq!(load_or_create_host_id(&path, || 77).unwrap(), 77);
        let _ = std::fs::remove_file(&path);
    }
}
