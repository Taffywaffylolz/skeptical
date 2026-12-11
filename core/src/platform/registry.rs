//! Typed registry access with 64-bit view and exact type preservation.

use anyhow::{anyhow, Context, Result};
use winreg::enums::{
    KEY_READ, KEY_WOW64_64KEY, KEY_WRITE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ,
    REG_QWORD, REG_SZ,
};
use winreg::{RegKey, RegValue as WinRegValue};

use crate::model::RegValue;

pub use crate::model::Hive;

fn predef(hive: Hive) -> RegKey {
    match hive {
        Hive::LocalMachine => RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE),
        Hive::CurrentUser => RegKey::predef(winreg::enums::HKEY_CURRENT_USER),
        Hive::ClassesRoot => RegKey::predef(winreg::enums::HKEY_CLASSES_ROOT),
        Hive::Users => RegKey::predef(winreg::enums::HKEY_USERS),
    }
}

fn decode(value: &WinRegValue) -> Result<RegValue> {
    match value.vtype.clone() {
        REG_SZ | REG_EXPAND_SZ => {
            let text = String::from_utf16_lossy(
                &value
                    .bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|c| *c != 0)
                    .collect::<Vec<_>>(),
            );
            if value.vtype == REG_EXPAND_SZ {
                Ok(RegValue::ExpandString(text))
            } else {
                Ok(RegValue::String(text))
            }
        }
        REG_MULTI_SZ => {
            let units: Vec<u16> = value
                .bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let mut strings = Vec::new();
            let mut current = Vec::new();
            for unit in units {
                if unit == 0 {
                    if current.is_empty() {
                        break;
                    }
                    strings.push(String::from_utf16_lossy(&current));
                    current.clear();
                } else {
                    current.push(unit);
                }
            }
            Ok(RegValue::MultiString(strings))
        }
        REG_DWORD => {
            let bytes: [u8; 4] = value
                .bytes
                .get(0..4)
                .ok_or_else(|| anyhow!("truncated DWORD"))?
                .try_into()?;
            Ok(RegValue::Dword(u32::from_le_bytes(bytes)))
        }
        REG_QWORD => {
            let bytes: [u8; 8] = value
                .bytes
                .get(0..8)
                .ok_or_else(|| anyhow!("truncated QWORD"))?
                .try_into()?;
            Ok(RegValue::Qword(u64::from_le_bytes(bytes)))
        }
        REG_BINARY => Ok(RegValue::Binary(value.bytes.to_vec())),
        other => Err(anyhow!("unsupported registry type {other:?}")),
    }
}

fn encode(value: &RegValue) -> WinRegValue {
    let (vtype, bytes) = match value {
        RegValue::Dword(v) => (REG_DWORD, v.to_le_bytes().to_vec()),
        RegValue::Qword(v) => (REG_QWORD, v.to_le_bytes().to_vec()),
        RegValue::String(s) => (REG_SZ, wide(s)),
        RegValue::ExpandString(s) => (REG_EXPAND_SZ, wide(s)),
        RegValue::MultiString(list) => {
            let mut bytes = Vec::new();
            for item in list {
                bytes.extend(wide(item));
            }
            bytes.extend_from_slice(&[0, 0]);
            (REG_MULTI_SZ, bytes)
        }
        RegValue::Binary(b) => (REG_BINARY, b.clone()),
    };
    WinRegValue {
        bytes: bytes.into(),
        vtype,
    }
}

fn wide(text: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    bytes.extend_from_slice(&[0, 0]);
    bytes
}

/// Read a value, returning `None` when the value or the key does not exist.
pub fn read(hive: Hive, path: &str, name: &str) -> Result<Option<RegValue>> {
    let root = predef(hive);
    let key = match root.open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("open {}\\{path}", hive.short())),
    };
    match key.get_raw_value(name) {
        Ok(value) => Ok(Some(decode(&value)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {path}\\{name}")),
    }
}

pub fn read_dword(hive: Hive, path: &str, name: &str) -> Result<Option<u32>> {
    Ok(match read(hive, path, name)? {
        Some(RegValue::Dword(v)) => Some(v),
        _ => None,
    })
}

pub fn read_string(hive: Hive, path: &str, name: &str) -> Result<Option<String>> {
    Ok(match read(hive, path, name)? {
        Some(RegValue::String(v)) | Some(RegValue::ExpandString(v)) => Some(v),
        _ => None,
    })
}

/// Write a value, creating the key when needed. The registry handles the write
/// atomically and preserves the exact value type.
pub fn write(hive: Hive, path: &str, name: &str, value: &RegValue) -> Result<()> {
    let root = predef(hive);
    let (key, _) = root
        .create_subkey_with_flags(path, KEY_WRITE | KEY_WOW64_64KEY)
        .with_context(|| format!("create {}\\{path}", hive.short()))?;
    key.set_raw_value(name, &encode(value))
        .with_context(|| format!("write {path}\\{name}"))?;
    Ok(())
}

pub fn delete_value(hive: Hive, path: &str, name: &str) -> Result<()> {
    let root = predef(hive);
    let key = root
        .open_subkey_with_flags(path, KEY_WRITE | KEY_WOW64_64KEY)
        .or_else(|_| root.open_subkey_with_flags(path, KEY_WRITE))
        .with_context(|| format!("open {}\\{path}", hive.short()))?;
    match key.delete_value(name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Values present under a key. Missing keys yield an empty list.
pub fn values(hive: Hive, path: &str) -> Result<Vec<(String, RegValue)>> {
    let root = predef(hive);
    let key = match root.open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut out = Vec::new();
    for item in key.enum_values() {
        let Ok((name, raw)) = item else { continue };
        if name.is_empty() {
            continue;
        }
        if let Ok(decoded) = decode(&raw) {
            out.push((name, decoded));
        }
    }
    Ok(out)
}

/// Immediate subkey names under a key.
pub fn subkeys(hive: Hive, path: &str) -> Result<Vec<String>> {
    let root = predef(hive);
    let key = match root.open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut out = Vec::new();
    for item in key.enum_keys() {
        if let Ok(name) = item {
            out.push(name);
        }
    }
    Ok(out)
}

pub fn key_exists(hive: Hive, path: &str) -> bool {
    predef(hive)
        .open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY)
        .is_ok()
}

/// Create a key and no values.
pub fn create_key(hive: Hive, path: &str) -> Result<()> {
    predef(hive)
        .create_subkey_with_flags(path, KEY_WRITE | KEY_WOW64_64KEY)
        .map(|_| ())
        .with_context(|| format!("create {}\\{path}", hive.short()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_read_a_stable_windows_value() {
        let value = read_string(
            Hive::LocalMachine,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "CurrentBuildNumber",
        )
        .expect("read build number");
        assert!(value.is_some_and(|v| !v.is_empty()));
    }

    #[test]
    fn missing_values_are_none_not_errors() {
        let value = read_dword(
            Hive::CurrentUser,
            r"Software\Skeptical\DefinitelyMissing",
            "Nope",
        )
        .expect("missing reads are fine");
        assert!(value.is_none());
    }
}
