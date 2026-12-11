//! Windows DPAPI-protected session storage.
//!
//! The session token is encrypted with CryptProtectData, which ties the cipher
//! text to the current Windows user. The file is not useful on another account
//! or computer, even if it is copied.

use std::ffi::c_void;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};

#[repr(C)]
struct DataBlob {
    size: u32,
    data: *mut u8,
}

#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        data_in: *const DataBlob,
        description: *const u16,
        entropy: *const DataBlob,
        reserved: *mut c_void,
        prompt: *mut c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
    fn CryptUnprotectData(
        data_in: *const DataBlob,
        description: *mut *mut u16,
        entropy: *const DataBlob,
        reserved: *mut c_void,
        prompt: *mut c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

fn protect(data: &[u8]) -> Result<Vec<u8>> {
    unsafe {
        let input = DataBlob {
            size: data.len() as u32,
            data: data.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            size: 0,
            data: std::ptr::null_mut(),
        };
        let ok = CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        );
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("CryptProtectData failed");
        }
        let bytes = std::slice::from_raw_parts(output.data, output.size as usize).to_vec();
        LocalFree(output.data as *mut c_void);
        Ok(bytes)
    }
}

fn unprotect(data: &[u8]) -> Result<Vec<u8>> {
    unsafe {
        let input = DataBlob {
            size: data.len() as u32,
            data: data.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            size: 0,
            data: std::ptr::null_mut(),
        };
        let ok = CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        );
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("CryptUnprotectData failed");
        }
        let bytes = std::slice::from_raw_parts(output.data, output.size as usize).to_vec();
        LocalFree(output.data as *mut c_void);
        Ok(bytes)
    }
}

pub fn session_path() -> Result<PathBuf> {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .context("APPDATA is not set")?;
    let dir = base.join("Skeptical");
    std::fs::create_dir_all(&dir)?;
    Ok(dir.join("session.bin"))
}

pub fn save(payload: &[u8]) -> Result<()> {
    let encrypted = protect(payload)?;
    let path = session_path()?;
    let temp = path.with_extension("tmp");
    std::fs::write(&temp, &encrypted).context("write session file")?;
    std::fs::rename(&temp, &path).context("replace session file")?;
    Ok(())
}

pub fn load() -> Result<Option<Vec<u8>>> {
    let path = session_path()?;
    if !path.exists() {
        return Ok(None);
    }
    let data = std::fs::read(&path).context("read session file")?;
    if data.len() < 32 {
        bail!("The stored session is corrupt");
    }
    Ok(Some(unprotect(&data)?))
}

pub fn clear() {
    if let Ok(path) = session_path() {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_round_trip_and_ciphertext_is_not_plaintext() {
        let secret = b"session-token-abcdefghijklmnopqrstuvwxyz";
        let encrypted = protect(secret).expect("protect");
        assert_ne!(&encrypted[..], &secret[..]);
        let decrypted = unprotect(&encrypted).expect("unprotect");
        assert_eq!(&decrypted[..], &secret[..]);
    }
}
