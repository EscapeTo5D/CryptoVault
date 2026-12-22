//! Current-user DPAPI for the small local attempts record.
use std::{io, ptr, slice};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    },
};
use zeroize::Zeroize;

const MAX_PLAIN: usize = 4096;
const MAX_SEALED: usize = 16 * 1024;
const INVALID_SIZE: &str = "本地计数设置大小无效";

pub(super) fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    dpapi(plain, true)
}

pub(super) fn unprotect(sealed: &[u8]) -> Result<Vec<u8>, String> {
    dpapi(sealed, false)
}

struct Output(CRYPT_INTEGER_BLOB);

impl Drop for Output {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            // SAFETY: DPAPI owns the allocation until it transfers it to us on success.
            // Wipe even rejected output, then release it with the matching allocator.
            unsafe {
                slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize).zeroize();
                LocalFree(self.0.pbData.cast());
            }
        }
    }
}

fn dpapi(bytes: &[u8], sealing: bool) -> Result<Vec<u8>, String> {
    let (max_input, max_output) = if sealing {
        (MAX_PLAIN, MAX_SEALED)
    } else {
        (MAX_SEALED, MAX_PLAIN)
    };
    if bytes.is_empty() || bytes.len() > max_input {
        return Err(INVALID_SIZE.into());
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: both APIs only read input during the call. No UI, machine scope,
    // or extra description allocation is requested.
    let ok = unsafe {
        if sealing {
            CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 {
        return Err(format!(
            "本地计数设置处理失败（{}）",
            io::Error::last_os_error()
        ));
    }
    let output = Output(output);
    let len = output.0.cbData as usize;
    if output.0.pbData.is_null() || len == 0 || len > max_output {
        return Err(INVALID_SIZE.into());
    }
    // SAFETY: the successful call returned len readable bytes owned by output.
    Ok(unsafe { slice::from_raw_parts(output.0.pbData, len) }.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_user_round_trip() {
        for plain in [vec![0], vec![0x56; MAX_PLAIN]] {
            let sealed = protect(&plain).unwrap();
            assert_ne!(sealed, plain);
            assert_eq!(unprotect(&sealed).unwrap(), plain);
        }
    }

    #[test]
    fn rejects_out_of_bounds_or_invalid_records() {
        assert!(protect(&[]).is_err());
        assert!(protect(&vec![0; MAX_PLAIN + 1]).is_err());
        assert!(unprotect(&[]).is_err());
        assert!(unprotect(&vec![0; MAX_SEALED + 1]).is_err());
        assert!(unprotect(b"not a DPAPI record").is_err());
    }
}
