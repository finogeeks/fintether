//! Owner-and-SYSTEM file checks. A file passes when its owner is the current
//! user and every access that grants something is for that user, Local
//! System, or Owner Rights. Anything else, including Administrators and
//! Everyone, is refused. The DACL must be protected so a parent directory
//! cannot add entries later.

use std::io::{self, Read, Write};
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::Path;

use anyhow::Result;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, HANDLE,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, EqualSid, GetAce, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    WinCreatorOwnerRightsSid, WinLocalSystemSid, ACCESS_ALLOWED_ACE, ACE_HEADER,
    DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, PSID,
    SECURITY_MAX_SID_SIZE, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const ACCESS_ALLOWED: u8 = 0;
const ACCESS_DENIED: u8 = 1;

/// The file grants access to someone other than its owner, or it is not a
/// regular file owned by the current user.
#[derive(Debug)]
pub struct NotPrivate(pub &'static str);

impl std::fmt::Display for NotPrivate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "file grants access to someone other than its owner ({})",
            self.0
        )
    }
}

impl std::error::Error for NotPrivate {}

/// Refuses a file or directory whose DACL is not limited to its owner and
/// Local System. Follows a final path component that is a reparse point, the
/// same way the Unix mode check follows a symlink and then looks at the target.
pub fn ensure_private_file(path: &Path) -> Result<()> {
    let name = wide(path);
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if status != 0 || sd.is_null() {
        return Err(io::Error::from_raw_os_error(status as i32).into());
    }
    let held = Sd(sd);
    let user = current_user_sid()?;
    check_descriptor(held.0, owner, user_sid(&user))
}

/// Writes `bytes`, then restricts the file to its owner and Local System.
/// A file this call created is removed when the restriction cannot be set.
pub fn write_private_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let created = std::fs::symlink_metadata(path).is_err();
    let write = (|| -> io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    write?;
    if let Err(err) = crate::apply_private_dacl(path).and_then(|_| ensure_private_file(path)) {
        if created {
            let _ = std::fs::remove_file(path);
        }
        return Err(err);
    }
    Ok(())
}

/// Reads at most `max` bytes without following a reparse point.
pub fn read_private_bytes(path: &Path, max: usize) -> Result<Vec<u8>> {
    let handle = open_existing(path, FILE_GENERIC_READ, FILE_FLAG_OPEN_REPARSE_POINT)?;
    let handle = Owned(handle);
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(NotPrivate("reparse").into());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(NotPrivate("directory").into());
    }
    check_handle(handle.0)?;
    let raw = handle.0;
    std::mem::forget(handle);
    let mut file = unsafe { std::fs::File::from_raw_handle(raw as RawHandle) };
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(max as u64)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Flushes a directory so a newly linked name survives a crash.
///
/// The file bytes are already flushed by the writer. `FlushFileBuffers` wants
/// a writable handle, and a directory often answers `ERROR_INVALID_FUNCTION`
/// or `ERROR_ACCESS_DENIED`. Either of those still leaves the link in place.
pub fn sync_directory(path: &Path) -> Result<()> {
    let handle = open_existing(
        path,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        FILE_FLAG_BACKUP_SEMANTICS,
    )
    .or_else(|_| open_existing(path, FILE_LIST_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS))?;
    let ok = unsafe { FlushFileBuffers(handle) };
    let err = io::Error::last_os_error();
    unsafe {
        CloseHandle(handle);
    }
    if ok != 0 {
        return Ok(());
    }
    match err.raw_os_error() {
        Some(code)
            if code == ERROR_INVALID_FUNCTION as i32 || code == ERROR_ACCESS_DENIED as i32 =>
        {
            Ok(())
        }
        _ => Err(err.into()),
    }
}

struct Sd(windows_sys::Win32::Security::PSECURITY_DESCRIPTOR);
impl Drop for Sd {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as _);
            }
        }
    }
}

struct Owned(HANDLE);
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn check_handle(handle: HANDLE) -> Result<()> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if status != 0 || sd.is_null() {
        return Err(io::Error::from_raw_os_error(status as i32).into());
    }
    let held = Sd(sd);
    let user = current_user_sid()?;
    check_descriptor(held.0, owner, user_sid(&user))
}

fn check_descriptor(
    sd: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
    owner: PSID,
    user: PSID,
) -> Result<()> {
    if owner.is_null() || unsafe { EqualSid(owner, user) } == 0 {
        return Err(NotPrivate("owner").into());
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    if control & SE_DACL_PROTECTED == 0 {
        return Err(NotPrivate("unprotected").into());
    }
    let mut present = 0;
    let mut dacl = std::ptr::null_mut();
    let mut defaulted = 0;
    if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    // A missing DACL grants everyone. An empty one grants nobody.
    if present == 0 || dacl.is_null() {
        return Err(NotPrivate("missing dacl").into());
    }
    let system = well_known(WinLocalSystemSid)?;
    let owner_rights = well_known(WinCreatorOwnerRightsSid)?;
    let count = unsafe { (*dacl).AceCount };
    for index in 0..count {
        let mut ace = std::ptr::null_mut();
        if unsafe { GetAce(dacl, index as u32, &mut ace) } == 0 || ace.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let header = unsafe { &*(ace as *const ACE_HEADER) };
        if header.AceFlags as u32 & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        if header.AceType == ACCESS_DENIED {
            continue;
        }
        if header.AceType != ACCESS_ALLOWED {
            return Err(NotPrivate("ace").into());
        }
        let sid =
            unsafe { std::ptr::addr_of!((*(ace as *const ACCESS_ALLOWED_ACE)).SidStart) as PSID };
        let allowed = unsafe {
            EqualSid(sid, user) != 0
                || EqualSid(sid, system.as_ptr() as PSID) != 0
                || EqualSid(sid, owner_rights.as_ptr() as PSID) != 0
        };
        if !allowed {
            return Err(NotPrivate("ace").into());
        }
    }
    Ok(())
}

fn well_known(kind: i32) -> io::Result<[u8; SECURITY_MAX_SID_SIZE as usize]> {
    let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut len = SECURITY_MAX_SID_SIZE;
    let ok = unsafe {
        CreateWellKnownSid(
            kind,
            std::ptr::null_mut(),
            sid.as_mut_ptr() as PSID,
            &mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sid)
}

fn current_user_sid() -> io::Result<Vec<u8>> {
    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = Owned(token);
    let mut needed = 0u32;
    let _ = unsafe {
        windows_sys::Win32::Security::GetTokenInformation(
            token.0,
            windows_sys::Win32::Security::TokenUser,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        windows_sys::Win32::Security::GetTokenInformation(
            token.0,
            windows_sys::Win32::Security::TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

fn user_sid(buf: &[u8]) -> PSID {
    unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid }
}

fn open_existing(path: &Path, access: u32, flags: u32) -> io::Result<HANDLE> {
    let name = wide(path);
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_write_is_accepted_and_a_default_file_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let loose = dir.path().join("loose.txt");
        std::fs::write(&loose, b"x").unwrap();
        let err = ensure_private_file(&loose).unwrap_err();
        assert!(
            err.downcast_ref::<NotPrivate>().is_some(),
            "a file created with the default DACL must be refused: {err}"
        );

        let path = dir.path().join("secret.txt");
        write_private_bytes(&path, b"secret").unwrap();
        ensure_private_file(&path).unwrap();
        assert_eq!(read_private_bytes(&path, 16).unwrap(), b"secret");
    }

    #[test]
    fn private_directory_can_publish_a_hard_link() {
        let dir = tempfile::tempdir().unwrap();
        crate::apply_private_dacl(dir.path()).unwrap();
        ensure_private_file(dir.path()).unwrap();
        let temp = dir.path().join(".pairing-probe.tmp");
        write_private_bytes(&temp, b"secret").unwrap();
        std::fs::hard_link(&temp, dir.path().join("pairing.json")).unwrap();
        sync_directory(dir.path()).unwrap();
        assert_eq!(
            read_private_bytes(&dir.path().join("pairing.json"), 16).unwrap(),
            b"secret"
        );
    }
}
