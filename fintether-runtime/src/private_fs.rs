//! Owner-and-SYSTEM files and directories. A DACL that grants anyone else is
//! refused. Permissions are not repaired, because a loose file may already
//! hold someone else's bytes.

use std::fs::File;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, ERROR_LOCK_VIOLATION,
    HANDLE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, AllocateAndInitializeSid, EqualSid, FreeSid, GetAce, GetAclInformation,
    GetTokenInformation, TokenUser, ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, SECURITY_CREATOR_SID_AUTHORITY, SECURITY_NT_AUTHORITY,
    SID_IDENTIFIER_AUTHORITY, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FlushFileBuffers, LockFileEx, UnlockFileEx, CREATE_NEW,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, OPEN_EXISTING,
};
use windows_sys::Win32::System::SystemServices::{
    SECURITY_CREATOR_OWNER_RIGHTS_RID, SECURITY_LOCAL_SYSTEM_RID,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::IO::OVERLAPPED;

#[derive(Debug, PartialEq, Eq)]
pub enum PrivateError {
    Insecure,
    Unavailable,
    Busy,
}

pub struct PrivateLock {
    file: File,
}

impl Drop for PrivateLock {
    fn drop(&mut self) {
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        unsafe {
            UnlockFileEx(
                self.file.as_raw_handle() as HANDLE,
                0,
                1,
                0,
                &mut overlapped,
            );
        }
    }
}

pub fn ensure_dir(path: &Path) -> Result<(), PrivateError> {
    if is_reparse(path) {
        return Err(PrivateError::Insecure);
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => check_dir(path),
        Ok(_) => Err(PrivateError::Insecure),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create_dir(path),
        Err(_) => Err(PrivateError::Unavailable),
    }
}

pub fn check_dir(path: &Path) -> Result<(), PrivateError> {
    if is_reparse(path) {
        return Err(PrivateError::Insecure);
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| PrivateError::Unavailable)?;
    if !meta.is_dir() {
        return Err(PrivateError::Insecure);
    }
    check_security(path)
}

pub fn check_file(path: &Path) -> Result<(), PrivateError> {
    if is_reparse(path) {
        return Err(PrivateError::Insecure);
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| PrivateError::Unavailable)?;
    if !meta.is_file() {
        return Err(PrivateError::Insecure);
    }
    check_security(path)
}

/// Write `bytes`, creating the file if needed. An existing loose or foreign
/// file is refused and left unchanged.
pub fn write_file(path: &Path, bytes: &[u8]) -> Result<(), PrivateError> {
    if is_reparse(path) {
        return Err(PrivateError::Insecure);
    }
    if std::fs::symlink_metadata(path).is_ok() {
        check_file(path)?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .map_err(|_| PrivateError::Unavailable)?;
        file.write_all(bytes)
            .map_err(|_| PrivateError::Unavailable)?;
        file.sync_all().map_err(|_| PrivateError::Unavailable)?;
        return Ok(());
    }
    let mut file = create_file(path)?;
    file.write_all(bytes)
        .map_err(|_| PrivateError::Unavailable)?;
    file.sync_all().map_err(|_| PrivateError::Unavailable)?;
    drop(file);
    super::apply_private_dacl(path).map_err(|_| PrivateError::Unavailable)?;
    check_file(path)
}

/// Exclusive, non-blocking lock. The handle is not inheritable, so a program
/// this process starts does not keep the lock.
pub fn lock_exclusive(path: &Path) -> Result<PrivateLock, PrivateError> {
    if let Some(parent) = path.parent() {
        if parent.as_os_str().is_empty() {
            return Err(PrivateError::Unavailable);
        }
        ensure_dir(parent)?;
    }
    if is_reparse(path) {
        return Err(PrivateError::Insecure);
    }
    let file = if std::fs::symlink_metadata(path).is_ok() {
        check_file(path)?;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|_| PrivateError::Unavailable)?
    } else {
        let file = create_file(path)?;
        drop(file);
        super::apply_private_dacl(path).map_err(|_| PrivateError::Unavailable)?;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|_| PrivateError::Unavailable)?
    };
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle() as HANDLE,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
            return Err(PrivateError::Busy);
        }
        return Err(PrivateError::Unavailable);
    }
    Ok(PrivateLock { file })
}

fn create_dir(path: &Path) -> Result<(), PrivateError> {
    let sddl = wide("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)");
    unsafe {
        let mut sd = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(PrivateError::Unavailable);
        }
        let name = wide_path(path);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let ok = CreateDirectoryW(name.as_ptr(), &attributes);
        let err = std::io::Error::last_os_error();
        LocalFree(sd);
        if ok == 0 {
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                return check_dir(path);
            }
            return Err(PrivateError::Unavailable);
        }
    }
    super::apply_private_dacl(path).map_err(|_| PrivateError::Unavailable)?;
    check_dir(path)
}

fn create_file(path: &Path) -> Result<File, PrivateError> {
    let sddl = wide("D:P(A;;FA;;;SY)(A;;FA;;;OW)");
    unsafe {
        let mut sd = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(PrivateError::Unavailable);
        }
        let name = wide_path(path);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let handle = CreateFileW(
            name.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        );
        LocalFree(sd);
        if handle.is_null() || handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(PrivateError::Unavailable);
        }
        Ok(File::from_raw_handle(handle as _))
    }
}

fn is_reparse(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
        .unwrap_or(false)
}

fn check_security(path: &Path) -> Result<(), PrivateError> {
    let user = current_user_sid()?;
    let system = well_known(&SECURITY_NT_AUTHORITY, SECURITY_LOCAL_SYSTEM_RID as u32)?;
    let owner_rights = well_known(
        &SECURITY_CREATOR_SID_AUTHORITY,
        SECURITY_CREATOR_OWNER_RIGHTS_RID as u32,
    )?;
    let name = wide_path(path);
    unsafe {
        let mut owner: PSID = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let status = GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        );
        if status != 0 {
            return Err(PrivateError::Unavailable);
        }
        let user_sid = user.sid();
        let allowed = if owner.is_null() || EqualSid(owner, user_sid) == 0 {
            false
        } else if dacl.is_null() {
            false
        } else {
            dacl_is_private(dacl, user_sid, system, owner_rights)
        };
        FreeSid(system);
        FreeSid(owner_rights);
        LocalFree(sd);
        if allowed {
            Ok(())
        } else {
            Err(PrivateError::Insecure)
        }
    }
}

struct UserSid {
    token: HANDLE,
    buf: Vec<u8>,
}

impl UserSid {
    fn sid(&self) -> PSID {
        unsafe { (*(self.buf.as_ptr() as *const TOKEN_USER)).User.Sid }
    }
}

impl Drop for UserSid {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.token);
        }
    }
}

fn current_user_sid() -> Result<UserSid, PrivateError> {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(PrivateError::Unavailable);
        }
        let mut len = 0u32;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len);
        let mut buf = vec![0u8; len as usize];
        if GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) == 0 {
            CloseHandle(token);
            return Err(PrivateError::Unavailable);
        }
        Ok(UserSid { token, buf })
    }
}

fn well_known(authority: &SID_IDENTIFIER_AUTHORITY, rid: u32) -> Result<PSID, PrivateError> {
    unsafe {
        let mut sid: PSID = null_mut();
        let ok = AllocateAndInitializeSid(authority, 1, rid, 0, 0, 0, 0, 0, 0, 0, &mut sid);
        if ok == 0 || sid.is_null() {
            return Err(PrivateError::Unavailable);
        }
        Ok(sid)
    }
}

unsafe fn dacl_is_private(dacl: *mut ACL, user: PSID, system: PSID, owner_rights: PSID) -> bool {
    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
    if GetAclInformation(
        dacl,
        &mut info as *mut _ as *mut _,
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    ) == 0
    {
        return false;
    }
    for index in 0..info.AceCount {
        let mut ace = null_mut();
        if GetAce(dacl, index, &mut ace) == 0 || ace.is_null() {
            return false;
        }
        let header = &*(ace as *const ACCESS_ALLOWED_ACE);
        // Only plain allow ACEs can grant. Anything else that allows is refused.
        if header.Header.AceType != 0 {
            if is_allow_type(header.Header.AceType) {
                return false;
            }
            continue;
        }
        let sid = std::ptr::addr_of!(header.SidStart) as PSID;
        if EqualSid(sid, user) == 0
            && EqualSid(sid, system) == 0
            && EqualSid(sid, owner_rights) == 0
        {
            return false;
        }
    }
    true
}

fn is_allow_type(ace_type: u8) -> bool {
    matches!(ace_type, 0 | 5 | 9 | 16)
}

pub fn sync_dir(path: &Path) -> Result<(), PrivateError> {
    let name = wide_path(path);
    unsafe {
        let handle = CreateFileW(
            name.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        );
        if handle.is_null() || handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(PrivateError::Unavailable);
        }
        let ok = FlushFileBuffers(handle);
        let err = std::io::Error::last_os_error();
        CloseHandle(handle);
        if ok == 0 {
            // The file bytes are already flushed. A directory often answers
            // ERROR_INVALID_FUNCTION or ERROR_ACCESS_DENIED, and the name is
            // still durable.
            match err.raw_os_error() {
                Some(code)
                    if code == ERROR_INVALID_FUNCTION as i32
                        || code == ERROR_ACCESS_DENIED as i32 => {}
                _ => return Err(PrivateError::Unavailable),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loose_file_is_refused_and_a_created_file_stays_private() {
        let root = tempfile::tempdir().unwrap();
        let loose = root.path().join("loose.txt");
        std::fs::write(&loose, b"x").unwrap();
        assert_eq!(check_file(&loose), Err(PrivateError::Insecure));
        let data = root.path().join("data");
        ensure_dir(&data).unwrap();
        let tight = data.join("tight.txt");
        write_file(&tight, b"ok").unwrap();
        check_file(&tight).unwrap();
        let lock_path = data.join(".pairing.lock");
        let held = lock_exclusive(&lock_path).unwrap();
        assert_eq!(lock_exclusive(&lock_path).err(), Some(PrivateError::Busy));
        drop(held);
        lock_exclusive(&lock_path).unwrap();
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}
