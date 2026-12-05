use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

pub const MAX_READ_BYTES: usize = 1_048_576;

/// Sandbox or read root opened once as a directory handle; all operations are relative `openat` walks.
pub struct RootDir {
    #[cfg(unix)]
    dir: platform::DirFd,
    root: PathBuf,
}

impl Clone for RootDir {
    fn clone(&self) -> Self {
        Self::open(&self.root).expect("reopen root directory")
    }
}

impl RootDir {
    pub fn open(root: &Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(root)?;
        #[cfg(unix)]
        let dir = platform::DirFd::open_root(root)?;
        #[cfg(windows)]
        let _ = root;
        Ok(Self {
            #[cfg(unix)]
            dir,
            root: root.to_path_buf(),
        })
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.root
    }

    #[cfg(unix)]
    pub fn identity(&self) -> std::io::Result<(u64, u64)> {
        self.dir.identity()
    }

    pub fn display_path(&self, rel: &str) -> std::io::Result<PathBuf> {
        Ok(self.root.join(normalize_relative(rel)?))
    }
}

fn rejects_absolute_path_syntax(rel: &str) -> bool {
    let trimmed = rel.trim();
    trimmed.starts_with('/') || trimmed.starts_with('\\')
}

/// Reject absolute paths, `..`, and normalize `.` away.
pub fn normalize_relative(rel: &str) -> std::io::Result<PathBuf> {
    if rejects_absolute_path_syntax(rel) {
        return Err(std::io::Error::other("invalid path"));
    }
    let rel_path = Path::new(rel.trim());
    let mut norm = PathBuf::new();
    for component in rel_path.components() {
        match component {
            Component::ParentDir => return Err(std::io::Error::other("path escapes root")),
            Component::Normal(c) => norm.push(c),
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => {
                return Err(std::io::Error::other("invalid path"));
            }
        }
    }
    Ok(norm)
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::io;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::{FromRawFd, RawFd};

    pub struct DirFd(RawFd);

    impl DirFd {
        pub fn identity(&self) -> io::Result<(u64, u64)> {
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            if unsafe { libc::fstat(self.0, stat.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let stat = unsafe { stat.assume_init() };
            // st_dev is u64 on Linux and a narrower type on macOS; keep the widen.
            #[allow(clippy::unnecessary_cast)]
            let dev = stat.st_dev as u64;
            Ok((dev, stat.st_ino))
        }
        pub fn open_root(path: &Path) -> io::Result<Self> {
            Ok(DirFd(open_dir_path(path)?))
        }

        fn duplicate(fd: &DirFd) -> io::Result<Self> {
            let dup = unsafe { libc::dup(fd.0) };
            if dup < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(DirFd(dup))
        }

        fn open_directory_at(base: RawFd, name: &std::ffi::OsStr) -> io::Result<Self> {
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            let fd = openat_nofollow(base, name, flags, 0)?;
            Ok(DirFd(fd))
        }

        fn raw(&self) -> RawFd {
            self.0
        }
    }

    impl Drop for DirFd {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }

    fn openat_nofollow(
        base: RawFd,
        name: &std::ffi::OsStr,
        flags: libc::c_int,
        mode: libc::mode_t,
    ) -> io::Result<RawFd> {
        use std::os::unix::ffi::OsStrExt;
        let mut path = name.as_bytes().to_vec();
        path.push(0);
        let fd = unsafe { libc::openat(base, path.as_ptr().cast(), flags, mode as libc::c_uint) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    fn open_dir_path(path: &Path) -> io::Result<RawFd> {
        use std::os::unix::ffi::OsStrExt;
        let mut bytes = path.as_os_str().as_bytes().to_vec();
        bytes.push(0);
        let fd = unsafe {
            libc::open(
                bytes.as_ptr().cast(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    pub fn path_components(path: &Path) -> io::Result<Vec<std::ffi::OsString>> {
        let mut out = Vec::new();
        for c in path.components() {
            match c {
                Component::Normal(s) => out.push(s.to_os_string()),
                Component::ParentDir => {
                    return Err(io::Error::other("parent dir component not allowed"));
                }
                Component::CurDir => {}
                Component::RootDir | Component::Prefix(_) => {}
            }
        }
        Ok(out)
    }

    fn walk_from_root(
        root: &DirFd,
        norm: &Path,
        treat_final_as_dir: bool,
    ) -> io::Result<(DirFd, Option<std::ffi::OsString>)> {
        let comps = path_components(norm)?;
        if comps.is_empty() {
            return Ok((DirFd::duplicate(root)?, None));
        }
        let mut dir = DirFd::duplicate(root)?;
        if treat_final_as_dir {
            for comp in &comps {
                dir = DirFd::open_directory_at(dir.raw(), comp.as_os_str())?;
            }
            Ok((dir, None))
        } else {
            let (parent, last) = comps.split_at(comps.len().saturating_sub(1));
            for comp in parent {
                dir = DirFd::open_directory_at(dir.raw(), comp.as_os_str())?;
            }
            Ok((dir, Some(last[0].clone())))
        }
    }

    fn open_file_at(
        dir: &DirFd,
        name: &std::ffi::OsStr,
        write: bool,
        create_new: bool,
    ) -> io::Result<RawFd> {
        let flags = if create_new {
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC
        } else if write {
            libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC
        } else {
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        };
        let mode = if create_new { 0o600 } else { 0 };
        openat_nofollow(dir.raw(), name, flags, mode)
    }

    fn fstatat_nofollow(base: RawFd, name: &std::ffi::OsStr) -> io::Result<libc::stat> {
        use std::os::unix::ffi::OsStrExt;
        let mut path = name.as_bytes().to_vec();
        path.push(0);
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                base,
                path.as_ptr().cast(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(st)
    }

    fn reject_non_regular_stat(st: &libc::stat) -> io::Result<()> {
        let mode = st.st_mode & libc::S_IFMT;
        if mode == libc::S_IFLNK {
            return Err(io::Error::other("symlink not allowed"));
        }
        if mode == libc::S_IFIFO
            || mode == libc::S_IFSOCK
            || mode == libc::S_IFBLK
            || mode == libc::S_IFCHR
        {
            return Err(io::Error::other("special file not allowed"));
        }
        if mode != libc::S_IFREG {
            return Err(io::Error::other("not a regular file"));
        }
        if st.st_nlink > 1 {
            return Err(io::Error::other("hardlink not allowed"));
        }
        Ok(())
    }

    fn reject_non_regular_file_md(md: &std::fs::Metadata) -> io::Result<()> {
        use std::os::unix::fs::FileTypeExt;
        let ft = md.file_type();
        if ft.is_symlink() {
            return Err(io::Error::other("symlink not allowed"));
        }
        if ft.is_fifo() || ft.is_socket() || ft.is_block_device() || ft.is_char_device() {
            return Err(io::Error::other("special file not allowed"));
        }
        if !md.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        if md.nlink() > 1 {
            return Err(io::Error::other("hardlink not allowed"));
        }
        Ok(())
    }

    fn reject_delete_target(st: &libc::stat) -> io::Result<()> {
        let mode = st.st_mode & libc::S_IFMT;
        if mode == libc::S_IFLNK {
            return Err(io::Error::other("symlink not allowed"));
        }
        if mode == libc::S_IFREG && st.st_nlink > 1 {
            return Err(io::Error::other("hardlink not allowed"));
        }
        Ok(())
    }

    fn open_at_final(dir: &DirFd, name: &std::ffi::OsStr, write: bool) -> io::Result<File> {
        let st = fstatat_nofollow(dir.raw(), name)?;
        reject_non_regular_stat(&st)?;
        let fd = open_file_at(dir, name, write, false)?;
        let file = unsafe { File::from_raw_fd(fd) };
        let md = file.metadata()?;
        reject_non_regular_file_md(&md)?;
        Ok(file)
    }

    fn mkdirat_one(base: RawFd, name: &std::ffi::OsStr) -> io::Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let mut path = name.as_bytes().to_vec();
        path.push(0);
        let rc = unsafe { libc::mkdirat(base, path.as_ptr().cast(), 0o700) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::AlreadyExists {
            Ok(())
        } else {
            Err(err)
        }
    }

    pub fn ensure_parent_dirs(root: &DirFd, norm: &Path) -> io::Result<()> {
        let Some(parent) = norm.parent() else {
            return Ok(());
        };
        if parent.as_os_str().is_empty() {
            return Ok(());
        }
        let comps = path_components(parent)?;
        let mut dir = DirFd::duplicate(root)?;
        for comp in comps {
            match DirFd::open_directory_at(dir.raw(), comp.as_os_str()) {
                Ok(d) => dir = d,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    mkdirat_one(dir.raw(), comp.as_os_str())?;
                    dir = DirFd::open_directory_at(dir.raw(), comp.as_os_str())?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn read_dir_names(fd: RawFd) -> io::Result<Vec<String>> {
        let dirp = unsafe { libc::fdopendir(fd) };
        if dirp.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut names = Vec::new();
        loop {
            let ent = unsafe { libc::readdir(dirp) };
            if ent.is_null() {
                break;
            }
            let name = unsafe {
                std::ffi::CStr::from_ptr((*ent).d_name.as_ptr())
                    .to_string_lossy()
                    .into_owned()
            };
            if name != "." && name != ".." {
                names.push(name);
            }
        }
        unsafe {
            libc::closedir(dirp);
        }
        names.sort();
        Ok(names)
    }

    pub fn list_at(root: &DirFd, norm: &Path) -> io::Result<Vec<String>> {
        let (dir, _) = walk_from_root(root, norm, true)?;
        let dup = unsafe { libc::dup(dir.raw()) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        read_dir_names(dup)
    }

    pub fn read_capped_at(root: &DirFd, norm: &Path) -> io::Result<String> {
        let (dir, name) = walk_from_root(root, norm, false)?;
        let name = name.ok_or_else(|| io::Error::other("path has no file name"))?;
        let mut f = open_at_final(&dir, name.as_os_str(), false)?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut total = 0usize;
        loop {
            let n = f.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            total += n;
            if total > MAX_READ_BYTES {
                return Err(io::Error::other("read exceeds size cap"));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8(buf)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not valid utf-8"))
    }

    pub fn check_write_at(root: &DirFd, norm: &Path) -> io::Result<()> {
        let (dir, name) = walk_from_root(root, norm, false)?;
        let name = name.ok_or_else(|| io::Error::other("file target required"))?;
        match fstatat_nofollow(dir.raw(), name.as_os_str()) {
            Ok(st) => reject_non_regular_stat(&st),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn write_exclusive_new_at(root: &DirFd, norm: &Path, content: &[u8]) -> io::Result<()> {
        ensure_parent_dirs(root, norm)?;
        let (dir, name) = walk_from_root(root, norm, false)?;
        let name = name.ok_or_else(|| io::Error::other("path has no file name"))?;
        match fstatat_nofollow(dir.raw(), name.as_os_str()) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "staging file exists",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let fd = open_file_at(&dir, name.as_os_str(), true, true)?;
        let mut f = unsafe { File::from_raw_fd(fd) };
        f.write_all(content)?;
        f.sync_all()?;
        Ok(())
    }

    pub fn preflight_delete_at(root: &DirFd, norm: &Path) -> io::Result<()> {
        if norm.as_os_str().is_empty() {
            return Err(io::Error::other("refusing to delete root"));
        }
        let (dir, name) = walk_from_root(root, norm, false)?;
        let name = name.ok_or_else(|| io::Error::other("path has no file name"))?;
        let st = fstatat_nofollow(dir.raw(), name.as_os_str())?;
        reject_delete_target(&st)?;
        Ok(())
    }

    pub fn write_at(root: &DirFd, norm: &Path, content: &[u8]) -> io::Result<()> {
        ensure_parent_dirs(root, norm)?;
        let (dir, name) = walk_from_root(root, norm, false)?;
        let name = name.ok_or_else(|| io::Error::other("path has no file name"))?;
        match fstatat_nofollow(dir.raw(), name.as_os_str()) {
            Ok(st) => {
                reject_non_regular_stat(&st)?;
                let mut f = open_at_final(&dir, name.as_os_str(), true)?;
                f.set_len(0)?;
                f.write_all(content)?;
                f.sync_all()?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let fd = open_file_at(&dir, name.as_os_str(), true, true)?;
                let mut f = unsafe { File::from_raw_fd(fd) };
                f.write_all(content)?;
                f.sync_all()?;
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }

    fn unlinkat(base: RawFd, name: &std::ffi::OsStr, flags: libc::c_int) -> io::Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let mut path = name.as_bytes().to_vec();
        path.push(0);
        let rc = unsafe { libc::unlinkat(base, path.as_ptr().cast(), flags) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn remove_dir_all_fd(dir_fd: RawFd) -> io::Result<()> {
        let dup = unsafe { libc::dup(dir_fd) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        let names = read_dir_names(dup)?;
        for name in names {
            let name_os: &std::ffi::OsStr = name.as_ref();
            let st = fstatat_nofollow(dir_fd, name_os)?;
            let mode = st.st_mode & libc::S_IFMT;
            if mode == libc::S_IFDIR {
                let child = DirFd::open_directory_at(dir_fd, name_os)?;
                remove_dir_all_fd(child.raw())?;
                unlinkat(dir_fd, name_os, libc::AT_REMOVEDIR)?;
            } else if mode == libc::S_IFREG {
                unlinkat(dir_fd, name_os, 0)?;
            } else {
                return Err(io::Error::other("special file not allowed"));
            }
        }
        Ok(())
    }

    pub fn delete_at(root: &DirFd, norm: &Path) -> io::Result<()> {
        if norm.as_os_str().is_empty() {
            return Err(io::Error::other("refusing to delete root"));
        }
        let (dir, name) = walk_from_root(root, norm, false)?;
        let name = name.ok_or_else(|| io::Error::other("path has no file name"))?;
        let st = fstatat_nofollow(dir.raw(), name.as_os_str())?;
        reject_delete_target(&st)?;
        let mode = st.st_mode & libc::S_IFMT;
        if mode == libc::S_IFREG {
            unlinkat(dir.raw(), name.as_os_str(), 0)
        } else if mode == libc::S_IFDIR {
            let child = DirFd::open_directory_at(dir.raw(), name.as_os_str())?;
            remove_dir_all_fd(child.raw())?;
            unlinkat(dir.raw(), name.as_os_str(), libc::AT_REMOVEDIR)
        } else {
            Err(io::Error::other("not a regular file or directory"))
        }
    }

    pub fn file_size_at(root: &DirFd, norm: &Path) -> io::Result<u64> {
        let (dir, name) = walk_from_root(root, norm, false)?;
        let name = name.ok_or_else(|| io::Error::other("path has no file name"))?;
        let st = fstatat_nofollow(dir.raw(), name.as_os_str())?;
        reject_non_regular_stat(&st)?;
        Ok(st.st_size as u64)
    }

    #[allow(dead_code)]
    fn open_parent_dir_fd(path: &Path) -> io::Result<DirFd> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("path has no parent"))?;
        DirFd::open_root(parent)
    }

    /// Test-only handle: parent directory fd pinned before a controlled path swap.
    #[cfg(test)]
    pub(super) struct TestPinnedParent(DirFd);

    #[cfg(test)]
    pub(super) fn test_pin_parent_of(path: &Path) -> io::Result<TestPinnedParent> {
        Ok(TestPinnedParent(open_parent_dir_fd(path)?))
    }

    #[cfg(test)]
    pub(super) fn test_read_via_pinned_parent(
        pin: &TestPinnedParent,
        path: &Path,
    ) -> io::Result<String> {
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("path has no file name"))?;
        let mut f = open_at_final(&pin.0, name, false)?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        String::from_utf8(buf)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not valid utf-8"))
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::PathBuf;

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    fn is_reparse(path: &Path) -> std::io::Result<bool> {
        let md = std::fs::symlink_metadata(path)?;
        Ok(md.file_type().is_symlink())
    }

    fn walk_components(root: &Path, path: &Path) -> std::io::Result<()> {
        let mut acc = root.to_path_buf();
        let components: Vec<_> = path.components().collect();
        for (i, component) in components.iter().enumerate() {
            match component {
                Component::CurDir => continue,
                Component::ParentDir => {
                    return Err(std::io::Error::other("parent dir component not allowed"));
                }
                Component::Normal(name) => {
                    acc.push(name);
                    if is_reparse(&acc)? {
                        return Err(std::io::Error::other("symlink not allowed"));
                    }
                    let is_last = i == components.len() - 1;
                    if !is_last {
                        let md = std::fs::metadata(&acc)?;
                        if !md.is_dir() {
                            return Err(std::io::Error::other("path component is not a directory"));
                        }
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(std::io::Error::other("invalid path"));
                }
            }
        }
        Ok(())
    }

    fn full_path(root: &Path, norm: &Path) -> PathBuf {
        root.join(norm)
    }

    pub fn list_at(root: &Path, norm: &Path) -> std::io::Result<Vec<String>> {
        walk_components(root, norm)?;
        let path = if norm.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            full_path(root, norm)
        };
        let mut names = vec![];
        for entry in std::fs::read_dir(path)? {
            names.push(entry?.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    pub fn read_capped_at(root: &Path, norm: &Path) -> std::io::Result<String> {
        walk_components(root, norm)?;
        let path = full_path(root, norm);
        if is_reparse(&path)? {
            return Err(std::io::Error::other("symlink not allowed"));
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        let f = opts.open(&path)?;
        let md = f.metadata()?;
        if !md.is_file() {
            return Err(std::io::Error::other("not a regular file"));
        }
        let mut f = f;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut total = 0usize;
        loop {
            let n = f.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            total += n;
            if total > MAX_READ_BYTES {
                return Err(std::io::Error::other("read exceeds size cap"));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8(buf)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "not valid utf-8"))
    }

    pub fn write_at(root: &Path, norm: &Path, content: &[u8]) -> std::io::Result<()> {
        let path = full_path(root, norm);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut acc = root.to_path_buf();
        for component in norm.components() {
            if let Component::Normal(name) = component {
                acc.push(name);
                if acc.exists() && is_reparse(&acc)? {
                    return Err(std::io::Error::other("symlink not allowed"));
                }
            }
        }
        if path.exists() {
            if is_reparse(&path)? {
                return Err(std::io::Error::other("symlink not allowed"));
            }
            let mut f = std::fs::OpenOptions::new().write(true).open(&path)?;
            f.set_len(0)?;
            f.write_all(content)?;
            f.sync_all()?;
        } else {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            f.write_all(content)?;
            f.sync_all()?;
        }
        Ok(())
    }

    pub fn delete_at(root: &Path, norm: &Path) -> std::io::Result<()> {
        if norm.as_os_str().is_empty() {
            return Err(std::io::Error::other("refusing to delete root"));
        }
        walk_components(root, norm)?;
        let path = full_path(root, norm);
        if path.is_file() {
            std::fs::remove_file(path)
        } else if path.is_dir() {
            std::fs::remove_dir_all(path)
        } else {
            Err(std::io::Error::other("not found"))
        }
    }

    pub fn file_size_at(root: &Path, norm: &Path) -> std::io::Result<u64> {
        let path = full_path(root, norm);
        walk_components(root, norm)?;
        Ok(std::fs::metadata(path)?.len())
    }
}

pub fn list_dir(root: &RootDir, rel: &str) -> std::io::Result<Vec<String>> {
    let norm = normalize_relative(rel)?;
    #[cfg(unix)]
    return platform::list_at(&root.dir, &norm);
    #[cfg(windows)]
    return platform::list_at(root.path(), &norm);
}

pub fn read_capped(root: &RootDir, rel: &str) -> std::io::Result<String> {
    let norm = normalize_relative(rel)?;
    #[cfg(unix)]
    return platform::read_capped_at(&root.dir, &norm);
    #[cfg(windows)]
    return platform::read_capped_at(root.path(), &norm);
}

/// No creation, truncate, or parent creation. Absent final file allowed, existing parents required.
pub fn check_write(root: &RootDir, rel: &str) -> std::io::Result<()> {
    let norm = normalize_relative(rel)?;
    #[cfg(unix)]
    return platform::check_write_at(&root.dir, &norm);
    #[cfg(not(unix))]
    {
        let _ = (root, norm);
        Err(std::io::Error::other(
            "approved write preflight unsupported",
        ))
    }
}

pub fn write_nofollow(root: &RootDir, rel: &str, content: &[u8]) -> std::io::Result<()> {
    let norm = normalize_relative(rel)?;
    #[cfg(unix)]
    return platform::write_at(&root.dir, &norm, content);
    #[cfg(windows)]
    return platform::write_at(root.path(), &norm, content);
}

pub fn delete_path(root: &RootDir, rel: &str) -> std::io::Result<()> {
    let norm = normalize_relative(rel)?;
    #[cfg(unix)]
    return platform::delete_at(&root.dir, &norm);
    #[cfg(windows)]
    return platform::delete_at(root.path(), &norm);
}

pub fn file_size(root: &RootDir, rel: &str) -> std::io::Result<u64> {
    let norm = normalize_relative(rel)?;
    #[cfg(unix)]
    return platform::file_size_at(&root.dir, &norm);
    #[cfg(windows)]
    return platform::file_size_at(root.path(), &norm);
}

pub fn preflight_delete(root: &RootDir, rel: &str) -> std::io::Result<()> {
    let norm = normalize_relative(rel)?;
    #[cfg(unix)]
    return platform::preflight_delete_at(&root.dir, &norm);
    #[cfg(not(unix))]
    {
        let _ = (root, norm);
        Err(std::io::Error::other("delete preflight unsupported"))
    }
}

/// Stage bytes for a FinSafe `cp` write: exclusive random name under `.fintether-staging/`.
#[cfg(unix)]
pub fn finsafe_prepare_write(
    root: &RootDir,
    rel: &str,
    content: &[u8],
) -> std::io::Result<(String, PathBuf, PathBuf)> {
    check_write(root, rel)?;
    let staging_rel = format!(".fintether-staging/{}.part", ulid::Ulid::new());
    let staging_norm = normalize_relative(&staging_rel)?;
    platform::write_exclusive_new_at(&root.dir, &staging_norm, content)?;
    let staging_abs = root.display_path(&staging_rel)?;
    let dest_abs = root.display_path(rel)?;
    Ok((staging_rel, staging_abs, dest_abs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    #[cfg(unix)]
    fn finsafe_staging_ignores_predatory_legacy_tmp_name() -> std::io::Result<()> {
        let tmp = tempfile::TempDir::new()?;
        let outside = tmp.path().join("outside");
        let sandbox = tmp.path().join("sandbox");
        std::fs::create_dir_all(&outside)?;
        std::fs::create_dir_all(&sandbox)?;
        std::fs::write(outside.join("victim.txt"), b"safe")?;
        std::os::unix::fs::symlink(outside.join("victim.txt"), sandbox.join("dest.txt"))?;
        std::os::unix::fs::symlink(outside.join("leak.txt"), sandbox.join("dest.fintether.tmp"))?;
        let root = RootDir::open(&sandbox)?;
        let err = finsafe_prepare_write(&root, "dest.txt", b"owned").unwrap_err();
        assert!(
            err.to_string().contains("symlink") || err.to_string().contains("hardlink"),
            "{err}"
        );
        assert!(!outside.join("leak.txt").exists());
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn read_rejects_hardlink() -> std::io::Result<()> {
        let tmp = tempfile::TempDir::new()?;
        let root = RootDir::open(tmp.path())?;
        let path = tmp.path().join("target.txt");
        std::fs::write(&path, b"data")?;
        std::fs::hard_link(&path, tmp.path().join("hardlink.txt"))?;
        let err = read_capped(&root, "hardlink.txt").unwrap_err();
        assert!(
            err.to_string().contains("hardlink"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn write_rejects_hardlink() -> std::io::Result<()> {
        let tmp = tempfile::TempDir::new()?;
        let root = RootDir::open(tmp.path())?;
        let path = tmp.path().join("target.txt");
        std::fs::write(&path, b"data")?;
        std::fs::hard_link(&path, tmp.path().join("hardlink.txt"))?;
        let err = write_nofollow(&root, "hardlink.txt", b"x").unwrap_err();
        assert!(
            err.to_string().contains("hardlink"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn delete_rejects_hardlink() -> std::io::Result<()> {
        let tmp = tempfile::TempDir::new()?;
        let root = RootDir::open(tmp.path())?;
        let path = tmp.path().join("target.txt");
        std::fs::write(&path, b"data")?;
        std::fs::hard_link(&path, tmp.path().join("hardlink.txt"))?;
        let err = delete_path(&root, "hardlink.txt").unwrap_err();
        assert!(
            err.to_string().contains("hardlink"),
            "unexpected error: {err}"
        );
        assert!(path.exists());
        Ok(())
    }

    #[test]
    fn normalize_rejects_parent_escape() {
        let err = normalize_relative("../x").unwrap_err();
        assert!(err.to_string().contains("escapes root"));
    }

    #[test]
    fn normalize_rejects_leading_absolute_markers() {
        for path in ["/etc/passwd", "\\etc\\passwd", "/note.txt", "\\note"] {
            let err = normalize_relative(path).unwrap_err();
            assert!(
                err.to_string().contains("invalid path"),
                "path {path}: {err}"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn normalize_windows_drive_and_unc_on_unix() {
        // Drive letter paths are plain filename components on Unix; leading `\\` is rejected.
        assert!(normalize_relative(r"C:\secret.txt").is_ok());
        let err = normalize_relative(r"\\server\share\file").unwrap_err();
        assert!(err.to_string().contains("invalid path"));
    }

    #[cfg(windows)]
    #[test]
    fn normalize_rejects_windows_drive_and_unc() {
        for path in [r"C:\secret.txt", r"C:/secret.txt", r"\\server\share\file"] {
            let err = normalize_relative(path).unwrap_err();
            assert!(
                err.to_string().contains("invalid path"),
                "path {path}: {err}"
            );
        }
    }

    /// If the parent directory is swapped on disk after we pin it, openat on the dir fd
    /// must still resolve the original child file (not the attacker path at the same name).
    #[test]
    #[cfg(unix)]
    fn read_survives_parent_dir_swap_attack() -> std::io::Result<()> {
        let tmp = tempfile::TempDir::new()?;
        let base = tmp.path().join("base");
        let parent = base.join("parent");
        let evil_parent = base.join("evil_parent");
        let parent_backup = base.join("parent_backup");
        std::fs::create_dir_all(&parent)?;
        std::fs::create_dir_all(&evil_parent)?;
        let target = parent.join("secret.txt");
        std::fs::write(&target, b"original")?;
        std::fs::write(evil_parent.join("secret.txt"), b"pwned")?;

        let pinned_parent = platform::test_pin_parent_of(&target)?;

        std::fs::rename(&parent, &parent_backup)?;
        std::fs::rename(&evil_parent, &parent)?;
        std::fs::rename(&parent_backup, &evil_parent)?;

        assert_eq!(
            std::fs::read_to_string(&target)?,
            "pwned",
            "sanity: path-based read must see attacker content after swap"
        );

        let via_pinned = platform::test_read_via_pinned_parent(&pinned_parent, &target)?;
        assert_eq!(
            via_pinned, "original",
            "openat on pinned parent fd must not follow renames at the path name"
        );
        Ok(())
    }

    /// After `sub` is replaced by a symlink to an outside directory, paths under `sub/` must not
    /// read or write outside the pinned root fd (zero successful escapes).
    #[test]
    #[cfg(unix)]
    fn no_escape_when_sub_swapped_to_outside() -> std::io::Result<()> {
        let tmp = tempfile::TempDir::new()?;
        let outside = tmp.path().join("outside");
        let sandbox = tmp.path().join("sandbox");
        std::fs::create_dir_all(&outside)?;
        std::fs::create_dir_all(&sandbox)?;
        std::fs::write(outside.join("pwned.txt"), b"pwned")?;
        let sub = sandbox.join("sub");
        std::fs::create_dir_all(&sub)?;
        std::fs::write(sub.join("legit.txt"), b"ok")?;

        let root = RootDir::open(&sandbox)?;

        std::fs::rename(&sub, sandbox.join("sub_orig"))?;
        std::os::unix::fs::symlink(&outside, &sub)?;

        let escapes = Arc::new(AtomicUsize::new(0));
        let escapes_r = Arc::clone(&escapes);
        for _ in 0..32 {
            match read_capped(&root, "sub/pwned.txt") {
                Ok(s) if s == "pwned" => {
                    escapes_r.fetch_add(1, Ordering::Relaxed);
                }
                Ok(_) => {}
                Err(_) => {}
            }
            if write_nofollow(&root, "sub/pwned.txt", b"owned").is_ok() {
                escapes_r.fetch_add(1, Ordering::Relaxed);
            }
        }
        assert_eq!(
            escapes.load(Ordering::Relaxed),
            0,
            "must not escape sandbox"
        );
        Ok(())
    }
}
