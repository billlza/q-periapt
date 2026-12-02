// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Create the replacement privately before any report bytes reach a named file.
use std::{fs::File, io, path::Path};

#[cfg(target_os = "macos")]
pub(super) fn create(path: &Path) -> io::Result<File> {
    use std::ffi::{c_int, c_uint, c_void, CString};
    use std::os::{fd::FromRawFd, unix::ffi::OsStrExt};

    // Darwin sys/fcntl.h and sys/acl.h. openx_np applies the mode and ACL to
    // the new inode during creation, including on directories with inherited ACEs.
    const FILESEC_MODE: c_int = 4;
    const FILESEC_ACL: c_int = 5;
    const ACL_FLAG_NO_INHERIT: c_uint = 1 << 17;
    unsafe extern "C" {
        fn filesec_init() -> *mut c_void;
        fn filesec_free(spec: *mut c_void);
        fn filesec_set_property(spec: *mut c_void, prop: c_int, value: *const c_void) -> c_int;
        fn acl_init(count: c_int) -> *mut c_void;
        fn acl_free(acl: *mut c_void) -> c_int;
        fn acl_get_flagset_np(acl: *mut c_void, flags: *mut *mut c_void) -> c_int;
        fn acl_add_flag_np(flags: *mut c_void, flag: c_uint) -> c_int;
        fn openx_np(path: *const libc::c_char, flags: c_int, spec: *mut c_void) -> c_int;
    }
    fn check(result: c_int) -> io::Result<()> {
        if result == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    let path = CString::new(path.as_os_str().as_bytes())?;
    let mode: libc::mode_t = 0o600;
    // SAFETY: each non-null allocation is freed once. filesec_set_property
    // copies the ACL before it is freed. The pathname and spec remain live
    // until openx_np returns a new exclusively created descriptor.
    unsafe {
        let spec = filesec_init();
        if spec.is_null() {
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            check(filesec_set_property(
                spec,
                FILESEC_MODE,
                (&raw const mode).cast(),
            ))?;
            let acl = acl_init(0);
            if acl.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut flags = std::ptr::null_mut();
            let configured = (|| {
                check(acl_get_flagset_np(acl, &raw mut flags))?;
                check(acl_add_flag_np(flags, ACL_FLAG_NO_INHERIT))?;
                check(filesec_set_property(
                    spec,
                    FILESEC_ACL,
                    (&raw const acl).cast(),
                ))
            })();
            let released = check(acl_free(acl));
            configured.and(released)?;
            let fd = openx_np(
                path.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                spec,
            );
            check(fd)?;
            Ok(File::from_raw_fd(fd))
        })();
        filesec_free(spec);
        result
    }
}

#[cfg(windows)]
pub(super) fn create(path: &Path) -> io::Result<File> {
    use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
    use std::ptr::null_mut;
    use windows_sys::Win32::{
        Foundation::{LocalFree, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_SHARE_READ,
        },
    };
    let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL in report path",
        ));
    }
    name.push(0);
    // P prevents parent ACE inheritance. OW grants full access to the owner
    // of this new file. ReplaceFileW later merges the destination's DACL.
    let mut descriptor = null_mut();
    // SAFETY: the constant SDDL and filename are NUL-terminated. The descriptor
    // allocated by Windows lives through CreateFileW, then is released once.
    // Only a valid, newly owned handle is converted into a Rust File.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            windows_sys::core::w!("D:P(A;;FA;;;OW)"),
            SDDL_REVISION_1,
            &raw mut descriptor,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let security = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let handle = CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ,
            &raw const security,
            CREATE_NEW,
            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        );
        let result = if handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(File::from_raw_handle(handle))
        };
        LocalFree(descriptor);
        result
    }
}
