// SPDX-License-Identifier: Apache-2.0 OR MIT
// Exercises only the installed C ABI. Each process loads one exact library.
use std::{
    ffi::{CStr, c_void},
    mem::{size_of, transmute},
    path::Path,
    sync::{
        Barrier,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Instant,
};

#[cfg(windows)]
mod os {
    use super::*;
    use std::{
        ffi::OsString,
        os::windows::ffi::{OsStrExt, OsStringExt},
    };
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(path: *const u16, reserved: *mut c_void, flags: u32) -> *mut c_void;
        fn GetModuleFileNameW(module: *mut c_void, path: *mut u16, size: u32) -> u32;
        fn GetProcAddress(module: *mut c_void, name: *const std::ffi::c_char) -> *mut c_void;
        fn GetCurrentThread() -> *mut c_void;
        fn GetThreadTimes(
            thread: *mut c_void,
            created: *mut u64,
            exited: *mut u64,
            kernel: *mut u64,
            user: *mut u64,
        ) -> i32;
        fn QueryPerformanceFrequency(hz: *mut i64) -> i32;
    }
    pub fn load(path: &Path) -> *mut c_void {
        let filename: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32.
        let lib = unsafe { LoadLibraryExW(filename.as_ptr(), std::ptr::null_mut(), 0x900) };
        assert!(!lib.is_null(), "{}", std::io::Error::last_os_error());
        let mut actual = vec![0u16; 32768];
        let n = unsafe { GetModuleFileNameW(lib, actual.as_mut_ptr(), 32768) } as usize;
        assert!((1..32768).contains(&n));
        let name = OsString::from_wide(&actual[..n]);
        assert_eq!(
            Path::new(&name).canonicalize().unwrap(),
            path.canonicalize().unwrap()
        );
        lib
    }
    pub fn symbol(lib: *mut c_void, name: &CStr) -> *mut c_void {
        let addr = unsafe { GetProcAddress(lib, name.as_ptr()) };
        assert!(!addr.is_null(), "{name:?}");
        addr
    }
    pub fn hz() -> i64 {
        let mut freq = 0;
        assert_ne!(unsafe { QueryPerformanceFrequency(&mut freq) }, 0);
        assert!(freq > 0);
        freq
    }
    pub fn cpu_ns() -> u64 {
        let (mut c, mut e, mut k, mut u) = (0, 0, 0, 0);
        assert_ne!(
            unsafe { GetThreadTimes(GetCurrentThread(), &mut c, &mut e, &mut k, &mut u) },
            0
        );
        (k + u) * 100
    }
}

// Unix native loader. Collect CPU time only at the boundaries of each writer phase.
#[cfg(unix)]
mod os {
    use super::*;
    use std::ffi::CString;
    unsafe extern "C" {
        fn dlopen(path: *const std::ffi::c_char, flags: i32) -> *mut c_void;
        fn dlsym(lib: *mut c_void, name: *const std::ffi::c_char) -> *mut c_void;
    }
    pub fn load(path: &Path) -> *mut c_void {
        let name = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let lib = unsafe { dlopen(name.as_ptr(), 2) };
        assert!(!lib.is_null());
        lib
    }
    pub fn symbol(lib: *mut c_void, name: &CStr) -> *mut c_void {
        let addr = unsafe { dlsym(lib, name.as_ptr()) };
        assert!(!addr.is_null());
        addr
    }
    pub fn hz() -> i64 {
        0
    }
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    pub fn cpu_ns() -> u64 {
        // Both LP64 Linux targets use a pair of signed 64-bit timespec fields.
        #[repr(C)]
        struct Timespec {
            sec: i64,
            nsec: i64,
        }
        unsafe extern "C" {
            fn clock_gettime(clock_id: i32, time: *mut Timespec) -> i32;
        }
        const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
        let mut ts = Timespec { sec: 0, nsec: 0 };
        // SAFETY: ts is writable, aligned, and live for the duration of the call.
        let status = unsafe { clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        assert_eq!(status, 0, "{}", std::io::Error::last_os_error());
        assert!(ts.sec >= 0 && (0..1_000_000_000).contains(&ts.nsec));
        (ts.sec as u64) * 1_000_000_000 + ts.nsec as u64
    }
    #[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
    pub fn cpu_ns() -> u64 {
        0
    }
}

#[repr(C)]
struct Input {
    data: *const u8,
    len: usize,
}
fn input(b: &[u8]) -> Input {
    Input {
        data: b.as_ptr(),
        len: b.len(),
    }
}
#[repr(C)]
struct Output {
    data: *mut u8,
    len: usize,
}
#[repr(C)]
struct Options {
    size: u32,
    extension: u32,
    policy: Input,
    signature: Input,
    root: Input,
    previous: Input,
    max_live: u32,
    max_flight: u32,
}
const _: () = assert!(size_of::<Options>() == 80);
type Public = [u8; 1216];
type Version = unsafe extern "C" fn() -> u32;
type New = unsafe extern "C" fn(*const Options, *mut u64) -> i32;
type Generate = unsafe extern "C" fn(u64, *mut u64) -> i32;
type Read = unsafe extern "C" fn(u64, Output) -> i32;
type Close = unsafe extern "C" fn(u64) -> i32;
struct Api {
    new: New,
    generate: Generate,
    read: Read,
    close: Close,
}

impl Api {
    fn load(path: &Path) -> Self {
        // Keep the module loaded for the entire life of this process.
        let lib = os::load(path);
        macro_rules! sym {
            ($name:expr, $ty:ty) => {
                unsafe { transmute::<*mut c_void, $ty>(os::symbol(lib, $name)) }
            };
        }
        let abi = sym!(c"q_periapt_abi_version", Version);
        let revision = sym!(c"q_periapt_sdk_extension_version", Version);
        assert_eq!(unsafe { abi() }, 2);
        assert_eq!(unsafe { revision() }, 1);
        Self {
            new: sym!(c"q_periapt_sdk_runtime_new", New),
            generate: sym!(c"q_periapt_sdk_key_generate", Generate),
            read: sym!(c"q_periapt_sdk_key_public", Read),
            close: sym!(c"q_periapt_sdk_close", Close),
        }
    }
    fn runtime(&self) -> u64 {
        let o = Options {
            size: size_of::<Options>() as u32,
            extension: 1,
            policy: input(include_bytes!("POLICY_TOML.bin")),
            signature: input(include_bytes!("SIGNATURE.bin")),
            root: input(include_bytes!("VERIFICATION_KEY.bin")),
            previous: Input {
                data: std::ptr::null(),
                len: 0,
            },
            max_live: 1,
            max_flight: 1,
        };
        let mut id = 0;
        assert_eq!(unsafe { (self.new)(&o, &mut id) }, 0);
        assert_ne!(id, 0);
        id
    }
    fn key(&self, rt: u64) -> u64 {
        let mut id = 0;
        assert_eq!(unsafe { (self.generate)(rt, &mut id) }, 0);
        assert_ne!(id, 0);
        id
    }
    fn close(&self, id: u64) {
        assert_eq!(unsafe { (self.close)(id) }, 0)
    }
    fn churn(&self, rt: u64) -> u64 {
        let key = self.key(rt);
        self.close(key);
        key
    }
    #[inline(always)]
    fn public(&self, id: u64) -> Public {
        let mut out = [0u8; 1216];
        assert_eq!(
            unsafe {
                (self.read)(
                    id,
                    Output {
                        data: out.as_mut_ptr(),
                        len: out.len(),
                    },
                )
            },
            0
        );
        out
    }
}
struct Identity {
    runtime: u64,
    key: u64,
    expected: Public,
}
impl Identity {
    fn create(api: &Api) -> Self {
        let runtime = api.runtime();
        let key = api.key(runtime);
        let expected = api.public(key);
        assert!(expected.iter().any(|b| *b != 0));
        Self {
            runtime,
            key,
            expected,
        }
    }
    #[inline(always)]
    fn verify(&self, api: &Api) {
        assert!(api.public(self.key) == self.expected)
    }
    fn finish(&self, api: &Api) {
        api.close(self.key);
        api.close(self.runtime);
        assert_eq!(unsafe { (api.close)(self.key) }, -9);
    }
}
fn identities(api: &Api, n: usize) -> Vec<Identity> {
    let ids: Vec<_> = (0..n).map(|_| Identity::create(api)).collect();
    for (i, a) in ids.iter().enumerate() {
        for b in &ids[..i] {
            assert!(a.runtime != b.runtime && a.key != b.key && a.expected != b.expected);
        }
    }
    ids
}

const SAMPLES: usize = 8192;
const STRIDE: usize = 8;
const WRITES: usize = 1024;
fn ns(t: Instant) -> u64 {
    t.elapsed().as_nanos() as u64
}
fn histogram(mut samples: Vec<u64>) {
    samples.sort_unstable();
    let mut i = 0;
    while i < samples.len() {
        let mut j = i + 1;
        while j < samples.len() && samples[j] == samples[i] {
            j += 1;
        }
        println!("h,{},{}", samples[i], j - i);
        i = j;
    }
}
fn reads(api: &Api, n: usize, shared: bool) {
    let label = if shared { "shared" } else { "independent" };
    println!("case,{label},{n}");
    let ids = identities(api, if shared { 1 } else { n });
    let barrier = Barrier::new(n);
    let finished = AtomicUsize::new(0);
    let base = Instant::now();
    thread::scope(|scope| {
        let mut handles = Vec::new();
        for i in 0..n {
            let id = &ids[if shared { 0 } else { i }];
            let (gate, done) = (&barrier, &finished);
            handles.push(scope.spawn(move || {
                let mut values = Vec::with_capacity(SAMPLES);
                for _ in 0..512 {
                    id.verify(api);
                }
                gate.wait();
                let begin = ns(base);
                for _ in 0..STRIDE * SAMPLES {
                    id.verify(api);
                }
                let end = ns(base);
                gate.wait();
                let start = ns(base);
                let mut state = 7336777u32 + 69621 * i as u32;
                for _ in 0..SAMPLES {
                    state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                    let pick = (state >> 29) as usize;
                    for _ in 0..pick {
                        id.verify(api);
                    }
                    let t = Instant::now();
                    id.verify(api);
                    values.push(ns(t));
                    for _ in pick + 1..STRIDE {
                        id.verify(api);
                    }
                }
                let stop = ns(base);
                done.fetch_add(1, Ordering::AcqRel);
                let mut extra = 0u64;
                while done.load(Ordering::Acquire) < n {
                    for _ in 0..16 {
                        id.verify(api);
                    }
                    extra += 16;
                }
                (begin, end, start, stop, extra, values)
            }));
        }
        let mut samples = Vec::with_capacity(SAMPLES * n);
        for h in handles {
            let (b, e, s, t, x, mut values) = h.join().unwrap();
            println!("reader,{b},{e},{s},{t},{},{x}", STRIDE * SAMPLES);
            samples.append(&mut values);
        }
        histogram(samples);
    });
    for id in ids {
        id.finish(api);
    }
}
fn mixed(api: &Api, n: usize) {
    println!("case,mixed,{n}");
    let ids = identities(api, n);
    let rt = api.runtime();
    let gate = Barrier::new(n + 1);
    let done = [AtomicBool::new(false), AtomicBool::new(false)];
    for _ in 0..32 {
        api.churn(rt);
    }
    let base = Instant::now();
    thread::scope(|scope| {
        let mut readers = Vec::new();
        for id in &ids {
            let (gate, done) = (&gate, &done);
            readers.push(scope.spawn(move || {
                for _ in 0..512 {
                    id.verify(api);
                }
                let mut times = [[0u64; 3]; 2];
                for phase in 0..2 {
                    gate.wait();
                    let start = ns(base);
                    let mut count = 0u64;
                    loop {
                        for _ in 0..16 {
                            id.verify(api);
                        }
                        count += 16;
                        if done[phase].load(Ordering::Acquire) {
                            break;
                        }
                    }
                    times[phase] = [start, ns(base), count];
                }
                times
            }));
        }
        let mut times = [[0u64; 3]; 2];
        let mut values = Vec::with_capacity(WRITES);
        let mut last = 0;
        for phase in 0..2 {
            gate.wait();
            let cpu = os::cpu_ns();
            let start = ns(base);
            if phase == 0 {
                for _ in 0..WRITES {
                    last = api.churn(rt);
                }
            } else {
                for _ in 0..WRITES {
                    let t = Instant::now();
                    last = api.churn(rt);
                    values.push(ns(t));
                }
            }
            let end = ns(base);
            done[phase].store(true, Ordering::Release);
            times[phase] = [start, end, os::cpu_ns() - cpu];
        }
        for h in readers {
            let [[b, e, r], [s, t, x]] = h.join().unwrap();
            println!("reader,{b},{e},{s},{t},{r},{x}");
        }
        let [[b, e, u], [s, t, v]] = times;
        println!("writer,{b},{e},{s},{t},{WRITES},{u},{v}");
        assert_eq!(unsafe { (api.close)(last) }, -9);
        histogram(values);
    });
    api.close(rt);
    for id in ids {
        id.finish(api);
    }
}
fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    let api = Api::load(Path::new(&args[1]));
    let cpus = thread::available_parallelism().unwrap().get();
    let over = cpus.max(5);
    assert!(over < 64);
    let mut samples = [0u64; 4096];
    for s in &mut samples {
        *s = ns(Instant::now());
    }
    samples.sort_unstable();
    println!(
        "meta,{cpus},{},{},{}",
        os::hz(),
        samples[2047],
        samples[4055]
    );
    let mut cases = [
        (1, 0),
        (4, 0),
        (8, 0),
        (4, 1),
        (8, 1),
        (3, 2),
        (4, 2),
        (over, 2),
    ];
    if args[2] == "1" {
        cases.reverse();
    }
    for (n, k) in cases {
        if k == 2 {
            mixed(&api, n);
        } else {
            reads(&api, n, k == 1);
        }
    }
    println!("end");
}
