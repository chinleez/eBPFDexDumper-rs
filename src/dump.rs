use std::path::PathBuf;

#[cfg(any(test, target_os = "android", target_os = "linux"))]
fn drain_until_idle(
    mut consume_one: impl FnMut() -> bool,
    mut keep_finalizing: impl FnMut() -> bool,
) {
    while keep_finalizing() && consume_one() {}
}

#[cfg(test)]
mod finalization_tests {
    #[test]
    fn final_drain_consumes_more_than_one_batch() {
        let mut queued = 5000;
        super::drain_until_idle(
            || {
                if queued == 0 {
                    return false;
                }
                queued -= 1;
                true
            },
            || true,
        );
        assert_eq!(queued, 0);
    }

    #[test]
    fn final_drain_honors_forced_stop() {
        let mut consumed = 0;
        super::drain_until_idle(
            || {
                consumed += 1;
                true
            },
            || false,
        );
        assert_eq!(consumed, 0);
    }
}

#[derive(Clone, Debug)]
pub struct DumpConfig {
    pub uid: u32,
    pub pid: Option<u32>,
    pub package_name: Option<String>,
    pub libart: PathBuf,
    pub out: PathBuf,
    pub trace: bool,
    pub auto_fix: bool,
    pub execute_offset: Option<u64>,
    pub nterp_offset: Option<u64>,
    pub register_natives_offset: Option<u64>,
    pub runtime_layout: Option<crate::art::ArtRuntimeLayout>,
    pub debug_layout: bool,
    pub code_item_fallback: bool,
    pub maps_scan: bool,
    pub native_buffer_scan: bool,
    pub native_elf_scan: bool,
    pub probe_mode: ProbeMode,
    pub libc: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeMode {
    Full,
    Lifecycle,
    MapsOnly,
}

impl ProbeMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Lifecycle => "lifecycle",
            Self::MapsOnly => "maps-only",
        }
    }

    pub fn uses_bpf(self) -> bool {
        !matches!(self, Self::MapsOnly)
    }

    pub fn attaches_interpreter(self) -> bool {
        matches!(self, Self::Full)
    }

    pub fn attaches_lifecycle(self) -> bool {
        matches!(self, Self::Full | Self::Lifecycle)
    }

    pub fn attaches_native_buffer(self) -> bool {
        matches!(self, Self::Full)
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
mod imp {
    use super::DumpConfig;
    use crate::{
        art,
        dex::{DexError, DexParser},
        fix, shutdown,
    };
    use anyhow::{Context, Result};
    use aya::maps::{HashMap as AyaHashMap, MapData, RingBuf};
    use aya::programs::{ProgramError, UProbe};
    use aya::{include_bytes_aligned, Btf, EbpfLoader, Pod};
    use object::Endianness;
    use serde::Serialize;
    use sha1::{Digest, Sha1};
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Arc, RwLock};
    use std::thread;
    use std::time::Duration;

    const BPF_OBJECT: &[u8] =
        include_bytes_aligned!(concat!(env!("OUT_DIR"), "/bpf_arm64_bpfel.o"));
    const DEX_CHUNK_HEADER_SIZE: usize = 24;
    const METHOD_EVENT_HEADER_SIZE: usize = 40;
    const READ_FAILURE_HEADER_SIZE: usize = 24;
    const LAYOUT_DEBUG_EVENT_SIZE: usize = 40;
    const NATIVE_BUFFER_EVENT_SIZE: usize = 32;
    const DEX_HEADER_FILE_SIZE_OFFSET: usize = 0x20;
    const DEX_HEADER_SIZE_OFFSET: usize = 0x24;
    const DEX_HEADER_ENDIAN_TAG_OFFSET: usize = 0x28;
    const DEX_HEADER_MAP_OFF_OFFSET: usize = 0x34;
    const DEX_HEADER_SIZE: u32 = 0x70;
    const DEX_ENDIAN_CONSTANT: u32 = 0x1234_5678;
    const MAX_DEX_FILE_SIZE: u32 = 0x4000_0000;
    const DEX_READ_CHUNK: usize = 4096;
    const ELF64_HEADER_SIZE: u32 = 0x40;
    const ELF64_PROGRAM_HEADER_SIZE: u16 = 0x38;
    const ELF_ET_DYN: u16 = 3;
    const ELF_EM_AARCH64: u16 = 183;
    const ELF_PT_LOAD: u32 = 1;
    const MAX_NATIVE_ELF_SIZE: u64 = 256 * 1024 * 1024;
    const NATIVE_ELF_BACKSCAN_LIMIT: u64 = 1024 * 1024;
    const NATIVE_ELF_SCAN_LIMIT: u64 = 4 * 1024 * 1024;
    const CODE_ITEM_BACKSCAN_LIMIT: u64 = 64 * 1024 * 1024;
    const CODE_ITEM_BACKSCAN_STEP: u64 = 0x1000;
    const MAPS_SCAN_MAX_REGION: u64 = 512 * 1024 * 1024;
    const NATIVE_BUFFER_SCAN_LIMIT: u64 = 64 * 1024 * 1024;
    const NATIVE_BUFFER_SCAN_STEP: u64 = 0x1000;
    fn keep_running() -> bool {
        shutdown::keep_running()
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct BpfConfig {
        uid: u32,
        pid: i32,
        code_item_fallback: u32,
        debug_layout: u32,
        native_buffer_scan: u32,
        reserved: u32,
    }

    unsafe impl Pod for BpfConfig {}

    unsafe impl Pod for art::ArtRuntimeLayout {}

    #[derive(Clone, Debug, Serialize)]
    struct MethodCodeRecord {
        name: String,
        method_idx: u32,
        code: String,
    }

    /// One captured RegisterNatives entry. `fn_ptr` is an absolute runtime
    /// address, resolved to a module-relative offset when symbols are written.
    #[derive(Clone, Debug)]
    struct JniMethod {
        pid: u32,
        fn_ptr: u64,
        name: String,
        sig: String,
    }

    struct DumpState {
        output_dir: PathBuf,
        trace: bool,
        native_buffer_scan: bool,
        native_elf_scan: bool,
        dex_cache: RwLock<HashMap<(u32, u64), Vec<u8>>>,
        ambiguous_dex: RwLock<HashSet<(u32, u64)>>,
        native_elf_cache: RwLock<HashSet<(u32, u64)>>,
        dex_sizes: RwLock<HashMap<(u32, u64), u32>>,
        pending_dex: RwLock<HashMap<(u32, u64), DexRecvState>>,
        method_records: RwLock<HashMap<(u32, u64), Vec<MethodCodeRecord>>>,
        method_sig_cache: RwLock<HashMap<(u32, u64, u32), String>>,
        maps_cache: RwLock<HashMap<u32, MapsRegions>>,
        layout_events_seen: RwLock<HashSet<(u32, u64, u32, u32)>>,
        jni_methods: RwLock<Vec<JniMethod>>,
        /// Native buffer event rate limiter: (count, reset_time)
        native_buffer_budget: std::sync::Mutex<(u32, std::time::Instant)>,
        captures_sealed: std::sync::Mutex<bool>,
    }

    #[derive(Default, Clone, Debug)]
    struct MapsRegions {
        regions: Vec<MapsEntry>,
    }

    #[derive(Clone, Debug)]
    struct MapsEntry {
        start: u64,
        end: u64,
        path: String,
    }

    impl MapsRegions {
        fn refresh(&mut self, pid: u32) {
            let Ok(content) = fs::read_to_string(format!("/proc/{pid}/maps")) else {
                return;
            };
            let mut new_regions = Vec::new();
            for line in content.lines() {
                if let Some(entry) = parse_maps_entry(line) {
                    new_regions.push(entry);
                }
            }
            new_regions.sort_by_key(|r| r.start);
            self.regions = new_regions;
        }

        fn lookup(&self, addr: u64) -> Option<&str> {
            let idx = self.regions.partition_point(|r| r.start <= addr);
            if idx == 0 {
                return None;
            }
            let r = &self.regions[idx - 1];
            if addr < r.end {
                Some(r.path.as_str())
            } else {
                None
            }
        }

        fn range_is_exclusively_system(&self, start: u64, size: u32) -> bool {
            let Some(end) = start.checked_add(size as u64) else {
                return false;
            };
            let mut cursor = start;
            for region in &self.regions {
                if region.end <= cursor {
                    continue;
                }
                if region.start > cursor || cursor >= end {
                    break;
                }
                if !crate::platform::is_system_dex_path(&region.path) {
                    return false;
                }
                cursor = region.end.min(end);
                if cursor == end {
                    return true;
                }
            }
            false
        }
    }

    #[derive(Clone, Debug)]
    struct DexRecvState {
        total: u32,
        /// Sorted, non-overlapping half-open intervals `[start, end)` of bytes
        /// that have actually been received. We track real coverage instead of
        /// just `max(end)` so a tail chunk arriving without earlier ones can't
        /// be misread as completion.
        intervals: Vec<(u32, u32)>,
        buf: Vec<u8>,
        /// When the last chunk was received, for timeout-based cleanup.
        pub last_received: std::time::Instant,
    }

    impl DexRecvState {
        fn record(&mut self, start: u32, end: u32) {
            if start >= end {
                return;
            }
            // Pass-through entries that end before `start` (no overlap, no
            // adjacency on the left).
            let mut merged = Vec::with_capacity(self.intervals.len() + 1);
            let mut new = (start, end);
            let mut i = 0;
            while i < self.intervals.len() && self.intervals[i].1 < new.0 {
                merged.push(self.intervals[i]);
                i += 1;
            }
            // Coalesce everything that overlaps or is adjacent to `new`.
            while i < self.intervals.len() && self.intervals[i].0 <= new.1 {
                new.0 = new.0.min(self.intervals[i].0);
                new.1 = new.1.max(self.intervals[i].1);
                i += 1;
            }
            merged.push(new);
            while i < self.intervals.len() {
                merged.push(self.intervals[i]);
                i += 1;
            }
            self.intervals = merged;
        }

        fn is_complete(&self) -> bool {
            matches!(self.intervals.as_slice(), [(0, end)] if *end >= self.total)
        }
    }

    impl DumpState {
        fn new(
            output_dir: PathBuf,
            trace: bool,
            native_buffer_scan: bool,
            native_elf_scan: bool,
        ) -> Self {
            Self {
                output_dir,
                trace,
                native_buffer_scan,
                native_elf_scan,
                dex_cache: RwLock::new(HashMap::new()),
                ambiguous_dex: RwLock::new(HashSet::new()),
                native_elf_cache: RwLock::new(HashSet::new()),
                dex_sizes: RwLock::new(HashMap::new()),
                pending_dex: RwLock::new(HashMap::new()),
                method_records: RwLock::new(HashMap::new()),
                method_sig_cache: RwLock::new(HashMap::new()),
                maps_cache: RwLock::new(HashMap::new()),
                layout_events_seen: RwLock::new(HashSet::new()),
                jni_methods: RwLock::new(Vec::new()),
                native_buffer_budget: std::sync::Mutex::new((200, std::time::Instant::now())),
                captures_sealed: std::sync::Mutex::new(false),
            }
        }

        fn should_skip_system(&self, pid: u32, addr: u64, size: u32) -> Option<String> {
            let mut cache = self.maps_cache.write().unwrap();
            let maps = cache.entry(pid).or_default();
            maps.refresh(pid);
            if maps.range_is_exclusively_system(addr, size) {
                maps.lookup(addr).map(str::to_owned)
            } else {
                None
            }
        }

        fn handle_dex_event(&self, data: &[u8]) {
            let Some(evt) = DexEvent::parse(data) else {
                eprintln!("Dex event too short: {} bytes", data.len());
                return;
            };
            self.observe_dex(evt.pid, evt.begin, evt.size);
        }

        fn handle_dex_chunk(&self, data: &[u8]) {
            let Some(hdr) = DexChunkEvent::parse(data) else {
                eprintln!("Dex chunk event too short: {} bytes", data.len());
                return;
            };
            if !(DEX_HEADER_SIZE..=MAX_DEX_FILE_SIZE).contains(&hdr.size)
                || hdr.data_len == 0
                || hdr
                    .offset
                    .checked_add(hdr.data_len)
                    .is_none_or(|end| end > hdr.size)
            {
                return;
            }
            let key = (hdr.pid, hdr.begin);
            self.observe_dex(hdr.pid, hdr.begin, hdr.size);
            if self.ambiguous_dex.read().unwrap().contains(&key) {
                return;
            }
            let payload_start = DEX_CHUNK_HEADER_SIZE;
            let payload_end = payload_start.saturating_add(hdr.data_len as usize);
            let Some(payload) = data.get(payload_start..payload_end) else {
                eprintln!("Dex chunk payload out of bounds: {} bytes", data.len());
                return;
            };

            // A fallback read may have already assembled this DEX; ignore late
            // chunks so they don't rebuild a pending entry that never
            // re-completes (and leaves a zero-filled hole).
            let cached_match = self.dex_cache.read().unwrap().get(&key).map(|bytes| {
                bytes.get(hdr.offset as usize..(hdr.offset + hdr.data_len) as usize)
                    == Some(payload)
            });
            if let Some(matches) = cached_match {
                if !matches {
                    self.quarantine_dex(hdr.pid, hdr.begin);
                }
                return;
            }

            let maybe_complete = {
                let mut pending = self.pending_dex.write().unwrap();
                let state = pending.entry(key).or_insert_with(|| DexRecvState {
                    total: hdr.size,
                    intervals: Vec::new(),
                    buf: vec![0; hdr.size as usize],
                    last_received: std::time::Instant::now(),
                });

                let end = hdr.offset + hdr.data_len;
                let conflicts = state.intervals.iter().any(|&(start, stop)| {
                    let left = start.max(hdr.offset);
                    let right = stop.min(end);
                    left < right
                        && state.buf[left as usize..right as usize]
                            != payload[(left - hdr.offset) as usize..(right - hdr.offset) as usize]
                });
                if conflicts {
                    drop(pending);
                    self.quarantine_dex(hdr.pid, hdr.begin);
                    return;
                }

                let end = hdr.offset.saturating_add(hdr.data_len);
                if end as usize <= state.buf.len() {
                    state.buf[hdr.offset as usize..end as usize].copy_from_slice(payload);
                    state.last_received = std::time::Instant::now();
                    state.record(hdr.offset, end);
                }

                if state.is_complete() {
                    pending
                        .remove(&key)
                        .map(|state| (hdr.begin, hdr.size, state.buf))
                } else {
                    None
                }
            };

            if let Some((begin, size, bytes)) = maybe_complete {
                self.save_dex(Some(hdr.pid), begin, size, bytes);
            }
        }

        fn handle_method_event(&self, data: &[u8]) {
            let Some(hdr) = MethodEvent::parse(data) else {
                return;
            };
            let bytecode = if hdr.codeitem_size > 0 {
                data.get(
                    METHOD_EVENT_HEADER_SIZE..METHOD_EVENT_HEADER_SIZE + hdr.codeitem_size as usize,
                )
                .unwrap_or_default()
            } else {
                &[]
            };

            self.observe_dex(hdr.pid, hdr.begin, hdr.size);
            if self
                .ambiguous_dex
                .read()
                .unwrap()
                .contains(&(hdr.pid, hdr.begin))
            {
                return;
            }
            let method_name = self.method_name(hdr.pid, hdr.begin, hdr.method_index);

            if self.trace {
                if hdr.codeitem_size > 0 {
                    println!(
                        "{} (pid={}, dex=0x{:x}, method_idx={}, art_method=0x{:x}, bytecode_size={})",
                        method_name,
                        hdr.pid,
                        hdr.begin,
                        hdr.method_index,
                        hdr.art_method_ptr,
                        hdr.codeitem_size
                    );
                } else {
                    println!(
                        "{} (pid={}, dex=0x{:x}, method_idx={}, art_method=0x{:x})",
                        method_name, hdr.pid, hdr.begin, hdr.method_index, hdr.art_method_ptr
                    );
                }
            }

            if !bytecode.is_empty() {
                let record = MethodCodeRecord {
                    name: method_name,
                    method_idx: hdr.method_index,
                    code: hex::encode(bytecode),
                };
                self.method_records
                    .write()
                    .unwrap()
                    .entry((hdr.pid, hdr.begin))
                    .or_default()
                    .push(record);
            }
        }

        fn handle_read_failure(&self, data: &[u8]) {
            let Some(evt) = ReadFailureEvent::parse(data) else {
                eprintln!("Read failure event too short: {} bytes", data.len());
                return;
            };
            if !shutdown::keep_running() {
                return;
            }
            // process_vm_readv needs the process TGID (the BPF side already
            // emits it); also clear any TBI/PAC top-byte tag on the address.
            let begin = evt.begin & 0x00ff_ffff_ffff_ffff;
            if !(DEX_HEADER_SIZE..=MAX_DEX_FILE_SIZE).contains(&evt.size) {
                eprintln!(
                    "[dex-fallback] skip dex 0x{begin:x}: unreasonable size {} (pid={})",
                    evt.size, evt.pid
                );
                return;
            }
            // The fallback (or a chunk path) may have already assembled it.
            self.observe_dex(evt.pid, begin, evt.size);
            if self
                .dex_cache
                .read()
                .unwrap()
                .contains_key(&(evt.pid, begin))
                || self
                    .ambiguous_dex
                    .read()
                    .unwrap()
                    .contains(&(evt.pid, begin))
            {
                return;
            }
            // Expected path: bpf_probe_read_user can't fault in pages, so any DEX
            // page that isn't resident yet routes through the userspace fallback.
            // Only surface it under --trace; failures of the fallback itself stay loud.
            if self.trace {
                eprintln!(
                    "[~] dex 0x{begin:x} offset {} not resident at probe time (pid={}); fetching via process_vm_readv",
                    evt.failed_offset, evt.pid
                );
            }
            let (mut buf, got) = read_remote_range(evt.pid, begin, evt.size);
            if got == 0 {
                eprintln!(
                    "process_vm_readv failed for dex 0x{begin:x} (pid={}, size={})",
                    evt.pid, evt.size
                );
                return;
            }
            // Prefer the DEX header's file_size once a valid magic is present, so
            // the dumped length matches what tools expect even when the event
            // size was off.
            let mut want = evt.size;
            if buf.len() >= DEX_HEADER_SIZE_OFFSET && buf.starts_with(b"dex\n") {
                if let Some(hdr_size) = le32(&buf, DEX_HEADER_FILE_SIZE_OFFSET) {
                    if (DEX_HEADER_SIZE..=MAX_DEX_FILE_SIZE).contains(&hdr_size) {
                        want = hdr_size;
                    }
                }
            }
            if buf.len() < want as usize {
                let need = want as usize - buf.len();
                let (extra, extra_got) =
                    read_remote_range(evt.pid, begin + buf.len() as u64, need as u32);
                if extra_got < need {
                    // Never publish a truncated image: a complete header with a
                    // hole in the middle would otherwise pass header validation.
                    eprintln!(
                        "[dex-fallback] incomplete dex 0x{begin:x}: {}/{} bytes (pid={})",
                        buf.len() + extra_got,
                        want,
                        evt.pid
                    );
                    return;
                }
                buf.extend_from_slice(&extra[..need]);
            }
            buf.truncate(want as usize);
            self.pending_dex.write().unwrap().remove(&(evt.pid, begin));
            self.save_dex(Some(evt.pid), begin, want, buf);
        }

        fn handle_layout_debug_event(&self, data: &[u8]) {
            let Some(evt) = LayoutDebugEvent::parse(data) else {
                eprintln!("Layout debug event too short: {} bytes", data.len());
                return;
            };
            if !shutdown::keep_running() {
                return;
            }
            let identity = if evt.begin != 0 {
                evt.begin
            } else if evt.code_item_ptr != 0 {
                evt.code_item_ptr
            } else {
                evt.art_method_ptr
            };
            if !self
                .layout_events_seen
                .write()
                .unwrap()
                .insert((evt.pid, identity, evt.reason, evt.source))
            {
                return;
            }
            if self.trace {
                println!(
                    "layout event pid={} art_method=0x{:x} code_item=0x{:x} begin=0x{:x} size={} reason={} source={}",
                    evt.pid,
                    evt.art_method_ptr,
                    evt.code_item_ptr,
                    evt.begin,
                    evt.size,
                    evt.reason,
                    evt.source
                );
            }
            if evt.code_item_ptr == 0 {
                return;
            }
            match dump_dex_from_code_item(evt.pid, evt.code_item_ptr) {
                Ok(Some((begin, size, bytes))) => self.save_dex(Some(evt.pid), begin, size, bytes),
                Ok(None) => {
                    if self.trace {
                        eprintln!(
                            "code item fallback did not find dex header for pid={} code_item=0x{:x}",
                            evt.pid, evt.code_item_ptr
                        );
                    }
                }
                Err(err) => eprintln!(
                    "code item fallback failed for pid={} code_item=0x{:x}: {err:#}",
                    evt.pid, evt.code_item_ptr
                ),
            }
        }

        fn handle_native_buffer_event(&self, data: &[u8]) {
            let Some(evt) = NativeBufferEvent::parse(data) else {
                eprintln!("Native buffer event too short: {} bytes", data.len());
                return;
            };
            if !shutdown::keep_running() {
                return;
            }
            if self.trace {
                println!(
                    "native buffer event pid={} addr=0x{:x} size=0x{:x} source={} prot=0x{:x} flags=0x{:x}",
                    evt.pid, evt.addr, evt.size, evt.source, evt.prot, evt.flags
                );
            }
            // Rate limit: max 200 events/second (global, not per-PID)
            {
                use std::time::Duration;
                let mut budget = self.native_buffer_budget.lock().unwrap();
                if budget.1.elapsed() > Duration::from_secs(1) {
                    *budget = (200, std::time::Instant::now());
                }
                if budget.0 == 0 {
                    if self.trace {
                        println!("[native-buffer] rate limit hit, skipping event");
                    }
                    return;
                }
                budget.0 -= 1;
            }
            if self.native_buffer_scan {
                match dump_dex_from_native_buffer(evt.pid, evt.addr, evt.size) {
                    Ok(found) => {
                        for (begin, size, bytes) in found {
                            self.save_dex(Some(evt.pid), begin, size, bytes);
                        }
                    }
                    Err(err) => {
                        if self.trace {
                            eprintln!(
                                "native buffer scan failed for pid={} addr=0x{:x} size=0x{:x}: {err:#}",
                                evt.pid, evt.addr, evt.size
                            );
                        }
                    }
                }
            }
            if self.native_elf_scan && evt.may_contain_executable_mapping() {
                match dump_native_elf_from_event(evt.pid, evt.addr, evt.size) {
                    Ok(Some((base, size, bytes))) => {
                        self.save_native_elf(evt.pid, base, size, bytes)
                    }
                    Ok(None) => {}
                    Err(err) => {
                        if self.trace {
                            eprintln!(
                                "native ELF scan failed for pid={} addr=0x{:x} size=0x{:x}: {err:#}",
                                evt.pid, evt.addr, evt.size
                            );
                        }
                    }
                }
            }
        }

        fn save_native_elf(&self, pid: u32, base: u64, size: u64, bytes: Vec<u8>) {
            {
                let mut cache = self.native_elf_cache.write().unwrap();
                if !cache.insert((pid, base)) {
                    return;
                }
            }
            let dir = self.output_dir.join("native_elf");
            if let Err(err) = fs::create_dir_all(&dir) {
                eprintln!("failed to create {}: {err}", dir.display());
                return;
            }
            let file_name = dir.join(format!("elf_pid{pid}_{base:x}_{size:x}.so"));
            match fs::write(&file_name, &bytes) {
                Ok(()) => println!(
                    "[+] native ELF candidate saved: {} (base=0x{base:x}, size=0x{size:x})",
                    file_name.display()
                ),
                Err(err) => eprintln!("failed to write {}: {err}", file_name.display()),
            }
        }

        fn observe_dex(&self, pid: u32, begin: u64, size: u32) {
            if !(DEX_HEADER_SIZE..=MAX_DEX_FILE_SIZE).contains(&size) {
                self.quarantine_dex(pid, begin);
                return;
            }
            let previous = self.dex_sizes.write().unwrap().insert((pid, begin), size);
            if previous.is_some_and(|old| old != size) {
                self.quarantine_dex(pid, begin);
            }
        }

        fn quarantine_dex(&self, pid: u32, begin: u64) {
            if self.ambiguous_dex.write().unwrap().insert((pid, begin)) {
                eprintln!("[!] DEX identity changed at pid={pid} begin=0x{begin:x}; bytecode association disabled for this address");
            }
            self.pending_dex.write().unwrap().remove(&(pid, begin));
            self.method_records.write().unwrap().remove(&(pid, begin));
            self.method_sig_cache
                .write()
                .unwrap()
                .retain(|(p, b, _), _| (*p, *b) != (pid, begin));
        }

        fn save_dex(&self, pid: Option<u32>, begin: u64, size: u32, bytes: Vec<u8>) {
            let sealed = self.captures_sealed.lock().unwrap();
            if *sealed {
                return;
            }
            if let Some(pid) = pid {
                if let Some(path) = self.should_skip_system(pid, begin, size) {
                    if self.trace {
                        eprintln!("[~] skip system dex 0x{begin:x} pid={pid} path={path}");
                    }
                    return;
                }
            }
            // Validate before taking any lock so parsing a large dex can't
            // block the other event handlers.
            if let Err(err) = DexParser::new(&bytes) {
                // Skip writing malformed dex so the fix stage stays clean
                // and we don't leave half-truncated files on disk. CompactDex
                // gets its own line so it doesn't read as a corruption bug.
                match err {
                    DexError::CompactDex => {
                        eprintln!("Skip CompactDex 0x{begin:x} ({} bytes): {err}", bytes.len())
                    }
                    _ => eprintln!(
                        "Skip malformed dex 0x{begin:x} ({} bytes): {err}",
                        bytes.len()
                    ),
                }
                return;
            }
            let Some(pid) = pid else { return };
            let key = (pid, begin);
            self.observe_dex(pid, begin, size);
            let hash = Self::dex_content_hash(&bytes);
            let mut cache = self.dex_cache.write().unwrap();
            if let Some(previous) = cache.get(&key) {
                if previous == &bytes {
                    return;
                }
                self.quarantine_dex(pid, begin);
            }
            let ambiguous = self.ambiguous_dex.read().unwrap().contains(&key);
            let stem = if ambiguous {
                format!("dex_{pid:x}_{begin:x}_{}_{size:x}", hex::encode(hash))
            } else {
                format!("dex_{pid:x}_{begin:x}_{size:x}")
            };
            let file_name = self.output_dir.join(format!("{stem}.dex"));
            match fs::write(&file_name, &bytes) {
                Ok(()) => {
                    self.pending_dex.write().unwrap().remove(&key);
                    self.method_sig_cache
                        .write()
                        .unwrap()
                        .retain(|(p, b, _), _| (*p, *b) != key);
                    cache.insert(key, bytes);
                    println!("Dex file saved to {}, size {}", file_name.display(), size);
                }
                Err(err) => eprintln!("Write dexData failed for {}: {err}", file_name.display()),
            }
        }

        fn dex_content_hash(bytes: &[u8]) -> [u8; 20] {
            let mut sha1 = Sha1::new();
            sha1.update(bytes);
            sha1.finalize().into()
        }

        fn handle_jni_event(&self, data: &[u8]) {
            let Some(evt) = JniMethodEvent::parse(data) else {
                return;
            };
            if evt.name.is_empty() {
                return;
            }
            self.jni_methods.write().unwrap().push(JniMethod {
                pid: evt.pid,
                fn_ptr: evt.fn_ptr,
                name: evt.name,
                sig: evt.sig,
            });
        }

        /// Resolves each captured JNI fn_ptr to a module-relative offset and
        /// writes per-module `jni_symbols_<module>.txt` (plus a raw dump) under
        /// the output dir, ready to feed to `fixso --symbols`.
        fn write_jni_symbols(&self) {
            use std::fmt::Write;
            let methods = self.jni_methods.read().unwrap().clone();
            if methods.is_empty() {
                return;
            }

            let mut mod_cache: HashMap<u32, Vec<crate::so::SoModule>> = HashMap::new();
            let mut per_mod: HashMap<String, String> = HashMap::new();
            let mut raw = String::new();
            let mut seen: HashSet<(u32, u64)> = HashSet::new();

            for m in &methods {
                if !seen.insert((m.pid, m.fn_ptr)) {
                    continue;
                }
                let _ = writeln!(raw, "{} 0x{:x} {} {}", m.pid, m.fn_ptr, m.name, m.sig);
                let mods = mod_cache
                    .entry(m.pid)
                    .or_insert_with(|| modules_for_pid(m.pid));
                for md in mods.iter() {
                    if m.fn_ptr >= md.base && m.fn_ptr < md.end {
                        let entry = per_mod.entry(md.name.clone()).or_default();
                        let _ = writeln!(entry, "0x{:x} {}", m.fn_ptr - md.base, m.name);
                        break;
                    }
                }
            }

            let raw_path = self.output_dir.join("jni_symbols_raw.txt");
            if let Err(err) = fs::write(&raw_path, raw.as_bytes()) {
                eprintln!("[jni] write {} failed: {err}", raw_path.display());
            }
            for (name, body) in &per_mod {
                let path = self.output_dir.join(format!(
                    "jni_symbols_{}.txt",
                    crate::so::sanitize_so_name(name)
                ));
                if let Err(err) = fs::write(&path, body.as_bytes()) {
                    eprintln!("[jni] write {} failed: {err}", path.display());
                }
            }
            println!(
                "[+] Captured {} JNI method(s) across {} module(s); wrote jni_symbols_*.txt under {} (feed to: fixso --symbols)",
                seen.len(),
                per_mod.len(),
                self.output_dir.display()
            );
        }

        fn method_name(&self, pid: u32, begin: u64, method_idx: u32) -> String {
            if let Some(cached) = self
                .method_sig_cache
                .read()
                .unwrap()
                .get(&(pid, begin, method_idx))
                .cloned()
            {
                return cached;
            }

            let name = self
                .dex_cache
                .read()
                .unwrap()
                .get(&(pid, begin))
                .and_then(|dex| DexParser::new(dex).ok())
                .and_then(|parser| parser.get_method_info(method_idx).ok())
                .map(|method| method.pretty_method())
                .unwrap_or_else(|| format!("method_idx_{method_idx}"));

            self.method_sig_cache
                .write()
                .unwrap()
                .insert((pid, begin, method_idx), name.clone());
            name
        }

        fn flush_json(&self) -> Result<()> {
            let records_by_dex = {
                let mut records = self.method_records.write().unwrap();
                std::mem::take(&mut *records)
            };

            for ((pid, begin), records) in records_by_dex {
                if self.ambiguous_dex.read().unwrap().contains(&(pid, begin)) {
                    continue;
                }
                if records.is_empty() {
                    continue;
                }
                let size = self
                    .dex_cache
                    .read()
                    .unwrap()
                    .get(&(pid, begin))
                    .map(|dex| dex.len() as u32);
                // Without a real size we'd write `dex_<begin>_0_code.json`
                // and the fix stage would never find a matching DEX, which
                // both pollutes the output dir and is misleading. Skip these
                // — they only happen when method events arrived but the DEX
                // body was never captured.
                let Some(size) = size else {
                    eprintln!(
                        "[!] flush_json: skipping dex_{begin:x} ({} records) — no DEX body captured",
                        records.len()
                    );
                    continue;
                };
                let file_name = self
                    .output_dir
                    .join(format!("dex_{pid:x}_{begin:x}_{size:x}_code.json"));
                let file = fs::File::create(&file_name)
                    .with_context(|| format!("failed to create {}", file_name.display()))?;
                serde_json::to_writer_pretty(file, &records)
                    .with_context(|| format!("failed to write {}", file_name.display()))?;
                println!(
                    "Saved code records to {} ({} entries)",
                    file_name.display(),
                    records.len()
                );
            }
            Ok(())
        }

        fn scan_uid_maps_once(&self, uid: u32) -> usize {
            match scan_uid_maps(uid, self.trace) {
                Ok(found) => {
                    let count = found.len();
                    for (pid, begin, size, bytes) in found {
                        self.save_dex(Some(pid), begin, size, bytes);
                    }
                    count
                }
                Err(err) => {
                    if self.trace {
                        eprintln!("maps scan skipped: {err:#}");
                    }
                    0
                }
            }
        }

        fn save_scanned_dexes(&self, pid: Option<u32>, dexes: Vec<(u64, u32, Vec<u8>)>) {
            for (begin, size, bytes) in dexes {
                self.save_dex(pid, begin, size, bytes);
            }
        }

        fn spawn_maps_scan(self: &Arc<Self>, uid: u32, pid: Option<u32>) -> thread::JoinHandle<()> {
            let state = Arc::clone(self);
            thread::spawn(move || match pid {
                Some(pid) => match scan_process_maps(pid) {
                    Ok(dexes) => state.save_scanned_dexes(Some(pid), dexes),
                    Err(err) => {
                        if state.trace {
                            eprintln!("maps scan failed for pid {pid}: {err:#}");
                        }
                    }
                },
                None => {
                    // When dumping by package/UID the process often starts
                    // after probes are attached. A single eager scan races
                    // that cold start and can observe only the shell before
                    // secondary DEX mappings appear. Rescan through a short
                    // startup window; content hashes make repeats cheap to
                    // discard at save time.
                    for _ in 0..8 {
                        if !shutdown::keep_running() {
                            break;
                        }
                        state.scan_uid_maps_once(uid);
                        thread::sleep(Duration::from_secs(2));
                    }
                }
            })
        }
    }

    pub fn run(config: DumpConfig) -> Result<()> {
        fs::create_dir_all(&config.out).with_context(|| {
            format!("failed to create output directory {}", config.out.display())
        })?;

        let targets =
            art::find_art_offsets(&config.libart, config.execute_offset, config.nterp_offset)
                .with_context(|| {
                    format!(
                        "failed to locate ART hook targets in {}",
                        config.libart.display()
                    )
                })?;
        print_target("Execute", targets.execute);
        print_target("ExecuteNterpImpl", targets.execute_nterp);
        print_target(
            "ExecuteNterpWithClinitImpl",
            targets.execute_nterp_with_clinit,
        );
        print_target("VerifyClass", targets.verify_class);
        print_target("DexFile::DexFile", targets.dex_file_ctor);
        print_target("ClassLinker::RegisterDexFile", targets.register_dex_file);
        println!(
            "[+] nterp_op_invoke_* pattern targets: {}",
            targets.nterp_invoke_addrs.len()
        );
        let runtime_layout = match config.runtime_layout {
            Some(layout) => layout,
            None => art::resolve_runtime_layout(&config.libart).with_context(|| {
                format!(
                    "failed to resolve ART layout for {}",
                    config.libart.display()
                )
            })?,
        };
        println!("[+] ART runtime layout: {}", runtime_layout.summary());
        println!(
            "[+] CodeItem fallback: {}",
            if config.code_item_fallback {
                "enabled"
            } else {
                "disabled"
            }
        );
        println!(
            "[+] Native buffer scan: {}",
            if config.native_buffer_scan {
                "enabled"
            } else {
                "disabled"
            }
        );
        println!(
            "[+] Native ELF scan: {}",
            if config.native_elf_scan {
                "enabled (experimental)"
            } else {
                "disabled"
            }
        );
        println!("[+] Probe mode: {}", config.probe_mode.label());

        if !config.probe_mode.uses_bpf() {
            if !config.maps_scan {
                anyhow::bail!("--probe-mode maps-only requires maps scan; remove --no-maps-scan");
            }
            println!("[+] maps-only mode: no uprobes will be attached");
            install_signal_handlers();
            let state = DumpState::new(
                config.out.clone(),
                config.trace,
                config.native_buffer_scan,
                false,
            );
            if let Some(pid) = config.pid {
                match scan_process_maps(pid) {
                    Ok(dexes) => state.save_scanned_dexes(Some(pid), dexes),
                    Err(err) => eprintln!("maps scan failed for pid {pid}: {err:#}"),
                }
            } else {
                state.scan_uid_maps_once(config.uid);
            }
            state.flush_json()?;
            if config.auto_fix {
                println!("[+] Auto-fixing DEX files...");
                fix::repair_directory(
                    &config.out,
                    None,
                    fix::FixOptions {
                        force_mismatch: false,
                        dedup: true,
                    },
                )
                .context("automatic DEX repair failed")?;
            }
            println!("DexDumper stopped");
            return Ok(());
        }

        let asset_btf = load_asset_btf();
        let mut loader = EbpfLoader::new();
        if let Some(btf) = asset_btf.as_ref() {
            loader.btf(Some(btf));
        }
        bump_memlock_rlimit();
        let mut ebpf = loader
            .load(BPF_OBJECT)
            .context("failed to load eBPF object")?;

        let native_probe_events_enabled = config.native_buffer_scan || config.native_elf_scan;
        let mut config_map: AyaHashMap<&mut MapData, u32, BpfConfig> =
            AyaHashMap::try_from(ebpf.map_mut("config_map").context("config_map not found")?)?;
        config_map.insert(
            0,
            BpfConfig {
                uid: config.uid,
                pid: config.pid.map(|p| p as i32).unwrap_or(-1),
                code_item_fallback: u32::from(config.code_item_fallback),
                debug_layout: u32::from(config.debug_layout),
                native_buffer_scan: u32::from(native_probe_events_enabled),
                reserved: 0,
            },
            0,
        )?;
        let mut layout_map: AyaHashMap<&mut MapData, u32, art::ArtRuntimeLayout> =
            AyaHashMap::try_from(
                ebpf.map_mut("art_layout_map")
                    .context("art_layout_map not found")?,
            )?;
        layout_map.insert(0, runtime_layout, 0)?;
        println!("[+] Filtering on uid {}", config.uid);

        let mut attached_art = 0usize;
        if config.probe_mode.attaches_interpreter() {
            if let Some(target) = targets.execute {
                attach_probe(
                    &mut ebpf,
                    "uprobe_libart_execute",
                    &config.libart,
                    target.addr,
                )
                .context("failed to attach Execute uprobe")?;
                attached_art += 1;
            }
            if let Some(target) = targets.execute_nterp {
                attach_probe(
                    &mut ebpf,
                    "uprobe_libart_executeNterpImpl",
                    &config.libart,
                    target.addr,
                )
                .context("failed to attach ExecuteNterpImpl uprobe")?;
                attached_art += 1;
            }
            if let Some(target) = targets.execute_nterp_with_clinit {
                attach_probe(
                    &mut ebpf,
                    "uprobe_libart_executeNterpImpl",
                    &config.libart,
                    target.addr,
                )
                .context("failed to attach ExecuteNterpWithClinitImpl uprobe")?;
                attached_art += 1;
            }

            for target in targets.nterp_invoke_addrs {
                if let Err(err) = attach_probe(
                    &mut ebpf,
                    "uprobe_libart_nterpOpInvoke",
                    &config.libart,
                    target.addr,
                ) {
                    eprintln!(
                        "[-] failed to attach nterp_op_invoke_* at 0x{:x}: {err:#}",
                        target.addr
                    );
                }
            }
        }
        if config.probe_mode.attaches_lifecycle() {
            if let Some(target) = targets.dex_file_ctor {
                if let Err(err) = attach_probe(
                    &mut ebpf,
                    "uprobe_libart_dexFileCtor",
                    &config.libart,
                    target.addr,
                ) {
                    eprintln!(
                        "[-] failed to attach DexFile::DexFile at 0x{:x}: {err:#}",
                        target.addr
                    );
                } else {
                    attached_art += 1;
                }
            }
            if let Some(target) = targets.register_dex_file {
                if let Err(err) = attach_probe(
                    &mut ebpf,
                    "uprobe_libart_registerDexFile",
                    &config.libart,
                    target.addr,
                ) {
                    eprintln!(
                        "[-] failed to attach RegisterDexFile at 0x{:x}: {err:#}",
                        target.addr
                    );
                } else {
                    attached_art += 1;
                }
            }
            // Extra DexFile discovery path: VerifyClass hands us a DexFile*
            // even on ROMs where the DexFile constructor is inlined. Garbage
            // pointers are filtered out by the size/magic checks in BPF.
            if let Some(target) = targets.verify_class {
                if let Err(err) = attach_probe(
                    &mut ebpf,
                    "uprobe_libart_verifyClass",
                    &config.libart,
                    target.addr,
                ) {
                    eprintln!(
                        "[-] failed to attach VerifyClass at 0x{:x}: {err:#}",
                        target.addr
                    );
                } else {
                    attached_art += 1;
                }
            }
            // JNI RegisterNatives: recover names for dynamically-registered
            // native methods. Best-effort — skipped when the offset can't be
            // located (symbol, or string xref on stripped ART).
            match art::find_register_natives_offset(&config.libart, config.register_natives_offset)
            {
                Some(addr) => match attach_probe(
                    &mut ebpf,
                    "uprobe_libart_registerNatives",
                    &config.libart,
                    addr,
                ) {
                    Ok(()) => {
                        attached_art += 1;
                        println!("[+] JNI RegisterNatives hook enabled (libart offset 0x{addr:x})");
                    }
                    Err(err) => {
                        eprintln!("[-] failed to attach RegisterNatives at 0x{addr:x}: {err:#}")
                    }
                },
                None => {
                    println!("[-] RegisterNatives offset not found in libart; JNI name recovery disabled")
                }
            }
        }
        if attached_art == 0 {
            anyhow::bail!(
                "no ART uprobe was attached for probe mode {}",
                config.probe_mode.label()
            );
        }

        if native_probe_events_enabled && config.probe_mode.attaches_native_buffer() {
            if let Some(libc_path) = resolve_libc_path(config.libc.as_deref()) {
                attach_native_buffer_probes(&mut ebpf, &libc_path);
            } else {
                eprintln!("[-] libc not found; native scan disabled");
            }
        } else if native_probe_events_enabled && !config.probe_mode.attaches_native_buffer() {
            println!(
                "[+] Native probes skipped by probe mode {}",
                config.probe_mode.label()
            );
        }

        install_signal_handlers();

        let state = Arc::new(DumpState::new(
            config.out.clone(),
            config.trace,
            config.native_buffer_scan,
            config.native_elf_scan,
        ));
        // Detach the maps-scan thread on purpose: joining it would block shutdown
        // when an in-flight read_remote_mem on a multi-MB region can't be interrupted.
        // The thread polls keep_running() between regions/pages and exits soon after
        // the first Ctrl+C; whatever is left in flight gets reaped on process exit.
        if config.maps_scan {
            let _ = state.spawn_maps_scan(config.uid, config.pid);
        }

        let mut events =
            RingBuf::try_from(ebpf.take_map("events").context("events map not found")?)?;
        let mut method_events = RingBuf::try_from(
            ebpf.take_map("method_events")
                .context("method_events map not found")?,
        )?;
        let mut dex_chunks = RingBuf::try_from(
            ebpf.take_map("dex_chunks")
                .context("dex_chunks map not found")?,
        )?;
        let mut read_failures = RingBuf::try_from(
            ebpf.take_map("read_failures")
                .context("read_failures map not found")?,
        )?;
        let mut layout_debug_events = RingBuf::try_from(
            ebpf.take_map("layout_debug_events")
                .context("layout_debug_events map not found")?,
        )?;
        let mut native_buffer_events = RingBuf::try_from(
            ebpf.take_map("native_buffer_events")
                .context("native_buffer_events map not found")?,
        )?;
        let mut jni_events = RingBuf::try_from(
            ebpf.take_map("jni_events")
                .context("jni_events map not found")?,
        )?;

        println!("eBPF DexDumper started successfully");
        while shutdown::keep_running() {
            drain_ring(&mut events, |data| state.handle_dex_event(data));
            drain_ring(&mut method_events, |data| state.handle_method_event(data));
            drain_ring(&mut dex_chunks, |data| state.handle_dex_chunk(data));
            drain_ring(&mut read_failures, |data| state.handle_read_failure(data));
            drain_ring(&mut layout_debug_events, |data| {
                state.handle_layout_debug_event(data)
            });
            drain_ring(&mut native_buffer_events, |data| {
                state.handle_native_buffer_event(data)
            });
            drain_ring(&mut jni_events, |data| state.handle_jni_event(data));

            // Clean up stale pending_dex entries (30s timeout)
            {
                use std::time::Duration;
                let mut pending = state.pending_dex.write().unwrap();
                let before = pending.len();
                pending.retain(|_, st| st.last_received.elapsed() < Duration::from_secs(30));
                let removed = before - pending.len();
                if removed > 0 && state.trace {
                    println!("[pending-dex] cleaned up {} stale entries", removed);
                }
            }
            thread::sleep(Duration::from_millis(50));
        }

        println!("Stopping eBPF DexDumper");
        // Detach all uprobes before the post-loop drain so the ring buffers stop
        // growing. Without this, busy ART processes can refill the rings as fast
        // as we drain them, livelocking shutdown.
        drop(ebpf);
        drain_final_ring(&mut events, |data| state.handle_dex_event(data));
        drain_final_ring(&mut method_events, |data| state.handle_method_event(data));
        drain_final_ring(&mut dex_chunks, |data| state.handle_dex_chunk(data));
        drain_final_ring(&mut read_failures, |data| state.handle_read_failure(data));
        drain_final_ring(&mut layout_debug_events, |data| {
            state.handle_layout_debug_event(data)
        });
        drain_final_ring(&mut native_buffer_events, |data| {
            state.handle_native_buffer_event(data)
        });
        drain_final_ring(&mut jni_events, |data| state.handle_jni_event(data));
        *state.captures_sealed.lock().unwrap() = true;
        state.write_jni_symbols();
        state.flush_json()?;
        if config.auto_fix {
            println!("[+] Auto-fixing DEX files... (press Ctrl+C again to skip)");
            fix::repair_directory(
                &config.out,
                None,
                fix::FixOptions {
                    force_mismatch: false,
                    dedup: true,
                },
            )
            .context("automatic DEX repair failed")?;
        }
        println!("DexDumper stopped");
        Ok(())
    }

    fn attach_probe(
        ebpf: &mut aya::Ebpf,
        program_name: &str,
        target: &std::path::Path,
        offset: u64,
    ) -> Result<()> {
        let program: &mut UProbe = ebpf
            .program_mut(program_name)
            .with_context(|| format!("{program_name} not found"))?
            .try_into()?;
        match program.load() {
            Ok(()) | Err(ProgramError::AlreadyLoaded) => {}
            Err(err) => return Err(err.into()),
        }
        program.attach(None, offset, target, None)?;
        Ok(())
    }

    fn attach_native_buffer_probes(ebpf: &mut aya::Ebpf, libc_path: &std::path::Path) {
        let probes = [
            (
                "memcpy",
                "uprobe_libc_memcpy",
                Some("uretprobe_libc_memcpy"),
            ),
            (
                "memmove",
                "uprobe_libc_memmove",
                Some("uretprobe_libc_memmove"),
            ),
            ("mmap", "uprobe_libc_mmap", Some("uretprobe_libc_mmap")),
            ("mmap64", "uprobe_libc_mmap", Some("uretprobe_libc_mmap")),
            ("mprotect", "uprobe_libc_mprotect", None),
        ];
        let mut attached = 0usize;
        for (symbol, entry_program, ret_program) in probes {
            let Some(offset) = find_elf_symbol(libc_path, symbol) else {
                continue;
            };
            let entry_result = attach_probe(ebpf, entry_program, libc_path, offset);
            match entry_result {
                Ok(()) => attached += 1,
                Err(err) => {
                    eprintln!(
                        "[-] failed to attach native probe {entry_program}:{symbol} at 0x{offset:x}: {err:#}"
                    );
                    continue;
                }
            }
            if let Some(ret_program) = ret_program {
                if let Err(err) = attach_probe(ebpf, ret_program, libc_path, offset) {
                    eprintln!(
                        "[-] failed to attach native retprobe {ret_program}:{symbol} at 0x{offset:x}: {err:#}"
                    );
                }
            }
        }
        println!(
            "[+] Native libc probes attached: {} ({})",
            attached,
            libc_path.display()
        );
    }

    fn resolve_libc_path(explicit: Option<&std::path::Path>) -> Option<PathBuf> {
        if let Some(path) = explicit {
            if path.exists() {
                return Some(path.to_path_buf());
            }
            eprintln!("[-] requested libc path does not exist: {}", path.display());
            return None;
        }
        [
            "/apex/com.android.runtime/lib64/bionic/libc.so",
            "/system/lib64/libc.so",
            "/apex/com.android.runtime/lib/bionic/libc.so",
            "/system/lib/libc.so",
        ]
        .iter()
        .map(PathBuf::from)
        .find(|path| path.exists())
    }

    fn find_elf_symbol(path: &std::path::Path, name: &str) -> Option<u64> {
        use object::{Object, ObjectSymbol};
        let bytes = fs::read(path).ok()?;
        let file = object::File::parse(bytes.as_slice()).ok()?;
        for symbol in file.dynamic_symbols().chain(file.symbols()) {
            if symbol.is_definition() && symbol.name().ok() == Some(name) {
                return Some(symbol.address());
            }
        }
        None
    }

    /// Reads `len` bytes at `base` from `pid`. Tries one contiguous
    /// `process_vm_readv`; on a short read it falls back to page-sized reads so
    /// a single unreadable hole doesn't abandon the whole DEX. Returns the
    /// buffer (zero-filled where unread) and how many bytes were populated.
    fn read_remote_range(pid: u32, base: u64, len: u32) -> (Vec<u8>, usize) {
        if len == 0 {
            return (Vec::new(), 0);
        }
        if let Ok(buf) = read_remote_mem(pid, base, len) {
            if buf.len() == len as usize {
                return (buf, len as usize);
            }
        }
        let mut buf = vec![0u8; len as usize];
        let mut total = 0;
        let mut off = 0usize;
        while off < buf.len() {
            let chunk = DEX_READ_CHUNK.min(buf.len() - off);
            if let Ok(page) = read_remote_mem(pid, base + off as u64, chunk as u32) {
                if page.len() == chunk {
                    buf[off..off + chunk].copy_from_slice(&page);
                    total += chunk;
                }
            }
            off += DEX_READ_CHUNK;
        }
        (buf, total)
    }

    /// Lists the native modules mapped into `pid`, merging each library's
    /// segments (and anonymous ELF images) so a JNI fn_ptr can be resolved to a
    /// module-relative offset. Reuses the `so` module's grouping logic with a
    /// process_vm_readv-backed ELF-magic probe.
    fn modules_for_pid(pid: u32) -> Vec<crate::so::SoModule> {
        let Ok(content) = fs::read_to_string(format!("/proc/{pid}/maps")) else {
            return Vec::new();
        };
        let entries = crate::so::parse_map_entries(&content);
        crate::so::group_so_modules(&entries, None, true, true, &|addr| {
            read_remote_mem(pid, addr, 4)
                .map(|b| b.starts_with(b"\x7fELF"))
                .unwrap_or(false)
        })
    }

    const DRAIN_BATCH_LIMIT: usize = 1024;

    fn drain_final_ring<T: std::borrow::Borrow<MapData>, F: FnMut(&[u8])>(
        ring: &mut RingBuf<T>,
        mut handler: F,
    ) {
        // Producers are detached; drain all backlog unless a second signal
        // explicitly interrupts finalization.
        super::drain_until_idle(
            || {
                let Some(item) = ring.next() else {
                    return false;
                };
                handler(&item);
                true
            },
            shutdown::keep_finalizing,
        );
    }

    fn drain_ring<T: std::borrow::Borrow<MapData>, F: FnMut(&[u8])>(
        ring: &mut RingBuf<T>,
        mut handler: F,
    ) {
        // Cap per-call work so a high event rate can't livelock the main loop and
        // hide the keep_running() check between iterations.
        for _ in 0..DRAIN_BATCH_LIMIT {
            let Some(item) = ring.next() else {
                return;
            };
            handler(&item);
        }
    }

    fn print_target(name: &str, target: Option<art::ResolvedTarget>) {
        match target {
            Some(target) => println!("[+] {name}: 0x{:x} ({})", target.addr, target.source),
            None => println!("[-] {name}: not found"),
        }
    }

    fn load_asset_btf() -> Option<Btf> {
        if std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
            return None;
        }

        let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        let asset = if release.contains("rockchip") {
            include_bytes!("../assets/rock5b-5.10-arm64_min.btf").as_slice()
        } else {
            include_bytes!("../assets/a12-5.10-arm64_min.btf").as_slice()
        };

        match Btf::parse(asset, Endianness::Little) {
            Ok(btf) => {
                if release.contains("rockchip") {
                    println!("[+] Loaded BTF spec from rock5b-5.10-arm64_min.btf");
                } else {
                    println!("[+] Loaded BTF spec from a12-5.10-arm64_min.btf");
                }
                Some(btf)
            }
            Err(err) => {
                eprintln!("[!] Failed to parse embedded BTF spec: {err}");
                None
            }
        }
    }

    fn bump_memlock_rlimit() {
        let rlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
        if ret != 0 {
            eprintln!(
                "[!] Failed to raise RLIMIT_MEMLOCK: {}",
                std::io::Error::last_os_error()
            );
        }
    }

    fn install_signal_handlers() {
        unsafe {
            libc::signal(libc::SIGINT, signal_handler as *const () as usize);
            libc::signal(libc::SIGTERM, signal_handler as *const () as usize);
            libc::signal(libc::SIGHUP, signal_handler as *const () as usize);
            libc::signal(libc::SIGQUIT, signal_handler as *const () as usize);
        }
    }

    extern "C" fn signal_handler(_: libc::c_int) {
        shutdown::request_stop();
    }

    #[derive(Clone, Copy, Debug)]
    struct DexEvent {
        begin: u64,
        pid: u32,
        size: u32,
    }

    impl DexEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            Some(Self {
                begin: le64(data, 0)?,
                pid: le32(data, 8)?,
                size: le32(data, 12)?,
            })
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct DexChunkEvent {
        begin: u64,
        pid: u32,
        size: u32,
        offset: u32,
        data_len: u32,
    }

    impl DexChunkEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < DEX_CHUNK_HEADER_SIZE {
                return None;
            }
            Some(Self {
                begin: le64(data, 0)?,
                pid: le32(data, 8)?,
                size: le32(data, 12)?,
                offset: le32(data, 16)?,
                data_len: le32(data, 20)?,
            })
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct MethodEvent {
        begin: u64,
        pid: u32,
        size: u32,
        art_method_ptr: u64,
        method_index: u32,
        codeitem_size: u32,
    }

    impl MethodEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < METHOD_EVENT_HEADER_SIZE {
                return None;
            }
            Some(Self {
                begin: le64(data, 0)?,
                pid: le32(data, 8)?,
                size: le32(data, 12)?,
                art_method_ptr: le64(data, 24)?,
                method_index: le32(data, 32)?,
                codeitem_size: le32(data, 36)?,
            })
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct ReadFailureEvent {
        begin: u64,
        pid: u32,
        size: u32,
        failed_offset: u32,
    }

    impl ReadFailureEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < READ_FAILURE_HEADER_SIZE {
                return None;
            }
            Some(Self {
                begin: le64(data, 0)?,
                pid: le32(data, 8)?,
                size: le32(data, 12)?,
                failed_offset: le32(data, 16)?,
            })
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct LayoutDebugEvent {
        art_method_ptr: u64,
        code_item_ptr: u64,
        begin: u64,
        pid: u32,
        size: u32,
        reason: u32,
        source: u32,
    }

    impl LayoutDebugEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < LAYOUT_DEBUG_EVENT_SIZE {
                return None;
            }
            Some(Self {
                art_method_ptr: le64(data, 0)?,
                code_item_ptr: le64(data, 8)?,
                begin: le64(data, 16)?,
                pid: le32(data, 24)?,
                size: le32(data, 28)?,
                reason: le32(data, 32)?,
                source: le32(data, 36)?,
            })
        }
    }

    // JNI RegisterNatives event: matches `struct jni_method_event_t` in bpf.
    // Layout (with C alignment): pid@0, fn_ptr@8, name[96]@16, sig[96]@112.
    const JNI_NAME_MAX: usize = 96;
    const JNI_SIG_MAX: usize = 96;
    const JNI_METHOD_EVENT_SIZE: usize = 16 + JNI_NAME_MAX + JNI_SIG_MAX;

    struct JniMethodEvent {
        pid: u32,
        fn_ptr: u64,
        name: String,
        sig: String,
    }

    impl JniMethodEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < JNI_METHOD_EVENT_SIZE {
                return None;
            }
            Some(Self {
                pid: le32(data, 0)?,
                fn_ptr: le64(data, 8)?,
                name: cstr_field(&data[16..16 + JNI_NAME_MAX]),
                sig: cstr_field(&data[16 + JNI_NAME_MAX..16 + JNI_NAME_MAX + JNI_SIG_MAX]),
            })
        }
    }

    fn cstr_field(b: &[u8]) -> String {
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..end]).into_owned()
    }

    #[derive(Clone, Copy, Debug)]
    struct NativeBufferEvent {
        addr: u64,
        size: u64,
        pid: u32,
        source: u32,
        prot: u32,
        flags: u32,
    }

    impl NativeBufferEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < NATIVE_BUFFER_EVENT_SIZE {
                return None;
            }
            Some(Self {
                addr: le64(data, 0)?,
                size: le64(data, 8)?,
                pid: le32(data, 16)?,
                source: le32(data, 20)?,
                prot: le32(data, 24)?,
                flags: le32(data, 28)?,
            })
        }

        fn may_contain_executable_mapping(self) -> bool {
            const NATIVE_SOURCE_MMAP: u32 = 1;
            const NATIVE_SOURCE_MPROTECT: u32 = 2;
            const PROT_EXEC: u32 = 0x4;

            matches!(self.source, NATIVE_SOURCE_MMAP | NATIVE_SOURCE_MPROTECT)
                && self.size >= ELF64_HEADER_SIZE as u64
                && (self.prot & PROT_EXEC) != 0
        }
    }

    fn dump_dex_from_code_item(
        pid: u32,
        code_item_ptr: u64,
    ) -> Result<Option<(u64, u32, Vec<u8>)>> {
        if code_item_ptr == 0 {
            return Ok(None);
        }
        let mut scan = code_item_ptr & !(CODE_ITEM_BACKSCAN_STEP - 1);
        let scan_floor = code_item_ptr.saturating_sub(CODE_ITEM_BACKSCAN_LIMIT);
        while scan >= scan_floor {
            if !shutdown::keep_running() {
                return Ok(None);
            }
            let Ok(page) = read_remote_mem(pid, scan, CODE_ITEM_BACKSCAN_STEP as u32) else {
                if scan < CODE_ITEM_BACKSCAN_STEP {
                    break;
                }
                scan -= CODE_ITEM_BACKSCAN_STEP;
                continue;
            };
            let mut off = 0usize;
            while let Some(idx) = find_subslice(&page[off..], b"dex\n") {
                let begin = scan + (off + idx) as u64;
                if begin > code_item_ptr {
                    off += idx + 4;
                    if off >= page.len() {
                        break;
                    }
                    continue;
                }
                let page_off = off + idx;
                let header_in_page = page.get(page_off..page_off + DEX_HEADER_SIZE as usize);
                let validated = match header_in_page {
                    Some(header) => validate_dex_header_contains(header, begin, code_item_ptr),
                    None => read_remote_mem(pid, begin, DEX_HEADER_SIZE)
                        .ok()
                        .and_then(|h| validate_dex_header_contains(&h, begin, code_item_ptr)),
                };
                if let Some(size) = validated {
                    let bytes = read_remote_mem(pid, begin, size)
                        .with_context(|| format!("read dex from 0x{begin:x}, size 0x{size:x}"))?;
                    if DexParser::new(&bytes).is_ok() {
                        return Ok(Some((begin, size, bytes)));
                    }
                }
                off += idx + 4;
                if off >= page.len() {
                    break;
                }
            }
            if scan < CODE_ITEM_BACKSCAN_STEP {
                break;
            }
            scan -= CODE_ITEM_BACKSCAN_STEP;
        }
        Ok(None)
    }

    fn dump_dex_from_native_buffer(
        pid: u32,
        addr: u64,
        size: u64,
    ) -> Result<Vec<(u64, u32, Vec<u8>)>> {
        if addr == 0 || size == 0 {
            return Ok(Vec::new());
        }
        let end = addr
            .checked_add(size.min(NATIVE_BUFFER_SCAN_LIMIT))
            .context("native buffer address overflow")?;
        let mut found = Vec::new();

        if let Ok(header) = read_remote_mem(pid, addr, DEX_HEADER_SIZE) {
            if let Some(file_size) = validate_dex_header(&header) {
                if addr + file_size as u64 <= end {
                    let bytes = read_remote_mem(pid, addr, file_size)
                        .with_context(|| format!("read native dex from 0x{addr:x}"))?;
                    if DexParser::new(&bytes).is_ok() {
                        found.push((addr, file_size, bytes));
                        return Ok(found);
                    }
                }
            }
        }

        scan_native_range_for_dex(pid, addr, end, &mut found);
        Ok(found)
    }

    fn scan_native_range_for_dex(
        pid: u32,
        start: u64,
        end: u64,
        found: &mut Vec<(u64, u32, Vec<u8>)>,
    ) {
        let mut pos = start;
        while pos + DEX_HEADER_SIZE as u64 <= end {
            if !shutdown::keep_running() {
                return;
            }
            let remaining = end.saturating_sub(pos);
            let read_len = remaining.min(NATIVE_BUFFER_SCAN_STEP) as u32;
            let Ok(page) = read_remote_mem(pid, pos, read_len) else {
                pos = pos.saturating_add(NATIVE_BUFFER_SCAN_STEP);
                continue;
            };
            let mut off = 0usize;
            while let Some(idx) = find_subslice(&page[off..], b"dex\n") {
                let begin = pos + (off + idx) as u64;
                if begin + DEX_HEADER_SIZE as u64 > end {
                    break;
                }
                if let Ok(header) = read_remote_mem(pid, begin, DEX_HEADER_SIZE) {
                    if let Some(size) = validate_dex_header(&header) {
                        if begin + size as u64 <= end {
                            if let Ok(bytes) = read_remote_mem(pid, begin, size) {
                                if DexParser::new(&bytes).is_ok() {
                                    found.push((begin, size, bytes));
                                }
                            }
                        }
                    }
                }
                off += idx + 4;
                if off >= page.len() {
                    break;
                }
            }
            pos = pos.saturating_add(NATIVE_BUFFER_SCAN_STEP);
        }
    }

    fn dump_native_elf_from_event(
        pid: u32,
        addr: u64,
        size: u64,
    ) -> Result<Option<(u64, u64, Vec<u8>)>> {
        if addr == 0 || size < ELF64_HEADER_SIZE as u64 {
            return Ok(None);
        }
        let start = addr.saturating_sub(NATIVE_ELF_BACKSCAN_LIMIT);
        let end = addr
            .checked_add(size.min(NATIVE_ELF_SCAN_LIMIT))
            .context("native ELF event address overflow")?;
        let Some(base) = find_native_elf_base(pid, start, end)? else {
            return Ok(None);
        };
        let header = read_remote_mem(pid, base, ELF64_HEADER_SIZE)
            .with_context(|| format!("read native ELF header from 0x{base:x}"))?;
        let Some(elf_size) = validate_elf64_header(pid, base, &header)? else {
            return Ok(None);
        };
        if elf_size > MAX_NATIVE_ELF_SIZE {
            return Ok(None);
        }
        let bytes = read_remote_mem(pid, base, elf_size as u32)
            .with_context(|| format!("read native ELF from 0x{base:x}"))?;
        Ok(Some((base, elf_size, bytes)))
    }

    fn find_native_elf_base(pid: u32, start: u64, end: u64) -> Result<Option<u64>> {
        let mut pos = start & !0xfffu64;
        while pos + ELF64_HEADER_SIZE as u64 <= end {
            if !shutdown::keep_running() {
                return Ok(None);
            }
            let remaining = end.saturating_sub(pos);
            let read_len = remaining.min(NATIVE_ELF_SCAN_LIMIT) as u32;
            let Ok(page) = read_remote_mem(pid, pos, read_len) else {
                pos = pos.saturating_add(NATIVE_BUFFER_SCAN_STEP);
                continue;
            };
            let mut off = 0usize;
            while let Some(idx) = find_subslice(&page[off..], b"\x7fELF") {
                let base = pos + (off + idx) as u64;
                if base + ELF64_HEADER_SIZE as u64 <= end {
                    let header_end = off + idx + ELF64_HEADER_SIZE as usize;
                    if let Some(header) = page.get(off + idx..header_end) {
                        if validate_elf64_header(pid, base, header)?.is_some() {
                            return Ok(Some(base));
                        }
                    }
                }
                off += idx + 4;
                if off >= page.len() {
                    break;
                }
            }
            pos = pos.saturating_add(NATIVE_BUFFER_SCAN_STEP);
        }
        Ok(None)
    }

    fn validate_elf64_header(pid: u32, base: u64, header: &[u8]) -> Result<Option<u64>> {
        if header.len() < ELF64_HEADER_SIZE as usize || !header.starts_with(b"\x7fELF") {
            return Ok(None);
        }
        if header.get(4) != Some(&2) || header.get(5) != Some(&1) {
            return Ok(None);
        }
        if le16(header, 0x10) != Some(ELF_ET_DYN) || le16(header, 0x12) != Some(ELF_EM_AARCH64) {
            return Ok(None);
        }
        let phoff = le64(header, 0x20).unwrap_or(0);
        let phentsize = le16(header, 0x36).unwrap_or(0);
        let phnum = le16(header, 0x38).unwrap_or(0);
        if phoff == 0 || phentsize < ELF64_PROGRAM_HEADER_SIZE || phnum == 0 || phnum > 128 {
            return Ok(None);
        }
        let ph_size = phentsize as u64 * phnum as u64;
        if phoff
            .checked_add(ph_size)
            .filter(|v| *v <= 1024 * 1024)
            .is_none()
        {
            return Ok(None);
        }
        let phdr = read_remote_mem(pid, base + phoff, ph_size as u32)
            .with_context(|| format!("read native ELF program headers from 0x{base:x}"))?;
        let mut max_end = 0u64;
        let mut load_count = 0u32;
        for idx in 0..phnum as usize {
            let off = idx * phentsize as usize;
            let Some(entry) = phdr.get(off..off + phentsize as usize) else {
                return Ok(None);
            };
            if le32(entry, 0) != Some(ELF_PT_LOAD) {
                continue;
            }
            load_count += 1;
            let p_offset = le64(entry, 0x08).unwrap_or(0);
            let p_filesz = le64(entry, 0x20).unwrap_or(0);
            if p_filesz == 0 {
                continue;
            }
            if let Some(seg_end) = p_offset.checked_add(p_filesz) {
                max_end = max_end.max(seg_end);
            }
        }
        if load_count == 0 || max_end < ELF64_HEADER_SIZE as u64 {
            return Ok(None);
        }
        let size = align_up(max_end, 0x1000);
        if size > MAX_NATIVE_ELF_SIZE {
            return Ok(None);
        }
        Ok(Some(size))
    }

    fn validate_dex_header(header: &[u8]) -> Option<u32> {
        if header.len() < DEX_HEADER_SIZE as usize {
            return None;
        }
        if !header.starts_with(b"dex\n") {
            return None;
        }
        let file_size = le32(header, DEX_HEADER_FILE_SIZE_OFFSET)?;
        if !(DEX_HEADER_SIZE..=MAX_DEX_FILE_SIZE).contains(&file_size) {
            return None;
        }
        let header_size = le32(header, DEX_HEADER_SIZE_OFFSET)?;
        if header_size != DEX_HEADER_SIZE {
            return None;
        }
        let endian_tag = le32(header, DEX_HEADER_ENDIAN_TAG_OFFSET)?;
        if endian_tag != DEX_ENDIAN_CONSTANT {
            return None;
        }
        let map_off = le32(header, DEX_HEADER_MAP_OFF_OFFSET)?;
        if map_off != 0 && map_off >= file_size {
            return None;
        }
        Some(file_size)
    }

    fn validate_dex_header_contains(header: &[u8], begin: u64, addr: u64) -> Option<u32> {
        let file_size = validate_dex_header(header)?;
        let dex_end = begin.checked_add(file_size as u64)?;
        if addr < begin || addr >= dex_end {
            return None;
        }
        Some(file_size)
    }

    fn scan_uid_maps(uid: u32, trace: bool) -> Result<Vec<(u32, u64, u32, Vec<u8>)>> {
        let mut found = Vec::new();
        for pid in pids_for_uid(uid)? {
            if !keep_running() {
                break;
            }
            match scan_process_maps(pid) {
                Ok(dexes) => found.extend(
                    dexes
                        .into_iter()
                        .map(|(begin, size, bytes)| (pid, begin, size, bytes)),
                ),
                Err(err) => {
                    if trace {
                        eprintln!("maps scan failed for pid {pid}: {err:#}");
                    }
                }
            }
        }
        Ok(found)
    }

    fn pids_for_uid(uid: u32) -> Result<Vec<u32>> {
        let mut pids = Vec::new();
        for entry in fs::read_dir("/proc").context("read /proc")? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(pid) = name.parse::<u32>() else {
                continue;
            };
            let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
            if status.lines().any(|line| uid_line_matches(line, uid)) {
                pids.push(pid);
            }
        }
        Ok(pids)
    }

    fn uid_line_matches(line: &str, uid: u32) -> bool {
        let Some(rest) = line.strip_prefix("Uid:") else {
            return false;
        };
        rest.split_whitespace()
            .next()
            .and_then(|value| value.parse::<u32>().ok())
            == Some(uid)
    }

    fn scan_process_maps(pid: u32) -> Result<Vec<(u64, u32, Vec<u8>)>> {
        let maps = fs::read_to_string(format!("/proc/{pid}/maps"))
            .with_context(|| format!("read /proc/{pid}/maps"))?;
        let regions: Vec<_> = maps.lines().filter_map(parse_readable_map_region).collect();
        let system_ranges = MapsRegions {
            regions: maps.lines().filter_map(parse_maps_entry).collect(),
        };
        let mut found = Vec::new();
        for (index, region) in regions.iter().enumerate() {
            if !keep_running() {
                break;
            }
            if region.end <= region.start || region.end - region.start > MAPS_SCAN_MAX_REGION {
                continue;
            }
            // A protector can put the four-byte magic at the very end of one
            // mapping and the rest of the DEX in the next mapping. Extend the
            // readable limit across adjacent VMAs, but scan each VMA's bytes
            // only once for candidate magic.
            let readable_end = contiguous_readable_end(&regions, index);
            scan_region_for_dex(pid, region.start, region.end, readable_end, &mut found);
        }
        found.retain(|(begin, size, _)| !system_ranges.range_is_exclusively_system(*begin, *size));
        Ok(found)
    }

    #[derive(Clone, Debug)]
    struct MapRegion {
        start: u64,
        end: u64,
    }

    fn contiguous_readable_end(regions: &[MapRegion], index: usize) -> u64 {
        let mut end = regions[index].end;
        for next in &regions[index + 1..] {
            if next.start != end {
                break;
            }
            end = next.end;
        }
        end
    }

    fn parse_readable_map_region(line: &str) -> Option<MapRegion> {
        let mut parts = line.split_whitespace();
        let range = parts.next()?;
        let perms = parts.next()?;
        if !perms.starts_with('r') {
            return None;
        }
        // skip offset, dev, inode
        let _ = parts.next()?;
        let _ = parts.next()?;
        let _ = parts.next()?;
        let (start, end) = range.split_once('-')?;
        Some(MapRegion {
            start: u64::from_str_radix(start, 16).ok()?,
            end: u64::from_str_radix(end, 16).ok()?,
        })
    }

    fn parse_maps_entry(line: &str) -> Option<MapsEntry> {
        let mut parts = line.split_whitespace();
        let range = parts.next()?;
        let _perms = parts.next()?;
        let _ = parts.next()?;
        let _ = parts.next()?;
        let _ = parts.next()?;
        let path = parts.collect::<Vec<_>>().join(" ");
        let (start, end) = range.split_once('-')?;
        Some(MapsEntry {
            start: u64::from_str_radix(start, 16).ok()?,
            end: u64::from_str_radix(end, 16).ok()?,
            path,
        })
    }

    fn scan_region_for_dex(
        pid: u32,
        start: u64,
        scan_end: u64,
        readable_end: u64,
        found: &mut Vec<(u64, u32, Vec<u8>)>,
    ) {
        let mut pos = start;
        while pos < scan_end {
            if !keep_running() {
                return;
            }
            let chunk = CODE_ITEM_BACKSCAN_STEP.min(scan_end - pos);
            let Ok(page) = read_remote_mem(pid, pos, chunk as u32) else {
                pos = pos.saturating_add(CODE_ITEM_BACKSCAN_STEP);
                continue;
            };
            let mut off = 0usize;
            while let Some(idx) = find_subslice(&page[off..], b"dex\n") {
                let begin = pos + (off + idx) as u64;
                if begin + DEX_HEADER_SIZE as u64 > readable_end {
                    break;
                }
                let (header, header_got) = read_remote_range(pid, begin, DEX_HEADER_SIZE);
                if header_got == DEX_HEADER_SIZE as usize {
                    if let Some(size) = validate_dex_header(&header) {
                        if begin + size as u64 <= readable_end {
                            let (bytes, got) = read_remote_range(pid, begin, size);
                            if got == size as usize {
                                if DexParser::new(&bytes).is_ok() {
                                    found.push((begin, size, bytes));
                                }
                            }
                        }
                    }
                }
                off += idx + 4;
                if off >= page.len() {
                    break;
                }
            }
            pos = pos.saturating_add(CODE_ITEM_BACKSCAN_STEP);
        }
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() {
            return Some(0);
        }
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
    }

    fn read_remote_mem(pid: u32, remote_addr: u64, len: u32) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len as usize];
        let mut local = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut remote = libc::iovec {
            iov_base: remote_addr as usize as *mut libc::c_void,
            iov_len: len as usize,
        };

        let read = unsafe {
            libc::syscall(
                libc::SYS_process_vm_readv,
                pid as libc::pid_t,
                &mut local,
                1usize,
                &mut remote,
                1usize,
                0usize,
            )
        };
        if read < 0 {
            return Err(std::io::Error::last_os_error()).context("process_vm_readv");
        }
        let read = read as usize;
        if read != buf.len() {
            anyhow::bail!(
                "process_vm_readv partial read: expected {}, got {read}",
                buf.len()
            );
        }
        Ok(buf)
    }

    fn align_up(value: u64, align: u64) -> u64 {
        if align == 0 {
            return value;
        }
        value
            .checked_add(align - 1)
            .map(|v| v & !(align - 1))
            .unwrap_or(value)
    }

    fn le16(data: &[u8], offset: usize) -> Option<u16> {
        Some(u16::from_le_bytes(
            data.get(offset..offset + 2)?.try_into().ok()?,
        ))
    }

    fn le32(data: &[u8], offset: usize) -> Option<u32> {
        Some(u32::from_le_bytes(
            data.get(offset..offset + 4)?.try_into().ok()?,
        ))
    }

    fn le64(data: &[u8], offset: usize) -> Option<u64> {
        Some(u64::from_le_bytes(
            data.get(offset..offset + 8)?.try_into().ok()?,
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn test_dex(marker: u8) -> Vec<u8> {
            let mut bytes = vec![0; DEX_HEADER_SIZE as usize];
            bytes[..8].copy_from_slice(b"dex\n035\0");
            bytes[32..36].copy_from_slice(&DEX_HEADER_SIZE.to_le_bytes());
            bytes[36..40].copy_from_slice(&DEX_HEADER_SIZE.to_le_bytes());
            bytes[8] = marker;
            bytes
        }

        fn method_event(pid: u32) -> Vec<u8> {
            let mut bytes = vec![0; METHOD_EVENT_HEADER_SIZE + 2];
            bytes[..8].copy_from_slice(&0x1000u64.to_le_bytes());
            bytes[8..12].copy_from_slice(&pid.to_le_bytes());
            bytes[12..16].copy_from_slice(&DEX_HEADER_SIZE.to_le_bytes());
            bytes[36..40].copy_from_slice(&2u32.to_le_bytes());
            bytes[METHOD_EVENT_HEADER_SIZE] = 0x0e;
            bytes
        }

        fn chunk_event(pid: u32, offset: u32, payload: &[u8]) -> Vec<u8> {
            let mut bytes = vec![0; DEX_CHUNK_HEADER_SIZE];
            bytes[..8].copy_from_slice(&0x1000u64.to_le_bytes());
            bytes[8..12].copy_from_slice(&pid.to_le_bytes());
            bytes[12..16].copy_from_slice(&DEX_HEADER_SIZE.to_le_bytes());
            bytes[16..20].copy_from_slice(&offset.to_le_bytes());
            bytes[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            bytes.extend_from_slice(payload);
            bytes
        }

        #[test]
        fn same_address_isolated_by_process_through_json_output() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), false, false, false);
            // Identical contents must still retain both process identities.
            for pid in [101, 202] {
                state.save_dex(Some(pid), 0x1000, DEX_HEADER_SIZE, test_dex(1));
                state.handle_method_event(&method_event(pid));
            }
            assert_eq!(state.dex_cache.read().unwrap().len(), 2);
            state.flush_json().unwrap();
            for pid in [101, 202] {
                assert!(dir.path().join(format!("dex_{pid:x}_1000_70.dex")).exists());
                assert!(dir
                    .path()
                    .join(format!("dex_{pid:x}_1000_70_code.json"))
                    .exists());
            }
        }

        #[test]
        fn interleaved_chunks_do_not_mix_processes() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), false, false, false);
            let a = test_dex(1);
            let b = test_dex(2);
            state.handle_dex_chunk(&chunk_event(101, 0, &a[..56]));
            state.handle_dex_chunk(&chunk_event(202, 56, &b[56..]));
            assert_eq!(state.pending_dex.read().unwrap().len(), 2);
            assert!(state.dex_cache.read().unwrap().is_empty());
            state.handle_dex_chunk(&chunk_event(202, 0, &b[..56]));
            state.handle_dex_chunk(&chunk_event(101, 56, &a[56..]));
            let cache = state.dex_cache.read().unwrap();
            assert_eq!(cache[&(101, 0x1000)], a);
            assert_eq!(cache[&(202, 0x1000)], b);
        }

        #[test]
        fn changed_content_quarantines_bytecode_without_overwriting_original() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), false, false, false);
            state.save_dex(Some(101), 0x1000, DEX_HEADER_SIZE, test_dex(1));
            state.handle_method_event(&method_event(101));
            state.save_dex(Some(101), 0x1000, DEX_HEADER_SIZE, test_dex(2));
            state.handle_method_event(&method_event(101));
            state.flush_json().unwrap();
            assert!(state.ambiguous_dex.read().unwrap().contains(&(101, 0x1000)));
            assert!(!dir.path().join("dex_65_1000_70_code.json").exists());
            assert_eq!(
                fs::read(dir.path().join("dex_65_1000_70.dex")).unwrap(),
                test_dex(1)
            );
        }

        #[test]
        fn conflicting_chunks_and_size_changes_are_quarantined() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), false, false, false);
            state.handle_dex_chunk(&chunk_event(101, 0, &test_dex(1)[..56]));
            state.handle_dex_chunk(&chunk_event(101, 0, &test_dex(2)[..56]));
            assert!(state.pending_dex.read().unwrap().is_empty());
            assert!(state.ambiguous_dex.read().unwrap().contains(&(101, 0x1000)));
            state.observe_dex(202, 0x1000, DEX_HEADER_SIZE);
            state.observe_dex(202, 0x1000, DEX_HEADER_SIZE + 4);
            assert!(state.ambiguous_dex.read().unwrap().contains(&(202, 0x1000)));
        }

        #[test]
        fn invalid_chunk_range_does_not_allocate_or_panic() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), false, false, false);
            state.handle_dex_chunk(&chunk_event(101, u32::MAX, &[1, 2]));
            assert!(state.pending_dex.read().unwrap().is_empty());
        }

        fn empty_state(total: u32) -> DexRecvState {
            DexRecvState {
                total,
                intervals: Vec::new(),
                buf: vec![0; total as usize],
                last_received: std::time::Instant::now(),
            }
        }

        #[test]
        fn merges_adjacent_intervals_in_order() {
            let mut s = empty_state(100);
            s.record(0, 30);
            s.record(30, 60);
            s.record(60, 100);
            assert_eq!(s.intervals, vec![(0, 100)]);
            assert!(s.is_complete());
        }

        #[test]
        fn out_of_order_chunks_keep_gaps_and_block_completion() {
            let mut s = empty_state(100);
            s.record(60, 100);
            // A tail-only state must NOT be considered complete just because
            // recv == total — that was the old max-only bug.
            assert_eq!(s.intervals, vec![(60, 100)]);
            assert!(!s.is_complete());

            s.record(0, 30);
            assert_eq!(s.intervals, vec![(0, 30), (60, 100)]);
            assert!(!s.is_complete());

            s.record(30, 60);
            assert_eq!(s.intervals, vec![(0, 100)]);
            assert!(s.is_complete());
        }

        #[test]
        fn overlapping_chunks_are_coalesced() {
            let mut s = empty_state(100);
            s.record(10, 50);
            s.record(40, 80);
            s.record(0, 20);
            s.record(70, 100);
            assert_eq!(s.intervals, vec![(0, 100)]);
            assert!(s.is_complete());
        }

        #[test]
        fn empty_intervals_ignored() {
            let mut s = empty_state(50);
            s.record(10, 10);
            assert!(s.intervals.is_empty());
            assert!(!s.is_complete());
        }

        #[test]
        fn system_range_must_not_cross_into_anonymous_mapping() {
            let maps = MapsRegions {
                regions: vec![
                    MapsEntry {
                        start: 0x1000,
                        end: 0x2000,
                        path: "/apex/com.android.runtime/lib64/bionic/libm.so".into(),
                    },
                    MapsEntry {
                        start: 0x2000,
                        end: 0x5000,
                        path: String::new(),
                    },
                ],
            };
            assert!(maps.range_is_exclusively_system(0x1100, 0x100));
            assert!(!maps.range_is_exclusively_system(0x1ffc, 0x2000));
        }

        #[test]
        fn contiguous_readable_span_crosses_vma_boundaries() {
            let regions = vec![
                MapRegion {
                    start: 0x1000,
                    end: 0x2000,
                },
                MapRegion {
                    start: 0x2000,
                    end: 0x5000,
                },
                MapRegion {
                    start: 0x6000,
                    end: 0x7000,
                },
            ];
            assert_eq!(contiguous_readable_end(&regions, 0), 0x5000);
            assert_eq!(contiguous_readable_end(&regions, 2), 0x7000);
        }
    }
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
mod imp {
    use super::DumpConfig;
    use crate::art;
    use anyhow::{Context, Result};
    use std::fs;

    pub fn run(config: DumpConfig) -> Result<()> {
        fs::create_dir_all(&config.out).with_context(|| {
            format!("failed to create output directory {}", config.out.display())
        })?;
        let targets =
            art::find_art_offsets(&config.libart, config.execute_offset, config.nterp_offset)
                .with_context(|| {
                    format!(
                        "failed to locate ART hook targets in {}",
                        config.libart.display()
                    )
                })?;
        print_target("Execute", targets.execute);
        print_target("ExecuteNterpImpl", targets.execute_nterp);
        print_target(
            "ExecuteNterpWithClinitImpl",
            targets.execute_nterp_with_clinit,
        );
        print_target("VerifyClass", targets.verify_class);
        print_target("DexFile::DexFile", targets.dex_file_ctor);
        print_target("ClassLinker::RegisterDexFile", targets.register_dex_file);
        println!(
            "[+] nterp_op_invoke_* pattern targets: {}",
            targets.nterp_invoke_addrs.len()
        );
        let runtime_layout = match config.runtime_layout {
            Some(layout) => layout,
            None => art::resolve_runtime_layout(&config.libart).with_context(|| {
                format!(
                    "failed to resolve ART layout for {}",
                    config.libart.display()
                )
            })?,
        };
        println!("[+] ART runtime layout: {}", runtime_layout.summary());
        println!("[+] Filtering on uid {}", config.uid);
        let _ = (
            config.pid,
            config.package_name,
            config.trace,
            config.auto_fix,
            config.debug_layout,
            config.code_item_fallback,
            config.maps_scan,
            config.native_buffer_scan,
            config.probe_mode,
            config.libc,
        );
        anyhow::bail!("live dump is available only when built for Linux/Android")
    }

    fn print_target(name: &str, target: Option<art::ResolvedTarget>) {
        match target {
            Some(target) => println!("[+] {name}: 0x{:x} ({})", target.addr, target.source),
            None => println!("[-] {name}: not found"),
        }
    }
}

pub use imp::run;
