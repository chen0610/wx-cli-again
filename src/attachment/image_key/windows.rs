//! Windows V2 image AES key 提取。
//!
//! 主路径：磁盘派生——从 wxid 后缀（4 hex）+ xor_key 过滤候选 uin，
//! 用 `md5(str(uin) + wxid)[:16]` 派生 AES key，再用 V2 模板反验。
//! fallback：扫 `Weixin.exe` 进程内存，匹配 `[A-Za-z0-9]{32}` / `{16}` 候选。

use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32First, Process32Next, PROCESSENTRY32, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOCACHE, PAGE_NOACCESS, PAGE_READWRITE,
    PAGE_WRITECOMBINE, PAGE_WRITECOPY,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

use crate::config;

use super::{
    ascii_alnum_candidates, attach_root_for_db_dir, configured_db_dir_for_wxid,
    derive_xor_key_from_v2_dat, find_v2_template_ciphertexts, load_cached_image_key,
    normalize_wxid, save_cached_image_key, verify_aes_key, wxid_from_db_dir, ImageKeyMaterial,
    ImageKeyProvider,
};

const CHUNK_SIZE: usize = 2 * 1024 * 1024;
const MAX_REGION_SIZE: usize = 50 * 1024 * 1024;

pub struct WindowsImageKeyProvider {
    configured_db_dir: Result<PathBuf, String>,
    cache: Mutex<HashMap<String, ImageKeyMaterial>>,
    /// 磁盘缓存路径；None = 禁用（config.image_key_file 设为 "false" 时）
    disk_cache: Option<PathBuf>,
}

impl WindowsImageKeyProvider {
    pub fn from_current_config() -> Self {
        let cfg = config::load_config().ok();
        let configured_db_dir = cfg
            .as_ref()
            .map(|c| c.db_dir.clone())
            .ok_or_else(|| "config.json 不可读，请先 wx init".to_string());
        let disk_cache = cfg.as_ref().map(config::image_key_cache_path);
        Self {
            configured_db_dir,
            cache: Mutex::new(HashMap::new()),
            disk_cache,
        }
    }
}

impl ImageKeyProvider for WindowsImageKeyProvider {
    fn get_key(&self, wxid: &str) -> Result<ImageKeyMaterial> {
        let cache_key = normalize_wxid(wxid);
        if let Some(found) = self.cache.lock().unwrap().get(&cache_key).copied() {
            return Ok(found);
        }

        // 磁盘缓存命中即用：跳过微信进程内存扫描（微信未运行/非管理员时也能解码）
        if let Some(path) = self.disk_cache.as_ref() {
            if let Some(found) = load_cached_image_key(path, wxid) {
                self.cache.lock().unwrap().insert(cache_key, found);
                return Ok(found);
            }
        }

        let configured_db_dir = self
            .configured_db_dir
            .as_ref()
            .map_err(|err| anyhow::anyhow!("读取 config.db_dir 失败: {}", err))?;
        let db_dir = configured_db_dir_for_wxid(configured_db_dir, wxid);
        let attach_dir = attach_root_for_db_dir(&db_dir);
        let key = derive_key_for_paths(&db_dir, &attach_dir).map_err(|err| {
            anyhow::anyhow!(
                "{} —— V2 图片解码需要 image key，请确认微信已登录且相关图片已加载后重试",
                err
            )
        })?;
        self.cache.lock().unwrap().insert(cache_key, key);
        if let Some(path) = self.disk_cache.as_ref() {
            save_cached_image_key(path, wxid, key);
        }
        Ok(key)
    }
}

fn derive_key_for_paths(db_dir: &Path, attach_dir: &Path) -> Result<ImageKeyMaterial> {
    let templates = find_v2_template_ciphertexts(attach_dir, 3, 64)?;
    if templates.is_empty() {
        bail!("在 {} 下找不到 V2 模板文件", attach_dir.display());
    }

    let (xor_key, _votes, _total) = derive_xor_key_from_v2_dat(attach_dir, 10, 3)?
        .context("V2 .dat 样本不足，无法投票反推 xor_key")?;

    // 主路径：磁盘派生（不需要微信进程在运行）
    if let Some(found) = derive_key_from_disk(db_dir, xor_key, &templates) {
        return Ok(found);
    }

    // fallback：内存扫描（需要微信在运行 + 管理员权限）
    let pid = find_wechat_pid().context("找不到 Weixin.exe 进程，请确认微信正在运行")?;
    let process = unsafe {
        OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, pid)
            .context("OpenProcess 失败，请以管理员权限运行")?
    };

    let aes_key = scan_memory_for_key(process, &templates);
    unsafe {
        let _ = CloseHandle(process);
    }

    Ok(ImageKeyMaterial {
        aes_key: aes_key?,
        xor_key,
    })
}

/// 磁盘派生：从 wxid 后缀过滤候选 uin，用 md5(str(uin)+wxid)[:16] 派生 key。
///
/// xor_key 投票在 Windows 上可能平局（实测 21:21），因此投票值优先、其余候选依次尝试，
/// 每个候选枚举 2^24 空间（uin & 0xff == candidate），suffix 过滤把 AES 验证压到
/// 每候选约数百次，总开销可接受。返回 None 表示派生失败（调用方应 fallback 到内存扫描）。
fn derive_key_from_disk(
    db_dir: &Path,
    voted_xor_key: u8,
    templates: &[[u8; 16]],
) -> Option<ImageKeyMaterial> {
    let raw = wxid_from_db_dir(db_dir)?;
    let idx = raw.rfind('_')?;
    let suffix = &raw[idx + 1..];
    if suffix.len() != 4 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
        eprintln!(
            "[image_key] derive: wxid {:?} suffix {:?} not 4 hex chars", raw, suffix
        );
        return None;
    }

    let normalized = normalize_wxid(&raw);
    let wxid_candidates = if normalized != raw {
        vec![normalized.as_str(), raw.as_str()]
    } else {
        vec![raw.as_str()]
    };

    let suffix_bytes = [
        u8::from_str_radix(&suffix[..2], 16).ok()?,
        u8::from_str_radix(&suffix[2..], 16).ok()?,
    ];
    let wxid_vec = wxid_candidates.join("\n").into_bytes();

    // 投票值优先，其余候选依次尝试（命中即停）
    let mut candidates: Vec<u8> = (0..=255u8).filter(|k| *k != voted_xor_key).collect();
    candidates.insert(0, voted_xor_key);

    for (rank, xor_key) in candidates.iter().enumerate() {
        eprintln!(
            "[image_key] derive: xor_key candidate {}/256 = 0x{:02x}",
            rank + 1,
            xor_key
        );
        if let Some((aes_key, _)) = brute_force_key(*xor_key, &suffix_bytes, &wxid_vec, templates) {
            return Some(ImageKeyMaterial { aes_key, xor_key: *xor_key });
        }
    }
    None
}

fn brute_force_key(
    xor_key: u8,
    suffix_bytes: &[u8; 2],
    wxid_vec: &[u8],
    templates: &[[u8; 16]],
) -> Option<([u8; 16], u8)> {
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1);
    let total = 1u32 << 24;
    let chunk = total / workers as u32;
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let wxid_vec = Arc::new(wxid_vec.to_vec());
    let templates = Arc::new(templates.to_vec());

    std::thread::scope(|scope| {
        for idx in 0..workers {
            let start = idx as u32 * chunk;
            let end = if idx + 1 == workers {
                total
            } else {
                (idx as u32 + 1) * chunk
            };
            let stop = Arc::clone(&stop);
            let tx = tx.clone();
            let wxid_vec = Arc::clone(&wxid_vec);
            let templates = Arc::clone(&templates);
            scope.spawn(move || {
                for upper in start..end {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let uin = (upper << 8) | xor_key as u32;
                    let uin_ascii = uin.to_string();
                    let digest = md5::compute(uin_ascii.as_bytes());
                    if digest.0[0] != suffix_bytes[0] || digest.0[1] != suffix_bytes[1] {
                        continue;
                    }

                    for wxid in wxid_vec.split(|b| *b == 0x0a) {
                        let mut input = Vec::with_capacity(uin_ascii.len() + wxid.len());
                        input.extend_from_slice(uin_ascii.as_bytes());
                        input.extend_from_slice(wxid);
                        let aes_hex = format!("{:x}", md5::compute(input));
                        let mut aes_key = [0u8; 16];
                        aes_key.copy_from_slice(&aes_hex.as_bytes()[..16]);
                        if verify_aes_key(&aes_key, &templates) {
                            stop.store(true, Ordering::Relaxed);
                            let _ = tx.send((aes_key, xor_key));
                            break;
                        }
                    }
                }
            });
        }
    });
    drop(tx);

    rx.try_iter().next()
}

fn find_wechat_pid() -> Option<u32> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()? };
    let mut entry = PROCESSENTRY32 {
        dwSize: std::mem::size_of::<PROCESSENTRY32>() as u32,
        ..Default::default()
    };

    unsafe {
        if Process32First(snapshot, &mut entry).is_err() {
            let _ = CloseHandle(snapshot);
            return None;
        }
        loop {
            let name =
                std::ffi::CStr::from_ptr(entry.szExeFile.as_ptr() as *const i8).to_string_lossy();
            if name.eq_ignore_ascii_case("Weixin.exe") {
                let pid = entry.th32ProcessID;
                let _ = CloseHandle(snapshot);
                return Some(pid);
            }
            if Process32Next(snapshot, &mut entry).is_err() {
                break;
            }
        }
        let _ = CloseHandle(snapshot);
    }
    None
}

fn scan_memory_for_key(process: HANDLE, templates: &[[u8; 16]]) -> Result<[u8; 16]> {
    let mut seen = HashSet::<[u8; 16]>::new();
    let mut address = 0usize;

    loop {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let ret = unsafe {
            VirtualQueryEx(
                process,
                Some(address as *const _),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if ret == 0 {
            break;
        }

        let base = mbi.BaseAddress as usize;
        let size = mbi.RegionSize;
        if mbi.State == MEM_COMMIT && is_candidate_page(mbi.Protect.0) && size <= MAX_REGION_SIZE {
            if let Some(aes_key) = scan_region(process, base, size, templates, &mut seen)? {
                return Ok(aes_key);
            }
        }

        address = base.saturating_add(size);
        if address == 0 {
            break;
        }
    }

    bail!("Windows 进程内存里没有找到可验证的 V2 AES key")
}

fn scan_region(
    process: HANDLE,
    base: usize,
    size: usize,
    templates: &[[u8; 16]],
    seen: &mut HashSet<[u8; 16]>,
) -> Result<Option<[u8; 16]>> {
    let overlap = 31usize;
    let mut offset = 0usize;

    while offset < size {
        let chunk_size = std::cmp::min(CHUNK_SIZE, size - offset);
        let addr = base + offset;
        let mut buf = vec![0u8; chunk_size];
        let mut bytes_read = 0usize;

        let ok = unsafe {
            ReadProcessMemory(
                process,
                addr as *const _,
                buf.as_mut_ptr() as *mut _,
                chunk_size,
                Some(&mut bytes_read),
            )
            .is_ok()
        };

        if ok && bytes_read > 0 {
            buf.truncate(bytes_read);
            if let Some(key) = scan_candidate_buffer(&buf, templates, seen) {
                return Ok(Some(key));
            }
        }

        offset += if chunk_size > overlap {
            chunk_size - overlap
        } else {
            chunk_size
        };
    }

    Ok(None)
}

fn scan_candidate_buffer(
    buf: &[u8],
    templates: &[[u8; 16]],
    seen: &mut HashSet<[u8; 16]>,
) -> Option<[u8; 16]> {
    for candidate in ascii_alnum_candidates(buf, 32) {
        let mut key = [0u8; 16];
        key.copy_from_slice(&candidate[..16]);
        if seen.insert(key) && verify_aes_key(&key, templates) {
            return Some(key);
        }
    }
    for candidate in ascii_alnum_candidates(buf, 16) {
        let mut key = [0u8; 16];
        key.copy_from_slice(candidate);
        if seen.insert(key) && verify_aes_key(&key, templates) {
            return Some(key);
        }
    }
    None
}

fn is_candidate_page(protect: u32) -> bool {
    if protect == PAGE_NOACCESS.0 || (protect & PAGE_GUARD.0) != 0 {
        return false;
    }
    let base = protect & !(PAGE_GUARD.0 | PAGE_NOCACHE.0 | PAGE_WRITECOMBINE.0);
    matches!(
        base,
        value if value == PAGE_READWRITE.0
            || value == PAGE_WRITECOPY.0
            || value == PAGE_EXECUTE_READWRITE.0
            || value == PAGE_EXECUTE_WRITECOPY.0
    )
}
