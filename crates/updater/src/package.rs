use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::verify::sha256_hex;

pub const PACKAGE_REQUIRED_FILES: &[&str] = &[
    "Weir.exe",
    "bin/weir.exe",
    "bin/weir-tun-service.exe",
    "bin/weir-tun-service-install.exe",
    "bin/weir-tun-service-uninstall.exe",
    "bin/mihomo.exe",
];
pub const PACKAGE_OPTIONAL_FILES: &[&str] = &["bin/wintun.dll"];
pub const PORTABLE_MARKER_NAME: &str = ".portable";
pub const MAX_PACKAGE_ZIP_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_PACKAGE_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_PACKAGE_SINGLE_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PACKAGE_ENTRIES: usize = 32;
const EOCD_SIGNATURE: u32 = 0x0605_4b50;
const CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
const LOCAL_SIGNATURE: u32 = 0x0403_4b50;
const ZIP64_MARKER_16: u16 = 0xffff;
const ZIP64_MARKER_32: u32 = 0xffff_ffff;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageFile {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

impl PackageFile {
    pub fn verify(&self, path: &Path) -> Result<(), String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|err| format!("cannot inspect packaged file: {err}"))?;
        if !meta.file_type().is_file() || is_reparse_or_symlink(&meta) {
            return Err("packaged file is not a regular file".to_string());
        }
        if meta.len() != self.size {
            return Err("packaged file size mismatch".to_string());
        }
        let bytes = fs::read(path).map_err(|err| format!("cannot read packaged file: {err}"))?;
        if !sha256_hex(&bytes).eq_ignore_ascii_case(self.sha256.trim()) {
            return Err("packaged file sha256 mismatch".to_string());
        }
        Ok(())
    }
}

pub fn safe_version_component(version: &str) -> Result<&str, String> {
    let trimmed = version.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed == "."
        || trimmed == ".."
        || !trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '+'))
    {
        return Err("release version is not a safe directory component".to_string());
    }
    Ok(trimmed)
}

pub fn package_aggregate_sha256(files: &[PackageFile]) -> String {
    let mut sorted = files.to_vec();
    sorted.sort_by(|left, right| left.path.cmp(&right.path));
    let mut text = String::new();
    for file in sorted {
        text.push_str(&file.path);
        text.push('\0');
        text.push_str(&file.sha256.to_ascii_lowercase());
        text.push('\n');
    }
    sha256_hex(text.as_bytes())
}

pub fn validate_rollback_path(path: &str) -> bool {
    if path == "Weir.exe" {
        return true;
    }
    let Some(name) = path.strip_prefix("bin/") else {
        return false;
    };
    safe_flat_file_name(name)
}

fn safe_flat_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', ':', '\0'])
        && !name.chars().any(|ch| ch.is_control())
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = if crc & 1 != 0 { 0xedb8_8320 } else { 0 };
            crc = (crc >> 1) ^ mask;
        }
    }
    !crc
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EntryDisposition {
    SkipPortable,
    SkipDirectory,
    Extract(String),
}

#[derive(Clone, Debug)]
struct CentralEntry {
    canonical: EntryDisposition,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    local_header_offset: u64,
    name_bytes: Vec<u8>,
    method: u16,
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn find_eocd(data: &[u8]) -> Result<usize, String> {
    if data.len() < 22 {
        return Err("package zip is truncated".to_string());
    }
    let min = data.len().saturating_sub(22 + 0xffff);
    for pos in (min..=data.len() - 22).rev() {
        if read_u32(data, pos) == Some(EOCD_SIGNATURE) {
            let comment_len = usize::from(read_u16(data, pos + 20).unwrap_or(0));
            if pos + 22 + comment_len == data.len() {
                return Ok(pos);
            }
        }
    }
    Err("package zip has no end-of-central-directory record".to_string())
}

fn normalize_zip_entry_name(name: &str) -> Result<EntryDisposition, String> {
    if name.is_empty()
        || name.len() > 512
        || name.chars().any(|ch| ch == '\0' || ch.is_control())
        || name.starts_with('/')
        || name.contains(':')
    {
        return Err("package contains an unsafe or absolute entry path".to_string());
    }
    let normalized = name.replace('\\', "/");
    if normalized.ends_with('/') {
        let dir = normalized.trim_end_matches('/');
        if dir.is_empty() || dir.eq_ignore_ascii_case("bin") {
            return Ok(EntryDisposition::SkipDirectory);
        }
        return Err("package contains a disallowed directory entry".to_string());
    }
    let segments: Vec<&str> = normalized.split('/').collect();
    if segments
        .iter()
        .any(|segment| segment.is_empty() || *segment == "." || *segment == "..")
    {
        return Err("package contains a traversal or empty path segment".to_string());
    }
    let lower = normalized.to_ascii_lowercase();
    if lower == PORTABLE_MARKER_NAME {
        return Ok(EntryDisposition::SkipPortable);
    }
    if lower == "weir.exe" {
        return Ok(EntryDisposition::Extract("Weir.exe".to_string()));
    }
    let Some(rest) = lower.strip_prefix("bin/") else {
        return Err("package contains a disallowed top-level entry".to_string());
    };
    if rest.contains('/') || !safe_flat_file_name(rest) {
        return Err("package contains a disallowed bin entry".to_string());
    }
    let allowed = PACKAGE_REQUIRED_FILES
        .iter()
        .chain(PACKAGE_OPTIONAL_FILES.iter())
        .any(|item| item.eq_ignore_ascii_case(&lower));
    if !allowed {
        return Err("package contains a file outside the bin whitelist".to_string());
    }
    Ok(EntryDisposition::Extract(lower))
}

fn parse_central_directory(data: &[u8]) -> Result<Vec<CentralEntry>, String> {
    let eocd = find_eocd(data)?;
    let disk =
        read_u16(data, eocd + 4).ok_or_else(|| "package zip header is truncated".to_string())?;
    let cd_disk =
        read_u16(data, eocd + 6).ok_or_else(|| "package zip header is truncated".to_string())?;
    let entries_disk =
        read_u16(data, eocd + 8).ok_or_else(|| "package zip header is truncated".to_string())?;
    let entries_total =
        read_u16(data, eocd + 10).ok_or_else(|| "package zip header is truncated".to_string())?;
    let cd_size = read_u32(data, eocd + 12)
        .ok_or_else(|| "package zip header is truncated".to_string())? as u64;
    let cd_offset = read_u32(data, eocd + 16)
        .ok_or_else(|| "package zip header is truncated".to_string())? as u64;
    if disk != 0
        || cd_disk != 0
        || entries_disk != entries_total
        || entries_total == ZIP64_MARKER_16
        || cd_size == u64::from(ZIP64_MARKER_32)
        || cd_offset == u64::from(ZIP64_MARKER_32)
    {
        return Err("multi-disk and ZIP64 packages are not supported".to_string());
    }
    if entries_total == 0 || usize::from(entries_total) > MAX_PACKAGE_ENTRIES {
        return Err("package zip has an invalid entry count".to_string());
    }
    let cd_start = usize::try_from(cd_offset).map_err(|_| "package offset overflow".to_string())?;
    let cd_len = usize::try_from(cd_size).map_err(|_| "package size overflow".to_string())?;
    let cd_end = cd_start
        .checked_add(cd_len)
        .ok_or_else(|| "package central directory overflow".to_string())?;
    if cd_end > eocd || cd_end > data.len() {
        return Err("package central directory is out of bounds".to_string());
    }
    let mut cursor = cd_start;
    let mut entries = Vec::with_capacity(usize::from(entries_total));
    for _ in 0..entries_total {
        if cursor + 46 > cd_end || read_u32(data, cursor) != Some(CENTRAL_SIGNATURE) {
            return Err("package central directory entry is invalid".to_string());
        }
        let flags = read_u16(data, cursor + 8).unwrap_or(0);
        let method = read_u16(data, cursor + 10).unwrap_or(0);
        let crc = read_u32(data, cursor + 16).unwrap_or(0);
        let comp32 = read_u32(data, cursor + 20).unwrap_or(0);
        let uncomp32 = read_u32(data, cursor + 24).unwrap_or(0);
        let name_len = usize::from(read_u16(data, cursor + 28).unwrap_or(0));
        let extra_len = usize::from(read_u16(data, cursor + 30).unwrap_or(0));
        let comment_len = usize::from(read_u16(data, cursor + 32).unwrap_or(0));
        let disk_start = read_u16(data, cursor + 34).unwrap_or(0);
        let external_attrs = read_u32(data, cursor + 38).unwrap_or(0);
        let local_offset = read_u32(data, cursor + 42).unwrap_or(0);
        if flags & 0x0001 != 0 || disk_start != 0 || !matches!(method, 0 | 8) {
            return Err(
                "package entry uses encryption, a split disk, or unsupported compression"
                    .to_string(),
            );
        }
        if comp32 == ZIP64_MARKER_32 || uncomp32 == ZIP64_MARKER_32 {
            return Err("ZIP64 entries are not supported".to_string());
        }
        let unix_mode = (external_attrs >> 16) & 0o170000;
        if unix_mode == 0o120000 {
            return Err("package contains a symbolic link entry".to_string());
        }
        let name_start = cursor + 46;
        let next = name_start
            .checked_add(name_len + extra_len + comment_len)
            .ok_or_else(|| "package central directory entry overflow".to_string())?;
        if next > cd_end {
            return Err("package central directory entry exceeds directory bounds".to_string());
        }
        let name_bytes = data[name_start..name_start + name_len].to_vec();
        let name = std::str::from_utf8(&name_bytes)
            .map_err(|_| "package entry name is not valid UTF-8".to_string())?;
        let canonical = normalize_zip_entry_name(name)?;
        let compressed_size = u64::from(comp32);
        let uncompressed_size = u64::from(uncomp32);
        if compressed_size > MAX_PACKAGE_ZIP_BYTES
            || uncompressed_size > MAX_PACKAGE_SINGLE_FILE_BYTES
        {
            return Err("package entry exceeds the size limit".to_string());
        }
        if matches!(canonical, EntryDisposition::SkipDirectory) && uncompressed_size != 0 {
            return Err("package directory entry unexpectedly carries data".to_string());
        }
        entries.push(CentralEntry {
            canonical,
            crc32: crc,
            compressed_size,
            uncompressed_size,
            local_header_offset: u64::from(local_offset),
            name_bytes,
            method,
        });
        cursor = next;
    }
    Ok(entries)
}

/// Extracts a whole-package portable ZIP into `payload_dir` with a strict
/// whitelist. `.portable` is validated but never written, so an installed tree
/// cannot become portable. Unknown files, traversal paths, absolute paths,
/// symlinks, duplicate case-folded names, corrupt entries and oversized
/// payloads are rejected before any file is committed.
pub fn extract_package_zip(zip: &[u8], payload_dir: &Path) -> Result<Vec<PackageFile>, String> {
    if zip.len() as u64 > MAX_PACKAGE_ZIP_BYTES {
        return Err("package zip exceeds the size limit".to_string());
    }
    let entries = parse_central_directory(zip)?;
    if payload_dir.exists() {
        return Err("package payload directory already exists".to_string());
    }
    let mut seen = std::collections::BTreeSet::new();
    for entry in &entries {
        if let EntryDisposition::Extract(path) = &entry.canonical
            && !seen.insert(path.to_ascii_lowercase())
        {
            return Err("package contains duplicate case-folded entries".to_string());
        }
    }
    for required in PACKAGE_REQUIRED_FILES {
        if !seen.contains(&required.to_ascii_lowercase()) {
            return Err("package is missing a required application binary".to_string());
        }
    }
    let total_limit = MAX_PACKAGE_UNCOMPRESSED_BYTES;
    let mut total_written = 0u64;
    fs::create_dir_all(payload_dir)
        .map_err(|err| format!("cannot create payload directory: {err}"))?;
    let result = (|| -> Result<Vec<PackageFile>, String> {
        let mut files = Vec::new();
        for entry in &entries {
            let EntryDisposition::Extract(path) = &entry.canonical else {
                continue;
            };
            let offset = usize::try_from(entry.local_header_offset)
                .map_err(|_| "package local header offset overflow".to_string())?;
            if offset + 30 > zip.len() || read_u32(zip, offset) != Some(LOCAL_SIGNATURE) {
                return Err("package local header is invalid".to_string());
            }
            let local_name_len = usize::from(read_u16(zip, offset + 26).unwrap_or(0));
            let local_extra_len = usize::from(read_u16(zip, offset + 28).unwrap_or(0));
            let name_start = offset + 30;
            let name_end = name_start
                .checked_add(local_name_len)
                .ok_or_else(|| "package local header overflow".to_string())?;
            if name_end > zip.len() || zip[name_start..name_end] != entry.name_bytes {
                return Err("package local and central entry names differ".to_string());
            }
            let data_start = name_end
                .checked_add(local_extra_len)
                .ok_or_else(|| "package local header overflow".to_string())?;
            let comp_len = usize::try_from(entry.compressed_size)
                .map_err(|_| "package entry size overflow".to_string())?;
            let data_end = data_start
                .checked_add(comp_len)
                .ok_or_else(|| "package entry bounds overflow".to_string())?;
            if data_end > zip.len() {
                return Err("package entry data is truncated".to_string());
            }
            let compressed = &zip[data_start..data_end];
            let uncompressed_limit = usize::try_from(entry.uncompressed_size)
                .map_err(|_| "package entry size overflow".to_string())?;
            let mut output = Vec::with_capacity(uncompressed_limit.min(4 * 1024 * 1024));
            match entry.method {
                0 => {
                    if compressed.len() != uncompressed_limit {
                        return Err("stored package entry size mismatch".to_string());
                    }
                    output.extend_from_slice(compressed);
                }
                8 => {
                    let decoder = flate2::read::DeflateDecoder::new(Cursor::new(compressed));
                    decoder
                        .take(entry.uncompressed_size.saturating_add(1))
                        .read_to_end(&mut output)
                        .map_err(|_| "package deflate stream is corrupt".to_string())?;
                    if output.len() as u64 != entry.uncompressed_size {
                        return Err("package entry uncompressed size mismatch".to_string());
                    }
                }
                _ => return Err("unsupported package compression method".to_string()),
            }
            if crc32(&output) != entry.crc32 {
                return Err("package entry CRC mismatch".to_string());
            }
            total_written = total_written
                .checked_add(output.len() as u64)
                .ok_or_else(|| "package uncompressed size overflow".to_string())?;
            if total_written > total_limit {
                return Err("package uncompressed content exceeds the size limit".to_string());
            }
            let destination = payload_dir.join(path);
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("cannot create payload folder: {err}"))?;
            }
            let mut file = fs::File::create(&destination)
                .map_err(|err| format!("cannot create payload file: {err}"))?;
            file.write_all(&output)
                .map_err(|err| format!("cannot write payload file: {err}"))?;
            file.sync_all()
                .map_err(|err| format!("cannot flush payload file: {err}"))?;
            files.push(PackageFile {
                path: path.clone(),
                sha256: sha256_hex(&output),
                size: output.len() as u64,
            });
        }
        Ok(files)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(payload_dir);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_component_rejects_traversal() {
        assert!(safe_version_component("0.3.3").is_ok());
        assert!(safe_version_component("0.3.3-preview.1").is_ok());
        assert!(safe_version_component("../0.3.3").is_err());
        assert!(safe_version_component("0.3.3/evil").is_err());
        assert!(safe_version_component("").is_err());
        assert!(safe_version_component("a\\b").is_err());
        assert!(safe_version_component("x:y").is_err());
    }

    #[test]
    fn rollback_paths_are_flat_under_root_or_bin() {
        assert!(validate_rollback_path("Weir.exe"));
        assert!(validate_rollback_path("bin/weir.exe"));
        assert!(validate_rollback_path("bin/weir-uninstall.exe"));
        assert!(!validate_rollback_path("bin/../Weir.exe"));
        assert!(!validate_rollback_path("runtime/settings.json"));
        assert!(!validate_rollback_path("Uninstall.exe"));
        assert!(!validate_rollback_path("bin/nested/file.exe"));
    }
}
