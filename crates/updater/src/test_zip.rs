use std::io::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestCompression {
    Store,
    Deflate,
}

#[derive(Clone, Debug)]
pub struct TestZipEntry {
    pub name: String,
    pub data: Vec<u8>,
    pub compression: TestCompression,
    pub unix_mode: Option<u32>,
}

impl TestZipEntry {
    pub fn file(name: &str, data: &[u8], compression: TestCompression) -> Self {
        Self {
            name: name.to_string(),
            data: data.to_vec(),
            compression,
            unix_mode: None,
        }
    }

    pub fn stored(name: &str, data: &[u8]) -> Self {
        Self::file(name, data, TestCompression::Store)
    }

    pub fn deflated(name: &str, data: &[u8]) -> Self {
        Self::file(name, data, TestCompression::Deflate)
    }

    #[allow(dead_code)]
    pub fn with_unix_mode(mut self, mode: u32) -> Self {
        self.unix_mode = Some(mode);
        self
    }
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

pub fn build_zip(entries: &[TestZipEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for entry in entries {
        let name = entry.name.as_bytes();
        let crc = crc32(&entry.data);
        let (method, compressed) = match entry.compression {
            TestCompression::Store => (0u16, entry.data.clone()),
            TestCompression::Deflate => {
                let mut encoder =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(&entry.data).expect("deflate test entry");
                (8u16, encoder.finish().expect("finish test deflate"))
            }
        };
        let local_offset = out.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&compressed);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        let made_by = if entry.unix_mode.is_some() {
            (3u16 << 8) | 20
        } else {
            20u16
        };
        central.extend_from_slice(&made_by.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        central.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        let external = entry
            .unix_mode
            .map(|mode| (mode & 0xffff) << 16)
            .unwrap_or(0);
        central.extend_from_slice(&external.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub fn valid_package_entries(
    ui: &[u8],
    core: &[u8],
    extra_bin: &[(&str, &[u8])],
) -> Vec<TestZipEntry> {
    let mut entries = vec![
        TestZipEntry::stored(".portable", b"weir-portable-v1"),
        TestZipEntry::deflated("Weir.exe", ui),
        TestZipEntry::deflated("bin\\weir.exe", b"cli-fixture"),
        TestZipEntry::deflated("bin\\weir-tun-service.exe", b"tun-service-fixture"),
        TestZipEntry::deflated("bin\\weir-tun-service-install.exe", b"tun-install-fixture"),
        TestZipEntry::deflated(
            "bin\\weir-tun-service-uninstall.exe",
            b"tun-uninstall-fixture",
        ),
        TestZipEntry::deflated("bin\\mihomo.exe", core),
    ];
    for (name, data) in extra_bin {
        entries.push(TestZipEntry::deflated(&format!("bin\\{name}"), data));
    }
    entries
}

pub fn valid_package_bytes(ui: &[u8], core: &[u8], extra_bin: &[(&str, &[u8])]) -> Vec<u8> {
    build_zip(&valid_package_entries(ui, core, extra_bin))
}
