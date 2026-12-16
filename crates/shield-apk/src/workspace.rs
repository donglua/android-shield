//! `ApkWorkspace`: the in-memory entry model the protection pipeline
//! rewrites, per `docs/shield-apk.md` section 2.
//!
//! Loading decompresses every retained entry (legacy v1 signature
//! entries and any existing Signing Block are dropped, section 3.1)
//! and verifies CRC-32. Entry order is preserved; injected entries
//! append in injection order, so repacking is deterministic.
//! Unchanged `DEFLATED` entries keep their original compressed
//! stream and are copied verbatim at write time: recompressing
//! untouched native libraries/resources/assets cannot beat the
//! original toolchain's encoder and historically inflated output
//! by double-digit percentages. Any mutation drops the retained
//! stream.
//!
//! Compression policy is applied at write time (section 3.1):
//! `resources.arsc`, `assets/shield.dat`, and injected
//! `libshield.so` are forced `STORED`; `classes*.dex` follow the
//! original `classes.dex` method; pre-existing native libraries keep
//! their original method.

use crate::deflate::{crc32, inflate};
use crate::error::ApkError;
use crate::zip_reader::{dex_index, native_lib_abi, CompressionMethod, ZipArchive};
use crate::zip_writer::{write_zip, WriteEntry};

/// Path of the AEAD payload entry (section 2).
pub const SHIELD_DAT_PATH: &str = "assets/shield.dat";
/// File name of the injected runtime library.
pub const SHIELD_SO_NAME: &str = "libshield.so";

/// Which ABIs receive `libshield.so` when the source APK carries no
/// native libraries at all (section 2, `abiFilter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AbiFilter {
    /// Inject both `arm64-v8a` and `armeabi-v7a`.
    #[default]
    Auto,
    /// Inject only `arm64-v8a`.
    Arm64Only,
}

impl AbiFilter {
    pub fn parse(value: &str) -> Result<Self, ApkError> {
        match value {
            "auto" => Ok(AbiFilter::Auto),
            "arm64-only" => Ok(AbiFilter::Arm64Only),
            _ => Err(ApkError::BadWorkspace {
                reason: "abiFilter must be auto or arm64-only".to_string(),
            }),
        }
    }

    fn default_abis(self) -> &'static [&'static str] {
        match self {
            AbiFilter::Auto => &["arm64-v8a", "armeabi-v7a"],
            AbiFilter::Arm64Only => &["arm64-v8a"],
        }
    }
}

/// One workspace entry: uncompressed payload and retained metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceEntry {
    pub name: String,
    /// Method the entry will be written with, before the section 3.1
    /// policy overrides in [`ApkWorkspace::to_write_entries`].
    pub method: CompressionMethod,
    pub data: Vec<u8>,
    pub central_extra: Vec<u8>,
    pub local_extra: Vec<u8>,
    /// Original DEFLATE stream while `data` is untouched; cleared
    /// by every mutation. `None` for stored or new entries.
    pub original_compressed: Option<Vec<u8>>,
}

/// The mutable APK model shared by pipeline passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApkWorkspace {
    entries: Vec<WorkspaceEntry>,
    /// Compression method of the original `classes.dex`, inherited by
    /// rewritten and appended DEX entries.
    dex_method: CompressionMethod,
}

impl ApkWorkspace {
    /// Load an APK: parse the container, drop v1 signature entries,
    /// decompress retained entries, and verify each CRC-32. Entries
    /// with compression methods other than `STORED`/`DEFLATED` are
    /// rejected explicitly rather than carried through unread.
    pub fn load(bytes: &[u8]) -> Result<Self, ApkError> {
        let archive = ZipArchive::parse(bytes)?;
        let mut entries = Vec::new();
        let mut dex_method = CompressionMethod::Deflated;
        for entry in archive.retained_entries() {
            let raw = &bytes[entry.data_range()];
            let data = match entry.method {
                CompressionMethod::Stored => raw.to_vec(),
                CompressionMethod::Deflated => inflate(raw, entry.uncompressed_size as usize)?,
                CompressionMethod::Other(method) => {
                    return Err(ApkError::BadWorkspace {
                        reason: format!(
                            "entry {} uses unsupported compression method {method}",
                            entry.name
                        ),
                    })
                }
            };
            if data.len() != entry.uncompressed_size as usize || crc32(&data) != entry.crc32 {
                return Err(ApkError::BadWorkspace {
                    reason: format!("entry {} CRC-32 or size mismatch", entry.name),
                });
            }
            if dex_index(&entry.name) == Some(1) {
                dex_method = entry.method;
            }
            entries.push(WorkspaceEntry {
                name: entry.name.clone(),
                method: entry.method,
                data,
                central_extra: entry.central_extra.clone(),
                local_extra: entry.local_extra.clone(),
                original_compressed: (entry.method == CompressionMethod::Deflated)
                    .then(|| raw.to_vec()),
            });
        }
        Ok(ApkWorkspace {
            entries,
            dex_method,
        })
    }

    pub fn entries(&self) -> &[WorkspaceEntry] {
        &self.entries
    }

    pub fn entry(&self, name: &str) -> Option<&WorkspaceEntry> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// `classes*.dex` entry names in numeric order.
    pub fn dex_entry_names(&self) -> Vec<String> {
        let mut dex: Vec<(u32, String)> = self
            .entries
            .iter()
            .filter_map(|entry| dex_index(&entry.name).map(|i| (i, entry.name.clone())))
            .collect();
        dex.sort_by_key(|(index, _)| *index);
        dex.into_iter().map(|(_, name)| name).collect()
    }

    /// Distinct ABIs present under `lib/<abi>/`, in first-seen order.
    pub fn native_abis(&self) -> Vec<String> {
        let mut abis: Vec<String> = Vec::new();
        for entry in &self.entries {
            if let Some(abi) = native_lib_abi(&entry.name) {
                if !abis.iter().any(|known| known == abi) {
                    abis.push(abi.to_string());
                }
            }
        }
        abis
    }

    /// Replace an existing entry's payload in place, keeping its
    /// position and metadata. Missing entries are an error: passes
    /// must not silently invent paths.
    pub fn replace_entry(&mut self, name: &str, data: Vec<u8>) -> Result<(), ApkError> {
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.name == name)
            .ok_or(ApkError::BadWorkspace {
                reason: "cannot replace a missing entry".to_string(),
            })?;
        entry.data = data;
        entry.original_compressed = None;
        Ok(())
    }

    /// Remove an entry entirely (extracted secondary DEX files
    /// leave the archive). Missing entries are an error so a
    /// pipeline bug cannot silently keep plaintext code behind.
    pub fn remove_entry(&mut self, name: &str) -> Result<(), ApkError> {
        let position = self
            .entries
            .iter()
            .position(|entry| entry.name == name)
            .ok_or(ApkError::BadWorkspace {
                reason: format!("cannot remove missing entry {name}"),
            })?;
        self.entries.remove(position);
        Ok(())
    }

    /// Rename an entry in place (DEX renumbering after extraction
    /// removes middle entries). Missing source or an existing
    /// target is an error.
    pub fn rename_entry(&mut self, from: &str, to: &str) -> Result<(), ApkError> {
        if from == to {
            return Ok(());
        }
        if self.entry(to).is_some() {
            return Err(ApkError::BadWorkspace {
                reason: format!("cannot rename {from} over existing entry {to}"),
            });
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.name == from)
            .ok_or(ApkError::BadWorkspace {
                reason: format!("cannot rename missing entry {from}"),
            })?;
        entry.name = to.to_string();
        Ok(())
    }

    /// Insert an entry, or replace it in place when it already
    /// exists (re-protecting an already protected APK refreshes the
    /// payload instead of duplicating it).
    pub fn upsert_entry(&mut self, name: &str, method: CompressionMethod, data: Vec<u8>) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.name == name) {
            entry.method = method;
            entry.data = data;
            entry.original_compressed = None;
        } else {
            self.entries.push(WorkspaceEntry {
                name: name.to_string(),
                method,
                data,
                central_extra: Vec::new(),
                local_extra: Vec::new(),
                original_compressed: None,
            });
        }
    }

    /// Append the precompiled bridge DEX as `classes{N+1}.dex`,
    /// where `N` is the current DEX count (section 2). Returns the
    /// entry name used. When the next slot is taken by a
    /// non-contiguous DEX set, the first free index above the
    /// current maximum is used so no entry is overwritten.
    pub fn append_bridge_dex(&mut self, bridge_dex: Vec<u8>) -> String {
        let max_index = self
            .entries
            .iter()
            .filter_map(|entry| dex_index(&entry.name))
            .max()
            .unwrap_or(0);
        let name = if max_index == 0 {
            "classes.dex".to_string()
        } else {
            format!("classes{}.dex", max_index + 1)
        };
        self.entries.push(WorkspaceEntry {
            name: name.clone(),
            method: self.dex_method,
            data: bridge_dex,
            central_extra: Vec::new(),
            local_extra: Vec::new(),
            original_compressed: None,
        });
        name
    }

    /// Write the AEAD payload to `assets/shield.dat`, forced
    /// `STORED` (section 2).
    pub fn inject_payload(&mut self, shield_dat: Vec<u8>) {
        self.upsert_entry(SHIELD_DAT_PATH, CompressionMethod::Stored, shield_dat);
    }

    /// Inject `libshield.so` for each ABI the APK already carries;
    /// when it carries none, fall back to the `abiFilter` defaults.
    /// `library_for` supplies the precompiled library bytes per ABI;
    /// returning `None` for a required ABI is an explicit error, not
    /// a silent skip. Returns the injected entry names.
    pub fn inject_native_libraries(
        &mut self,
        abi_filter: AbiFilter,
        library_for: &dyn Fn(&str) -> Option<Vec<u8>>,
    ) -> Result<Vec<String>, ApkError> {
        let existing = self.native_abis();
        let targets: Vec<String> = if existing.is_empty() {
            abi_filter
                .default_abis()
                .iter()
                .map(|abi| abi.to_string())
                .collect()
        } else {
            existing
        };
        let mut injected = Vec::new();
        for abi in &targets {
            let bytes = library_for(abi).ok_or(ApkError::BadWorkspace {
                reason: format!("no precompiled libshield.so for required ABI {abi}"),
            })?;
            let name = format!("lib/{abi}/{SHIELD_SO_NAME}");
            self.upsert_entry(&name, CompressionMethod::Stored, bytes);
            injected.push(name);
        }
        Ok(injected)
    }

    /// Apply the section 3.1 compression policy and serialize.
    pub fn repack(&self) -> Result<Vec<u8>, ApkError> {
        write_zip(&self.to_write_entries())
    }

    fn to_write_entries(&self) -> Vec<WriteEntry> {
        self.entries
            .iter()
            .map(|entry| {
                let method = if entry.name == "resources.arsc"
                    || entry.name == SHIELD_DAT_PATH
                    || entry.name.ends_with(&format!("/{SHIELD_SO_NAME}"))
                {
                    CompressionMethod::Stored
                } else if dex_index(&entry.name).is_some() {
                    self.dex_method
                } else {
                    entry.method
                };
                // Verbatim copy only when the policy method still
                // matches the original stream's method.
                let precompressed = if method == CompressionMethod::Deflated
                    && entry.method == CompressionMethod::Deflated
                {
                    entry.original_compressed.clone()
                } else {
                    None
                };
                WriteEntry {
                    name: entry.name.clone(),
                    method,
                    data: entry.data.clone(),
                    central_extra: entry.central_extra.clone(),
                    local_extra: entry.local_extra.clone(),
                    precompressed,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::align::audit_alignment;
    use crate::zip_writer::write_zip;

    fn source_apk() -> Vec<u8> {
        write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                [3, 0, 8, 0].repeat(16),
            ),
            WriteEntry::new(
                "classes.dex",
                CompressionMethod::Deflated,
                b"dex\n035\0".repeat(64),
            ),
            WriteEntry::new(
                "classes2.dex",
                CompressionMethod::Deflated,
                b"dex\n035\0".repeat(32),
            ),
            WriteEntry::new(
                "resources.arsc",
                CompressionMethod::Deflated,
                [2, 0, 12, 0].repeat(16),
            ),
            WriteEntry::new(
                "META-INF/MANIFEST.MF",
                CompressionMethod::Deflated,
                b"Manifest-Version: 1.0\n".to_vec(),
            ),
            WriteEntry::new(
                "META-INF/CERT.RSA",
                CompressionMethod::Stored,
                vec![0x30; 64],
            ),
            WriteEntry::new(
                "lib/arm64-v8a/libx.so",
                CompressionMethod::Deflated,
                [0x7f, b'E', b'L', b'F'].repeat(64),
            ),
        ])
        .unwrap()
    }

    #[test]
    fn load_drops_v1_entries_and_repack_applies_policy() {
        let mut workspace = ApkWorkspace::load(&source_apk()).unwrap();
        assert!(workspace.entry("META-INF/MANIFEST.MF").is_none());
        assert!(workspace.entry("META-INF/CERT.RSA").is_none());
        assert_eq!(
            workspace.dex_entry_names(),
            vec!["classes.dex", "classes2.dex"]
        );
        assert_eq!(workspace.native_abis(), vec!["arm64-v8a"]);

        workspace
            .replace_entry("classes.dex", b"dex\n035\0rewritten".to_vec())
            .unwrap();
        let bridge = workspace.append_bridge_dex(b"dex\n035\0bridge".to_vec());
        assert_eq!(bridge, "classes3.dex");
        workspace.inject_payload(b"SHLDpayload".to_vec());
        let injected = workspace
            .inject_native_libraries(AbiFilter::Auto, &|abi| {
                (abi == "arm64-v8a").then(|| [0x7f, b'E', b'L', b'F'].repeat(32))
            })
            .unwrap();
        assert_eq!(injected, vec!["lib/arm64-v8a/libshield.so"]);

        let bytes = workspace.repack().unwrap();
        let archive = ZipArchive::parse(&bytes).unwrap();
        assert!(audit_alignment(&archive.entries).is_empty());
        // Policy: resources.arsc forced STORED, dex follows original
        // DEFLATED, pre-existing .so keeps DEFLATED, injected .so and
        // payload STORED.
        assert_eq!(
            archive.entry("resources.arsc").unwrap().method,
            CompressionMethod::Stored
        );
        assert_eq!(
            archive.entry("classes.dex").unwrap().method,
            CompressionMethod::Deflated
        );
        assert_eq!(
            archive.entry("classes3.dex").unwrap().method,
            CompressionMethod::Deflated
        );
        assert_eq!(
            archive.entry("lib/arm64-v8a/libx.so").unwrap().method,
            CompressionMethod::Deflated
        );
        let shield_so = archive.entry("lib/arm64-v8a/libshield.so").unwrap();
        assert_eq!(shield_so.method, CompressionMethod::Stored);
        assert_eq!(shield_so.data_offset % 16_384, 0);
        let arsc = archive.entry("resources.arsc").unwrap();
        assert_eq!(arsc.data_offset % 4, 0);
        assert_eq!(
            archive.entry("AndroidManifest.xml").unwrap().method,
            CompressionMethod::Deflated
        );
        let payload = archive.entry(SHIELD_DAT_PATH).unwrap();
        assert_eq!(payload.method, CompressionMethod::Stored);
        assert_eq!(payload.data_offset % 4, 0);

        // Round-trip: reloading the repacked APK is stable.
        let reloaded = ApkWorkspace::load(&bytes).unwrap();
        assert_eq!(reloaded.repack().unwrap(), bytes);
    }

    #[test]
    fn unchanged_deflated_entries_copy_original_stream_verbatim() {
        // A DEFLATE stream no encoder here would produce: stored
        // blocks around highly compressible data. Repacking an
        // untouched entry must copy it byte-for-byte instead of
        // recompressing (recompression of untouched libraries and
        // resources is what inflated protected APKs).
        let data = vec![b'x'; 5000];
        let mut stream = vec![0b0000_0001u8];
        stream.extend_from_slice(&5000u16.to_le_bytes());
        stream.extend_from_slice(&(!5000u16).to_le_bytes());
        stream.extend_from_slice(&data);
        let mut entry = WriteEntry::new(
            "lib/arm64-v8a/libbig.so",
            CompressionMethod::Deflated,
            data.clone(),
        );
        entry.precompressed = Some(stream.clone());
        let apk = write_zip(&[
            WriteEntry::new(
                "classes.dex",
                CompressionMethod::Deflated,
                b"dex\n035\0".repeat(64),
            ),
            entry,
        ])
        .unwrap();

        let workspace = ApkWorkspace::load(&apk).unwrap();
        let repacked = workspace.repack().unwrap();
        let archive = ZipArchive::parse(&repacked).unwrap();
        let so = archive.entry("lib/arm64-v8a/libbig.so").unwrap();
        assert_eq!(&repacked[so.data_range()], stream.as_slice());

        // Mutating the entry drops the retained stream and the new
        // payload is compressed normally (far below stored size).
        let mut workspace = ApkWorkspace::load(&apk).unwrap();
        workspace
            .replace_entry("lib/arm64-v8a/libbig.so", data)
            .unwrap();
        let repacked = workspace.repack().unwrap();
        let archive = ZipArchive::parse(&repacked).unwrap();
        let so = archive.entry("lib/arm64-v8a/libbig.so").unwrap();
        assert!(so.compressed_size < 500);
    }

    #[test]
    fn abi_filter_defaults_for_pure_java_apk() {
        let apk = write_zip(&[WriteEntry::new(
            "classes.dex",
            CompressionMethod::Stored,
            b"dex\n035\0".to_vec(),
        )])
        .unwrap();
        let mut workspace = ApkWorkspace::load(&apk).unwrap();
        let injected = workspace
            .inject_native_libraries(AbiFilter::Auto, &|_| Some(vec![1, 2, 3]))
            .unwrap();
        assert_eq!(
            injected,
            vec!["lib/arm64-v8a/libshield.so", "lib/armeabi-v7a/libshield.so"]
        );

        let mut workspace = ApkWorkspace::load(&apk).unwrap();
        let injected = workspace
            .inject_native_libraries(AbiFilter::Arm64Only, &|_| Some(vec![1]))
            .unwrap();
        assert_eq!(injected, vec!["lib/arm64-v8a/libshield.so"]);

        // A missing precompiled library is an explicit error.
        let mut workspace = ApkWorkspace::load(&apk).unwrap();
        assert!(matches!(
            workspace.inject_native_libraries(AbiFilter::Auto, &|_| None),
            Err(ApkError::BadWorkspace { .. })
        ));
    }

    #[test]
    fn replace_missing_entry_is_an_error() {
        let mut workspace = ApkWorkspace::load(&source_apk()).unwrap();
        assert!(workspace.replace_entry("nope.dex", vec![]).is_err());
    }

    #[test]
    fn remove_entry_drops_extracted_dex_and_errors_when_missing() {
        let mut workspace = ApkWorkspace::load(&source_apk()).unwrap();
        workspace.remove_entry("classes2.dex").unwrap();
        assert!(workspace.entry("classes2.dex").is_none());
        assert_eq!(workspace.dex_entry_names(), vec!["classes.dex"]);
        // Bridge DEX then lands in the freed classes2 slot.
        assert_eq!(
            workspace.append_bridge_dex(b"dex\n035\0bridge".to_vec()),
            "classes2.dex"
        );
        assert!(workspace.remove_entry("classes9.dex").is_err());
    }
}
