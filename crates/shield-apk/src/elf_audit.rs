//! 16 KB ELF64 compliance audit for 64-bit native libraries, per
//! `docs/shield-apk.md` section 6.
//!
//! Checks every `PT_LOAD` segment for 16 KB `p_align`, offset/vaddr
//! congruence, W^X, and 16 KB page sharing between segments of
//! different permissions (including the `PT_GNU_RELRO` boundary).
//! The self-built `libshield.so` additionally gets a dynamic-export
//! gate: only `JNI_OnLoad` may be exported.

use crate::error::{read_u16, read_u32, read_u64, ApkError};

pub const PAGE_16K: u64 = 0x4000;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const SHT_DYNSYM: u32 = 11;
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const SHN_UNDEF: u16 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProgramHeader {
    p_type: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

/// One 16 KB compliance violation in a 64-bit `.so`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfViolation {
    /// `PT_LOAD` `p_align` below 16 KB.
    LoadAlignTooSmall { segment: usize, align: u64 },
    /// `p_offset % 16K != p_vaddr % 16K` on a `PT_LOAD`.
    LoadNotCongruent { segment: usize },
    /// `PT_LOAD` is readable, writable, and executable.
    WritableExecutableLoad { segment: usize },
    /// Segments with different permissions share a 16 KB page.
    SharedPageAcrossPermissions { first: usize, second: usize },
    /// `PT_GNU_RELRO` end shares its final 16 KB page with writable data.
    RelroBoundarySharesPage,
    /// `libshield.so` exports a dynamic symbol other than `JNI_OnLoad`.
    UnexpectedExport { symbol: String },
    /// `libshield.so` has no readable dynamic symbol table to audit.
    MissingDynamicSymbols,
}

/// Audit one ELF64 object. Returns all violations found; an empty list
/// means 16 KB compliant. `is_shield_library` enables the export gate.
pub fn audit_elf64(bytes: &[u8], is_shield_library: bool) -> Result<Vec<ElfViolation>, ApkError> {
    let headers = parse_program_headers(bytes)?;
    let mut violations = Vec::new();
    let loads: Vec<(usize, &ProgramHeader)> = headers
        .iter()
        .enumerate()
        .filter(|(_, h)| h.p_type == PT_LOAD)
        .collect();

    for &(index, load) in &loads {
        if load.align < PAGE_16K {
            violations.push(ElfViolation::LoadAlignTooSmall {
                segment: index,
                align: load.align,
            });
        }
        if load.offset % PAGE_16K != load.vaddr % PAGE_16K {
            violations.push(ElfViolation::LoadNotCongruent { segment: index });
        }
        if load.flags & (PF_R | PF_W | PF_X) == (PF_R | PF_W | PF_X) {
            violations.push(ElfViolation::WritableExecutableLoad { segment: index });
        }
    }

    // Different permissions must not share a 16 KB page: after RELRO /
    // mprotect, one page cannot be both RX and RW on a 16 KB device.
    for (a_pos, &(a_index, a)) in loads.iter().enumerate() {
        for &(b_index, b) in &loads[a_pos + 1..] {
            if a.flags == b.flags || a.memsz == 0 || b.memsz == 0 {
                continue;
            }
            if page_range(a).0 < page_range(b).1 && page_range(b).0 < page_range(a).1 {
                violations.push(ElfViolation::SharedPageAcrossPermissions {
                    first: a_index,
                    second: b_index,
                });
            }
        }
    }

    if let Some(relro) = headers.iter().find(|h| h.p_type == PT_GNU_RELRO) {
        let relro_end = relro.vaddr + relro.memsz;
        if relro.memsz > 0 && relro_end % PAGE_16K != 0 {
            let last_page = (relro_end - 1) / PAGE_16K;
            let writable_shares = loads.iter().any(|(_, load)| {
                load.flags & PF_W != 0
                    && load.memsz > 0
                    && load.vaddr / PAGE_16K <= last_page
                    && last_page < page_range(load).1
                    && load.vaddr + load.memsz > relro_end
            });
            if writable_shares {
                violations.push(ElfViolation::RelroBoundarySharesPage);
            }
        }
    }

    if is_shield_library {
        match dynamic_exports(bytes)? {
            None => violations.push(ElfViolation::MissingDynamicSymbols),
            Some(exports) => {
                for symbol in exports {
                    if symbol != "JNI_OnLoad" {
                        violations.push(ElfViolation::UnexpectedExport { symbol });
                    }
                }
            }
        }
    }
    Ok(violations)
}

/// 16 KB page range `[first, past_last)` covered by a segment in memory.
fn page_range(header: &ProgramHeader) -> (u64, u64) {
    let first = header.vaddr / PAGE_16K;
    let past_last = (header.vaddr + header.memsz).div_ceil(PAGE_16K);
    (first, past_last)
}

fn parse_program_headers(bytes: &[u8]) -> Result<Vec<ProgramHeader>, ApkError> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return Err(ApkError::BadElf {
            reason: "missing ELF magic",
        });
    }
    if bytes[4] != 2 {
        return Err(ApkError::BadElf {
            reason: "not a 64-bit (ELFCLASS64) object",
        });
    }
    if bytes[5] != 1 {
        return Err(ApkError::BadElf {
            reason: "not little-endian (ELFDATA2LSB)",
        });
    }
    let phoff = read_u64(bytes, 32)? as usize;
    let phentsize = read_u16(bytes, 54)? as usize;
    let phnum = read_u16(bytes, 56)? as usize;
    if phnum == 0 {
        return Err(ApkError::BadElf {
            reason: "no program headers",
        });
    }
    if phentsize < 56 {
        return Err(ApkError::BadElf {
            reason: "program header entry size below 56",
        });
    }
    let mut headers = Vec::with_capacity(phnum);
    for i in 0..phnum {
        let offset = phoff + i * phentsize;
        headers.push(ProgramHeader {
            p_type: read_u32(bytes, offset)?,
            flags: read_u32(bytes, offset + 4)?,
            offset: read_u64(bytes, offset + 8)?,
            vaddr: read_u64(bytes, offset + 16)?,
            filesz: read_u64(bytes, offset + 32)?,
            memsz: read_u64(bytes, offset + 40)?,
            align: read_u64(bytes, offset + 48)?,
        });
    }
    Ok(headers)
}

/// Defined global/weak dynamic symbol names via section headers.
/// `Ok(None)` when the object has no `.dynsym` section to audit.
fn dynamic_exports(bytes: &[u8]) -> Result<Option<Vec<String>>, ApkError> {
    let shoff = read_u64(bytes, 40)? as usize;
    let shentsize = read_u16(bytes, 58)? as usize;
    let shnum = read_u16(bytes, 60)? as usize;
    if shoff == 0 || shnum == 0 || shentsize < 64 {
        return Ok(None);
    }
    for i in 0..shnum {
        let offset = shoff + i * shentsize;
        if read_u32(bytes, offset + 4)? != SHT_DYNSYM {
            continue;
        }
        let symtab_offset = read_u64(bytes, offset + 24)? as usize;
        let symtab_size = read_u64(bytes, offset + 32)? as usize;
        let link = read_u32(bytes, offset + 40)? as usize;
        let entsize = read_u64(bytes, offset + 56)? as usize;
        if entsize < 24 || link >= shnum {
            return Err(ApkError::BadElf {
                reason: "malformed .dynsym section",
            });
        }
        let strtab_header = shoff + link * shentsize;
        let strtab_offset = read_u64(bytes, strtab_header + 24)? as usize;
        let strtab_size = read_u64(bytes, strtab_header + 32)? as usize;
        let strtab = bytes
            .get(strtab_offset..strtab_offset + strtab_size)
            .ok_or(ApkError::Truncated {
                offset: strtab_offset,
            })?;

        let mut exports = Vec::new();
        for sym in 0..symtab_size / entsize {
            let at = symtab_offset + sym * entsize;
            let name_offset = read_u32(bytes, at)? as usize;
            let info = *bytes
                .get(at + 4)
                .ok_or(ApkError::Truncated { offset: at })?;
            let shndx = read_u16(bytes, at + 6)?;
            let bind = info >> 4;
            if shndx == SHN_UNDEF || (bind != STB_GLOBAL && bind != STB_WEAK) || name_offset == 0 {
                continue;
            }
            let name_bytes = strtab
                .get(name_offset..)
                .ok_or(ApkError::BadElf {
                    reason: "dynamic symbol name out of bounds",
                })?
                .split(|&b| b == 0)
                .next()
                .unwrap_or(&[]);
            exports.push(String::from_utf8_lossy(name_bytes).into_owned());
        }
        return Ok(Some(exports));
    }
    Ok(None)
}

/// Whether the object has a `PT_DYNAMIC` segment (sanity helper for
/// inspect output).
pub fn has_dynamic_segment(bytes: &[u8]) -> Result<bool, ApkError> {
    Ok(parse_program_headers(bytes)?
        .iter()
        .any(|h| h.p_type == PT_DYNAMIC))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Seg {
        p_type: u32,
        flags: u32,
        offset: u64,
        vaddr: u64,
        memsz: u64,
        align: u64,
    }

    fn build_elf(segments: &[Seg], dynsym: Option<&[&str]>) -> Vec<u8> {
        let phnum = segments.len();
        let phoff = 64usize;
        let mut out = vec![0u8; phoff + phnum * 56];
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        out[54..56].copy_from_slice(&56u16.to_le_bytes());
        out[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());
        out[58..60].copy_from_slice(&64u16.to_le_bytes());
        for (i, seg) in segments.iter().enumerate() {
            let at = phoff + i * 56;
            out[at..at + 4].copy_from_slice(&seg.p_type.to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&seg.flags.to_le_bytes());
            out[at + 8..at + 16].copy_from_slice(&seg.offset.to_le_bytes());
            out[at + 16..at + 24].copy_from_slice(&seg.vaddr.to_le_bytes());
            out[at + 32..at + 40].copy_from_slice(&seg.memsz.to_le_bytes());
            out[at + 40..at + 48].copy_from_slice(&seg.memsz.to_le_bytes());
            out[at + 48..at + 56].copy_from_slice(&seg.align.to_le_bytes());
        }
        if let Some(names) = dynsym {
            // .dynstr then .dynsym then two section headers.
            let mut strtab = vec![0u8];
            let mut name_offsets = Vec::new();
            for name in names {
                name_offsets.push(strtab.len() as u32);
                strtab.extend_from_slice(name.as_bytes());
                strtab.push(0);
            }
            let strtab_offset = out.len();
            out.extend_from_slice(&strtab);
            let symtab_offset = out.len();
            // Null symbol + one defined global per name.
            out.resize(out.len() + 24 * (names.len() + 1), 0);
            for (i, name_offset) in name_offsets.iter().enumerate() {
                let at = symtab_offset + 24 * (i + 1);
                out[at..at + 4].copy_from_slice(&name_offset.to_le_bytes());
                out[at + 4] = STB_GLOBAL << 4;
                out[at + 6..at + 8].copy_from_slice(&1u16.to_le_bytes());
            }
            let shoff = out.len();
            out.resize(out.len() + 64 * 3, 0);
            out[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
            out[60..62].copy_from_slice(&3u16.to_le_bytes());
            // Section 1: .dynsym (link -> section 2 .dynstr).
            let dynsym_at = shoff + 64;
            out[dynsym_at + 4..dynsym_at + 8].copy_from_slice(&SHT_DYNSYM.to_le_bytes());
            out[dynsym_at + 24..dynsym_at + 32]
                .copy_from_slice(&(symtab_offset as u64).to_le_bytes());
            out[dynsym_at + 32..dynsym_at + 40]
                .copy_from_slice(&((24 * (names.len() + 1)) as u64).to_le_bytes());
            out[dynsym_at + 40..dynsym_at + 44].copy_from_slice(&2u32.to_le_bytes());
            out[dynsym_at + 56..dynsym_at + 64].copy_from_slice(&24u64.to_le_bytes());
            // Section 2: .dynstr.
            let dynstr_at = shoff + 128;
            out[dynstr_at + 24..dynstr_at + 32]
                .copy_from_slice(&(strtab_offset as u64).to_le_bytes());
            out[dynstr_at + 32..dynstr_at + 40]
                .copy_from_slice(&(strtab.len() as u64).to_le_bytes());
        }
        out
    }

    fn load(flags: u32, offset: u64, vaddr: u64, memsz: u64, align: u64) -> Seg {
        Seg {
            p_type: PT_LOAD,
            flags,
            offset,
            vaddr,
            memsz,
            align,
        }
    }

    #[test]
    fn compliant_16k_library_passes() {
        let elf = build_elf(
            &[
                load(PF_R | PF_X, 0, 0, 0x8000, 0x4000),
                load(PF_R | PF_W, 0x8000, 0x8000, 0x4000, 0x4000),
            ],
            None,
        );
        assert_eq!(audit_elf64(&elf, false).unwrap(), vec![]);
    }

    #[test]
    fn flags_4k_align_incongruence_and_rwx() {
        let elf = build_elf(&[load(PF_R | PF_W | PF_X, 0x1000, 0, 0x1000, 0x1000)], None);
        let violations = audit_elf64(&elf, false).unwrap();
        assert!(violations.contains(&ElfViolation::LoadAlignTooSmall {
            segment: 0,
            align: 0x1000
        }));
        assert!(violations.contains(&ElfViolation::LoadNotCongruent { segment: 0 }));
        assert!(violations.contains(&ElfViolation::WritableExecutableLoad { segment: 0 }));
    }

    #[test]
    fn flags_shared_page_and_relro_boundary() {
        let elf = build_elf(
            &[
                load(PF_R | PF_X, 0, 0, 0x3000, 0x4000),
                load(PF_R | PF_W, 0x3000, 0x3000, 0x2000, 0x4000),
                Seg {
                    p_type: PT_GNU_RELRO,
                    flags: PF_R,
                    offset: 0x3000,
                    vaddr: 0x3000,
                    memsz: 0x800,
                    align: 1,
                },
            ],
            None,
        );
        let violations = audit_elf64(&elf, false).unwrap();
        assert!(
            violations.contains(&ElfViolation::SharedPageAcrossPermissions {
                first: 0,
                second: 1
            })
        );
        assert!(violations.contains(&ElfViolation::RelroBoundarySharesPage));
    }

    #[test]
    fn shield_export_gate() {
        let segments = [load(PF_R | PF_X, 0, 0, 0x4000, 0x4000)];
        let ok = build_elf(&segments, Some(&["JNI_OnLoad"]));
        assert_eq!(audit_elf64(&ok, true).unwrap(), vec![]);
        let extra = build_elf(&segments, Some(&["JNI_OnLoad", "shield_debug_dump"]));
        assert_eq!(
            audit_elf64(&extra, true).unwrap(),
            vec![ElfViolation::UnexpectedExport {
                symbol: "shield_debug_dump".to_owned()
            }]
        );
        let missing = build_elf(&segments, None);
        assert_eq!(
            audit_elf64(&missing, true).unwrap(),
            vec![ElfViolation::MissingDynamicSymbols]
        );
        // Third-party libraries are not export-gated.
        assert_eq!(audit_elf64(&extra, false).unwrap(), vec![]);
    }

    #[test]
    fn rejects_non_elf64() {
        assert!(matches!(
            audit_elf64(b"dex\n035\0", false),
            Err(ApkError::BadElf { .. })
        ));
        let mut elf32 = build_elf(&[load(PF_R, 0, 0, 0x1000, 0x1000)], None);
        elf32[4] = 1;
        assert!(matches!(
            audit_elf64(&elf32, false),
            Err(ApkError::BadElf { .. })
        ));
    }
}
