//! VMP section builders (`SEC_VMP_POOLS`, `SEC_VMP_METHODS`) and M1.1 bytecode emitter.

use crate::shld::isa;
use crate::shld::perm::OpcodePermutation;
use core::fmt;
use std::collections::HashMap;

pub const POOL_HEADER_SIZE: usize = 48;
pub const METHODS_HEADER_SIZE: usize = 32;
pub const METHOD_META_SIZE: usize = 32;
pub const TRY_ENTRY_SIZE: usize = 16;
pub const MAX_VMP_REGISTERS: u16 = 240;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmpBuildError {
    TooManyRegisters(u16),
    UnresolvedLabel(String),
    DuplicateLabel(String),
    OffsetOutOfRange,
    SizeOverflow,
}

impl fmt::Display for VmpBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyRegisters(n) => write!(f, "registers_size {n} exceeds {MAX_VMP_REGISTERS}"),
            Self::UnresolvedLabel(name) => write!(f, "unresolved jump label: {name}"),
            Self::DuplicateLabel(name) => write!(f, "duplicate jump label: {name}"),
            Self::OffsetOutOfRange => write!(f, "jump offset overflows i32"),
            Self::SizeOverflow => write!(f, "VMP section exceeds u32 limits"),
        }
    }
}

impl std::error::Error for VmpBuildError {}

/// 48-byte `SEC_VMP_POOLS` header (`docs/shield-dex.md` §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolHeader {
    pub string_count: u32,
    pub type_count: u32,
    pub field_count: u32,
    pub method_count: u32,
    pub string_tbl_off: u32,
    pub type_tbl_off: u32,
    pub field_tbl_off: u32,
    pub method_tbl_off: u32,
    pub param_kinds_off: u32,
    pub param_kinds_len: u32,
    pub str_blob_off: u32,
    pub str_blob_len: u32,
}

impl PoolHeader {
    #[must_use]
    pub fn empty() -> Self {
        let off = POOL_HEADER_SIZE as u32;
        Self {
            string_count: 0,
            type_count: 0,
            field_count: 0,
            method_count: 0,
            string_tbl_off: off,
            type_tbl_off: off,
            field_tbl_off: off,
            method_tbl_off: off,
            param_kinds_off: off,
            param_kinds_len: 0,
            str_blob_off: off,
            str_blob_len: 0,
        }
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; POOL_HEADER_SIZE] {
        let mut buf = [0u8; POOL_HEADER_SIZE];
        let fields = [
            self.string_count,
            self.type_count,
            self.field_count,
            self.method_count,
            self.string_tbl_off,
            self.type_tbl_off,
            self.field_tbl_off,
            self.method_tbl_off,
            self.param_kinds_off,
            self.param_kinds_len,
            self.str_blob_off,
            self.str_blob_len,
        ];
        for (idx, value) in fields.into_iter().enumerate() {
            buf[idx * 4..(idx + 1) * 4].copy_from_slice(&value.to_le_bytes());
        }
        buf
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TryEntry {
    pub start_pc: u32,
    pub end_pc: u32,
    pub handler_pc: u32,
    pub catch_type_idx: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmpMethodInput {
    pub declaring_class_idx: u32,
    pub registers_size: u16,
    pub ins_size: u16,
    pub flags: u16,
    pub ret_kind: u8,
    pub param_kinds: Vec<u8>,
    pub code: Vec<u8>,
    pub tries: Vec<TryEntry>,
}

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

/// Serializes `SEC_VMP_METHODS` following `docs/shield-dex.md` §7.3.
pub fn encode_vmp_methods(methods: &[VmpMethodInput]) -> Result<Vec<u8>, VmpBuildError> {
    let method_count = u32::try_from(methods.len()).map_err(|_| VmpBuildError::SizeOverflow)?;
    let dir_off = METHODS_HEADER_SIZE as u32;
    let dir_size = methods
        .len()
        .checked_mul(METHOD_META_SIZE)
        .ok_or(VmpBuildError::SizeOverflow)?;
    let param_kinds_off = METHODS_HEADER_SIZE
        .checked_add(dir_size)
        .ok_or(VmpBuildError::SizeOverflow)?;

    let mut param_kinds_blob = Vec::new();
    let mut code_blob = Vec::new();
    let mut try_entries = Vec::new();
    let mut metas = Vec::with_capacity(methods.len());

    for method in methods {
        if method.registers_size > MAX_VMP_REGISTERS {
            return Err(VmpBuildError::TooManyRegisters(method.registers_size));
        }
        let param_count =
            u8::try_from(method.param_kinds.len()).map_err(|_| VmpBuildError::SizeOverflow)?;
        let param_kinds_rel_off =
            u32::try_from(param_kinds_blob.len()).map_err(|_| VmpBuildError::SizeOverflow)?;
        param_kinds_blob.extend_from_slice(&method.param_kinds);

        let code_off = u32::try_from(code_blob.len()).map_err(|_| VmpBuildError::SizeOverflow)?;
        let code_len = u32::try_from(method.code.len()).map_err(|_| VmpBuildError::SizeOverflow)?;
        code_blob.extend_from_slice(&method.code);

        let try_start_idx =
            u32::try_from(try_entries.len()).map_err(|_| VmpBuildError::SizeOverflow)?;
        let try_count =
            u16::try_from(method.tries.len()).map_err(|_| VmpBuildError::SizeOverflow)?;
        try_entries.extend_from_slice(&method.tries);

        metas.push((
            method.declaring_class_idx,
            code_off,
            code_len,
            try_start_idx,
            param_kinds_rel_off,
            method.registers_size,
            method.ins_size,
            try_count,
            method.flags,
            method.ret_kind,
            param_count,
        ));
    }

    let param_kinds_len =
        u32::try_from(param_kinds_blob.len()).map_err(|_| VmpBuildError::SizeOverflow)?;
    let param_kinds_padded_len = align4(param_kinds_blob.len());
    param_kinds_blob.resize(param_kinds_padded_len, 0);

    let code_blob_off = param_kinds_off
        .checked_add(param_kinds_padded_len)
        .ok_or(VmpBuildError::SizeOverflow)?;
    let code_blob_len = u32::try_from(code_blob.len()).map_err(|_| VmpBuildError::SizeOverflow)?;
    let code_blob_padded_len = align4(code_blob.len());
    code_blob.resize(code_blob_padded_len, 0);

    let try_blob_off = code_blob_off
        .checked_add(code_blob_padded_len)
        .ok_or(VmpBuildError::SizeOverflow)?;
    let try_entry_count =
        u32::try_from(try_entries.len()).map_err(|_| VmpBuildError::SizeOverflow)?;
    let try_blob_size = try_entries
        .len()
        .checked_mul(TRY_ENTRY_SIZE)
        .ok_or(VmpBuildError::SizeOverflow)?;
    let total_size = try_blob_off
        .checked_add(try_blob_size)
        .ok_or(VmpBuildError::SizeOverflow)?;

    let mut out = Vec::with_capacity(total_size);
    // MethodsHeader (32 bytes)
    out.extend_from_slice(&method_count.to_le_bytes());
    out.extend_from_slice(&dir_off.to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(param_kinds_off)
            .map_err(|_| VmpBuildError::SizeOverflow)?
            .to_le_bytes(),
    );
    out.extend_from_slice(&param_kinds_len.to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(code_blob_off)
            .map_err(|_| VmpBuildError::SizeOverflow)?
            .to_le_bytes(),
    );
    out.extend_from_slice(&code_blob_len.to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(try_blob_off)
            .map_err(|_| VmpBuildError::SizeOverflow)?
            .to_le_bytes(),
    );
    out.extend_from_slice(&try_entry_count.to_le_bytes());

    // MethodMeta[method_count] (32 bytes each)
    for (
        declaring_class_idx,
        code_off,
        code_len,
        try_start_idx,
        param_kinds_rel_off,
        registers_size,
        ins_size,
        try_count,
        flags,
        ret_kind,
        param_count,
    ) in metas
    {
        out.extend_from_slice(&declaring_class_idx.to_le_bytes());
        out.extend_from_slice(&code_off.to_le_bytes());
        out.extend_from_slice(&code_len.to_le_bytes());
        out.extend_from_slice(&try_start_idx.to_le_bytes());
        out.extend_from_slice(&param_kinds_rel_off.to_le_bytes());
        out.extend_from_slice(&registers_size.to_le_bytes());
        out.extend_from_slice(&ins_size.to_le_bytes());
        out.extend_from_slice(&try_count.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.push(ret_kind);
        out.push(param_count);
        out.extend_from_slice(&0u16.to_le_bytes());
    }

    out.extend_from_slice(&param_kinds_blob);
    out.extend_from_slice(&code_blob);
    for entry in try_entries {
        out.extend_from_slice(&entry.start_pc.to_le_bytes());
        out.extend_from_slice(&entry.end_pc.to_le_bytes());
        out.extend_from_slice(&entry.handler_pc.to_le_bytes());
        out.extend_from_slice(&entry.catch_type_idx.to_le_bytes());
    }

    Ok(out)
}

struct PendingJump {
    insn_start: usize,
    imm_pos: usize,
    label: String,
}

/// Helper for assembling Milestone 1.1 VMP bytecode with permuted opcodes and label jumps.
pub struct VmpCodeBuilder<'a> {
    perm: &'a OpcodePermutation,
    bytes: Vec<u8>,
    labels: HashMap<String, usize>,
    pending_jumps: Vec<PendingJump>,
}

impl<'a> VmpCodeBuilder<'a> {
    #[must_use]
    pub fn new(perm: &'a OpcodePermutation) -> Self {
        Self {
            perm,
            bytes: Vec::new(),
            labels: HashMap::new(),
            pending_jumps: Vec::new(),
        }
    }

    pub fn label(&mut self, name: &str) -> Result<(), VmpBuildError> {
        if self.labels.contains_key(name) {
            return Err(VmpBuildError::DuplicateLabel(name.to_owned()));
        }
        self.labels.insert(name.to_owned(), self.bytes.len());
        Ok(())
    }

    pub fn nop(&mut self) {
        self.bytes.push(self.perm.encode(isa::opcode::NOP));
    }

    pub fn move_32(&mut self, dst: u8, src: u8) {
        self.bytes.push(self.perm.encode(isa::opcode::MOVE_32));
        self.bytes.push(dst);
        self.bytes.push(src);
    }

    pub fn const_32(&mut self, dst: u8, value: i32) {
        self.bytes.push(self.perm.encode(isa::opcode::CONST_32));
        self.bytes.push(dst);
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    pub fn return_void(&mut self) {
        self.bytes.push(self.perm.encode(isa::opcode::RETURN_VOID));
    }

    pub fn return_32(&mut self, src: u8) {
        self.bytes.push(self.perm.encode(isa::opcode::RETURN_32));
        self.bytes.push(src);
    }

    pub fn goto_label(&mut self, label: &str) {
        let insn_start = self.bytes.len();
        self.bytes.push(self.perm.encode(isa::opcode::GOTO));
        let imm_pos = self.bytes.len();
        self.bytes.extend_from_slice(&0i32.to_le_bytes());
        self.pending_jumps.push(PendingJump {
            insn_start,
            imm_pos,
            label: label.to_owned(),
        });
    }

    pub fn if_i32_label(&mut self, lhs: u8, rhs: u8, condition: u8, label: &str) {
        let insn_start = self.bytes.len();
        self.bytes.push(self.perm.encode(isa::opcode::IF_I32));
        self.bytes.push(lhs);
        self.bytes.push(rhs);
        self.bytes.push(condition);
        let imm_pos = self.bytes.len();
        self.bytes.extend_from_slice(&0i32.to_le_bytes());
        self.pending_jumps.push(PendingJump {
            insn_start,
            imm_pos,
            label: label.to_owned(),
        });
    }

    pub fn if_i32z_label(&mut self, src: u8, condition: u8, label: &str) {
        let insn_start = self.bytes.len();
        self.bytes.push(self.perm.encode(isa::opcode::IF_I32Z));
        self.bytes.push(src);
        self.bytes.push(condition);
        let imm_pos = self.bytes.len();
        self.bytes.extend_from_slice(&0i32.to_le_bytes());
        self.pending_jumps.push(PendingJump {
            insn_start,
            imm_pos,
            label: label.to_owned(),
        });
    }

    pub fn add_i32(&mut self, dst: u8, lhs: u8, rhs: u8) {
        self.bytes.push(self.perm.encode(isa::opcode::ADD_I32));
        self.bytes.push(dst);
        self.bytes.push(lhs);
        self.bytes.push(rhs);
    }

    pub fn sub_i32(&mut self, dst: u8, lhs: u8, rhs: u8) {
        self.bytes.push(self.perm.encode(isa::opcode::SUB_I32));
        self.bytes.push(dst);
        self.bytes.push(lhs);
        self.bytes.push(rhs);
    }

    pub fn mul_i32(&mut self, dst: u8, lhs: u8, rhs: u8) {
        self.bytes.push(self.perm.encode(isa::opcode::MUL_I32));
        self.bytes.push(dst);
        self.bytes.push(lhs);
        self.bytes.push(rhs);
    }

    pub fn finish(mut self) -> Result<Vec<u8>, VmpBuildError> {
        for jump in self.pending_jumps {
            let Some(&target_pc) = self.labels.get(&jump.label) else {
                return Err(VmpBuildError::UnresolvedLabel(jump.label));
            };
            let target_i64 = i64::try_from(target_pc).map_err(|_| VmpBuildError::OffsetOutOfRange)?;
            let start_i64 =
                i64::try_from(jump.insn_start).map_err(|_| VmpBuildError::OffsetOutOfRange)?;
            let rel = i32::try_from(target_i64 - start_i64)
                .map_err(|_| VmpBuildError::OffsetOutOfRange)?;
            self.bytes[jump.imm_pos..jump.imm_pos + 4].copy_from_slice(&rel.to_le_bytes());
        }
        Ok(self.bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoldenSections {
    pub permutation: OpcodePermutation,
    pub isa_bytes: Vec<u8>,
    pub pools_bytes: Vec<u8>,
    pub methods_bytes: Vec<u8>,
}

/// Builds the deterministic Milestone 1.1 Golden sections (`SEC_VMP_ISA`,
/// `SEC_VMP_POOLS`, `SEC_VMP_METHODS`) with method 0 returning `42` and
/// method 1 running a 5..0 decrementing loop returning `5`.
pub fn build_m1_1_golden_sections(seed: u64) -> Result<GoldenSections, VmpBuildError> {
    let perm = OpcodePermutation::from_seed(seed);

    let mut m0 = VmpCodeBuilder::new(&perm);
    m0.nop();
    m0.const_32(0, 10);
    m0.const_32(1, 5);
    m0.mul_i32(2, 0, 1); // 50
    m0.const_32(3, 12);
    m0.sub_i32(2, 2, 3); // 38
    m0.const_32(4, 4);
    m0.add_i32(2, 2, 4); // 42
    m0.move_32(5, 2);
    m0.return_32(5);
    let m0_code = m0.finish()?;

    let mut m1 = VmpCodeBuilder::new(&perm);
    m1.const_32(0, 5); // counter
    m1.const_32(1, 0); // accumulator
    m1.const_32(2, 1); // step
    m1.const_32(3, 0); // zero
    m1.label("loop")?;
    m1.if_i32z_label(0, isa::branch_condition::LE, "exit");
    m1.add_i32(1, 1, 2);
    m1.sub_i32(0, 0, 2);
    m1.goto_label("loop");
    m1.label("exit")?;
    m1.if_i32_label(0, 3, isa::branch_condition::EQ, "ok");
    m1.const_32(1, -1);
    m1.label("ok")?;
    m1.return_32(1);
    let m1_code = m1.finish()?;

    let isa_bytes = perm.decode_table().to_vec();
    let pools_bytes = PoolHeader::empty().to_bytes().to_vec();
    let methods_bytes = encode_vmp_methods(&[
        VmpMethodInput {
            declaring_class_idx: 0,
            registers_size: 6,
            ins_size: 0,
            flags: 0x0001, // is_static
            ret_kind: isa::value_kind::INT,
            param_kinds: Vec::new(),
            code: m0_code,
            tries: Vec::new(),
        },
        VmpMethodInput {
            declaring_class_idx: 0,
            registers_size: 4,
            ins_size: 0,
            flags: 0x0001, // is_static
            ret_kind: isa::value_kind::INT,
            param_kinds: Vec::new(),
            code: m1_code,
            tries: Vec::new(),
        },
    ])?;

    Ok(GoldenSections {
        permutation: perm,
        isa_bytes,
        pools_bytes,
        methods_bytes,
    })
}
