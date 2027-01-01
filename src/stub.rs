use crate::compress::{
    ArxCbcParams, FNV64_OFFSET, FNV64_PRIME, LCG_ADD, LCG_MULT, POST_XFORM_SALT, SEC_KEY_MIX,
    SM_GAMMA, SM_MUL1, SM_MUL2,
};
use crate::x64_asm::{Label, Reg, Reg::*, X64Asm};
use crate::{
    FLAG_ARX_CBC, FLAG_ARX_STREAM, FLAG_CHAIN_KEYS, FLAG_ENCRYPTED, FLAG_HASH_OEP, FLAG_IS_DLL,
    FLAG_POST_XFORM, FLAG_RUNTIME_HASH, FLAG_VERIFY_SECTIONS, FLAG_WIPE_PACKED, SEC_FLAG_BCJ,
    SEC_FLAG_BCJ_JCC, SEC_FLAG_BCJ_RIP, SEC_FLAG_DELTA4, SEC_FLAG_DELTA8, SEC_FLAG_STORED,
    SEC_PROT_MASK,
};

pub const HDR_FLAGS: i32 = 8;
pub const HDR_SEC_COUNT: i32 = 12;
pub const HDR_ORIG_OEP: i32 = 16;
pub const HDR_ORIG_IMPORT: i32 = 20;
pub const HDR_ORIG_RELOC_RVA: i32 = 24;
pub const HDR_ORIG_RELOC_SIZE: i32 = 28;
pub const HDR_ORIG_TLS: i32 = 32;
pub const HDR_STUB_IAT: i32 = 36;
pub const HDR_ORIG_IMAGE_BASE: i32 = 40;
pub const HDR_STREAM_KEY: i32 = 48;
pub const HDR_SEC_TABLE: i32 = 56;
pub const HDR_OUTER_TLS_IDX_RVA: i32 = 128;
pub const HDR_INIT_STATE_RVA: i32 = 140;
pub const HDR_RUNTIME_FNV64: i32 = 144;
pub const HDR_STUB_SEED: i32 = 152;
pub const HDR_DESC_SIZE: i32 = 160;
pub const HDR_STOLEN_OEP_LEN: i32 = 164;
pub const HDR_STOLEN_STUB_RVA: i32 = 168;
pub const HDR_HEADER_HASH_BYTES: i32 = 172;
pub const HDR_ORIG_DELAY_IMPORT: i32 = 176;
pub const HDR_ORIG_TLS_CB_COUNT: i32 = 180;
pub const HDR_POST_XFORM_RVA: i32 = 184;
pub const HDR_POST_XFORM_META: i32 = 188;

pub const DESC_SIZE: i32 = 32;
pub const DESC_SIZE_V2: i32 = 40;
pub const DESC_DEST_RVA: i32 = 0;
pub const DESC_UNPACKED_SIZE: i32 = 4;
pub const DESC_COMP_RVA: i32 = 8;
pub const DESC_COMP_SIZE: i32 = 12;
pub const DESC_VSIZE: i32 = 16;
pub const DESC_WIN_PROT: i32 = 20;
pub const DESC_SEC_FNV64: i32 = 32;

pub const IAT_LOAD_LIBRARY_A: i32 = 0;
pub const IAT_GET_PROC_ADDR: i32 = 8;
pub const IAT_VIRTUAL_PROTECT: i32 = 16;
pub const IAT_EXIT_PROCESS: i32 = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StubRegAlloc {
    pub r_base: Reg,
    pub r_hdr: Reg,
    pub r_iat: Reg,
    pub r_desc: Reg,
    pub r_idx: Reg,
    pub r_cnt: Reg,
    pub t0: Reg,
    pub t1: Reg,
    pub t2: Reg,
    pub t3: Reg,
    pub save_order: [Reg; 8],
    pub slot_sec_end: i32,
    pub slot_sec_start: i32,
    pub slot_saved_rcx: i32,
    pub slot_saved_rdx: i32,
    pub slot_saved_r8: i32,
    pub slot_cum_fnv: i32,
    pub slot_weyl: i32,
    pub slot_aux_fnv: i32,
    pub slot_cff_state: i32,
    pub phase_order: u8,
    pub frame_size: i32,
}

impl Default for StubRegAlloc {
    fn default() -> Self {
        Self {
            r_base: R12,
            r_hdr: R13,
            r_iat: R14,
            r_desc: R15,
            r_idx: Rbx,
            r_cnt: Rbp,
            t0: R8,
            t1: R9,
            t2: R10,
            t3: R11,
            save_order: [Rbx, Rbp, Rsi, Rdi, R12, R13, R14, R15],
            slot_sec_end: 0x28,
            slot_sec_start: 0x30,
            slot_saved_rcx: 0x38,
            slot_saved_rdx: 0x40,
            slot_saved_r8: 0x48,
            slot_cum_fnv: 0x50,
            slot_weyl: 0x58,
            slot_aux_fnv: 0x60,
            slot_cff_state: 0x68,
            phase_order: 0,
            frame_size: 0x78,
        }
    }
}

fn next_prng(state: &mut u64) -> u64 {
    *state = state.wrapping_add(SM_GAMMA);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(SM_MUL1);
    z = (z ^ (z >> 27)).wrapping_mul(SM_MUL2);
    z ^ (z >> 31)
}

fn shuffle_slice<T>(arr: &mut [T], state: &mut u64) {
    let mut i = arr.len();
    while i > 1 {
        i -= 1;
        let j = (next_prng(state) as usize) % (i + 1);
        arr.swap(i, j);
    }
}

impl StubRegAlloc {
    pub fn from_seed(seed: u64) -> Self {
        if seed == 0 {
            return Self::default();
        }
        let mut s = seed ^ 0x517C_C1B7_2722_0A95;
        let mut persistent = [Rbx, Rbp, R12, R13, R14, R15];
        shuffle_slice(&mut persistent, &mut s);
        let mut temps = [R8, R9, R10, R11];
        shuffle_slice(&mut temps, &mut s);
        let mut save_order = [Rbx, Rbp, Rsi, Rdi, R12, R13, R14, R15];
        shuffle_slice(&mut save_order, &mut s);
        let mut slots = [0x28i32, 0x30, 0x38, 0x40, 0x48, 0x50, 0x58, 0x60, 0x68];
        shuffle_slice(&mut slots, &mut s);
        let phase_order = (next_prng(&mut s) % 3) as u8;
        let frame_size = if (next_prng(&mut s) & 1) == 0 {
            0x78
        } else {
            0x88
        };
        Self {
            r_base: persistent[0],
            r_hdr: persistent[1],
            r_iat: persistent[2],
            r_desc: persistent[3],
            r_idx: persistent[4],
            r_cnt: persistent[5],
            t0: temps[0],
            t1: temps[1],
            t2: temps[2],
            t3: temps[3],
            save_order,
            slot_sec_end: slots[0],
            slot_sec_start: slots[1],
            slot_saved_rcx: slots[2],
            slot_saved_rdx: slots[3],
            slot_saved_r8: slots[4],
            slot_cum_fnv: slots[5],
            slot_weyl: slots[6],
            slot_aux_fnv: slots[7],
            slot_cff_state: slots[8],
            phase_order,
            frame_size,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RipFixup {
    pub offset_in_stolen: usize,
    pub disp_offset: usize,
    pub orig_target_rva: u32,
    pub insn_len: u8,
}

pub struct StubBuildConfig<'a> {
    pub stub_section_rva: u32,
    pub stub_entry_rva: u32,
    pub orig_oep_rva: u32,
    pub desc_size: i32,
    pub verify_header: bool,
    pub arx_cbc_params: Option<ArxCbcParams>,
    pub alloc: StubRegAlloc,
    pub stolen_oep_bytes: &'a [u8],
    pub stolen_rip_fixups: &'a [RipFixup],
}

pub fn build_x64_unpacker_stub(
    stub_section_rva: u32,
    stub_entry_rva: u32,
) -> Result<Vec<u8>, String> {
    let cfg = StubBuildConfig {
        stub_section_rva,
        stub_entry_rva,
        orig_oep_rva: 0,
        desc_size: DESC_SIZE,
        verify_header: false,
        arx_cbc_params: None,
        alloc: StubRegAlloc::default(),
        stolen_oep_bytes: &[],
        stolen_rip_fixups: &[],
    };
    let (code, _) = build_x64_unpacker_stub_ex(&cfg)?;
    Ok(code)
}

fn emit_epilogue_pops(a: &mut X64Asm, alloc: &StubRegAlloc) {
    a.add_ri64(Rsp, alloc.frame_size);
    for &reg in alloc.save_order.iter().rev() {
        a.pop(reg);
    }
}

fn emit_relocs_phase(a: &mut X64Asm, alloc: &StubRegAlloc) {
    let reloc_done = a.new_label();
    let reloc_blk_loop = a.new_label();
    let reloc_ent_loop = a.new_label();
    let reloc_chk3 = a.new_label();
    let reloc_ent_next = a.new_label();
    let reloc_blk_next = a.new_label();

    a.mov_rr64(alloc.r_cnt, alloc.r_base);
    a.mov_rm64(Rax, alloc.r_hdr, HDR_ORIG_IMAGE_BASE);
    a.sub_rr64(alloc.r_cnt, Rax);
    a.test_rr64(alloc.r_cnt, alloc.r_cnt);
    a.je(reloc_done);

    a.mov_rm32(Rax, alloc.r_hdr, HDR_ORIG_RELOC_RVA);
    a.test_rr32(Rax, Rax);
    a.je(reloc_done);
    a.mov_rm32(Rcx, alloc.r_hdr, HDR_ORIG_RELOC_SIZE);
    a.cmp_ri32(Rcx, 8);
    a.jb(reloc_done);

    a.lea_base_index(Rsi, alloc.r_base, Rax);
    a.lea_base_index(alloc.t0, Rsi, Rcx);

    a.bind(reloc_blk_loop);
    a.lea_mem(Rax, Rsi, 8);
    a.cmp_rr64(Rax, alloc.t0);
    a.ja(reloc_done);

    a.mov_rm32(alloc.t1, Rsi, 0);
    a.mov_rm32(alloc.t2, Rsi, 4);
    a.cmp_ri32(alloc.t2, 8);
    a.jb(reloc_done);

    a.lea_base_index(Rax, Rsi, alloc.t2);
    a.cmp_rr64(Rax, alloc.t0);
    a.ja(reloc_done);

    a.mov_rr32(Rcx, alloc.t2);
    a.sub_ri32(Rcx, 8);
    a.shr_ri32(Rcx, 1);
    a.lea_mem(Rdx, Rsi, 8);

    a.bind(reloc_ent_loop);
    a.test_rr32(Rcx, Rcx);
    a.je(reloc_blk_next);

    a.movzx_r32_m16(Rax, Rdx, 0);
    a.mov_rr32(alloc.t3, Rax);
    a.shr_ri32(alloc.t3, 12);
    a.and_ri32(Rax, 0x0FFF);
    a.add_rr32(Rax, alloc.t1);
    a.lea_base_index(Rdi, alloc.r_base, Rax);

    a.cmp_ri32(alloc.t3, 10);
    a.jne(reloc_chk3);
    a.add_mr64(Rdi, alloc.r_cnt);
    a.jmp(reloc_ent_next);

    a.bind(reloc_chk3);
    a.cmp_ri32(alloc.t3, 3);
    a.jne(reloc_ent_next);
    a.add_mr32(Rdi, alloc.r_cnt);

    a.bind(reloc_ent_next);
    a.add_ri64(Rdx, 2);
    a.dec32(Rcx);
    a.jmp(reloc_ent_loop);

    a.bind(reloc_blk_next);
    a.add_rr64(Rsi, alloc.t2);
    a.jmp(reloc_blk_loop);

    a.bind(reloc_done);
}

fn emit_tls_idx_phase(a: &mut X64Asm, alloc: &StubRegAlloc) {
    let tls_idx_done = a.new_label();
    a.mov_rm32(Rax, alloc.r_hdr, HDR_OUTER_TLS_IDX_RVA);
    a.test_rr32(Rax, Rax);
    a.je(tls_idx_done);
    a.mov_rm32(Rcx, alloc.r_hdr, HDR_ORIG_TLS);
    a.test_rr32(Rcx, Rcx);
    a.je(tls_idx_done);
    a.lea_base_index(Rdx, alloc.r_base, Rax);
    a.mov_rm32(Rax, Rdx, 0);
    a.lea_base_index(alloc.r_idx, alloc.r_base, Rcx);
    a.mov_rm64(Rcx, alloc.r_idx, 16);
    a.test_rr64(Rcx, Rcx);
    a.je(tls_idx_done);
    a.mov_mr32(Rcx, 0, Rax);
    a.bind(tls_idx_done);
}

fn emit_imports_phase(
    a: &mut X64Asm,
    alloc: &StubRegAlloc,
    imp_fail_dll: Label,
    imp_fail_sym: Label,
) {
    let imp_done = a.new_label();
    let imp_dll_loop = a.new_label();
    let imp_thunk_loop = a.new_label();
    let imp_by_ord = a.new_label();
    let imp_call_gpa = a.new_label();
    let imp_next_dll = a.new_label();

    a.mov_rm32(Rax, alloc.r_hdr, HDR_ORIG_IMPORT);
    a.test_rr32(Rax, Rax);
    a.je(imp_done);
    a.lea_base_index(alloc.r_idx, alloc.r_base, Rax);

    a.bind(imp_dll_loop);
    a.mov_rm32(Rax, alloc.r_idx, 12);
    a.test_rr32(Rax, Rax);
    a.je(imp_done);
    a.mov_rm32(Rdx, alloc.r_idx, 16);
    a.test_rr32(Rdx, Rdx);
    a.je(imp_done);

    a.lea_base_index(Rcx, alloc.r_base, Rax);
    a.call_m64(alloc.r_iat, IAT_LOAD_LIBRARY_A);
    a.test_rr64(Rax, Rax);
    a.je(imp_fail_dll);
    a.mov_rr64(alloc.r_cnt, Rax);

    a.mov_rm32(Rax, alloc.r_idx, 0);
    a.mov_rm32(Rdx, alloc.r_idx, 16);
    a.test_rr32(Rax, Rax);
    let ilt_ready = a.new_label();
    a.jne(ilt_ready);
    a.mov_rr32(Rax, Rdx);
    a.bind(ilt_ready);

    a.lea_base_index(Rsi, alloc.r_base, Rax);
    a.lea_base_index(Rdi, alloc.r_base, Rdx);

    a.bind(imp_thunk_loop);
    a.mov_rm64(Rax, Rsi, 0);
    a.test_rr64(Rax, Rax);
    a.je(imp_next_dll);

    a.bt_ri64(Rax, 63);
    a.jc(imp_by_ord);

    a.lea_base_index(Rdx, alloc.r_base, Rax);
    a.add_ri64(Rdx, 2);
    a.jmp(imp_call_gpa);

    a.bind(imp_by_ord);
    a.and_ri32(Rax, 0xFFFF);
    a.mov_rr64(Rdx, Rax);

    a.bind(imp_call_gpa);
    a.mov_rr64(Rcx, alloc.r_cnt);
    a.call_m64(alloc.r_iat, IAT_GET_PROC_ADDR);
    a.test_rr64(Rax, Rax);
    a.je(imp_fail_sym);

    a.mov_mr64(Rdi, 0, Rax);
    a.add_ri64(Rsi, 8);
    a.add_ri64(Rdi, 8);
    a.jmp(imp_thunk_loop);

    a.bind(imp_next_dll);
    a.add_ri64(alloc.r_idx, 20);
    a.jmp(imp_dll_loop);

    a.bind(imp_done);
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StubHardeningConfig {
    pub stub_seed: u64,
    pub cff_enabled: bool,
    pub hash_oep: bool,
    pub post_xform: bool,
    pub dynamic_stolen_jump: bool,
}

fn emit_synth_u64(
    a: &mut X64Asm,
    dst: Reg,
    tmp: Reg,
    r_hdr: Reg,
    target: u64,
    seed_val: u64,
    rng: &mut u64,
) {
    let variant = (next_prng(rng) & 3) as u8;
    let rot = (5 + (next_prng(rng) % 53)) as u8;
    let share_b = next_prng(rng) | 1;
    let k_rot = seed_val.rotate_right(u32::from(rot));
    match variant {
        0 => {
            let share_a = (target ^ k_rot).wrapping_sub(share_b);
            a.mov_ri64(dst, share_a);
            a.mov_ri64(tmp, share_b);
            a.add_rr64(dst, tmp);
            a.mov_rm64(tmp, r_hdr, HDR_STUB_SEED);
            a.ror_ri64(tmp, rot);
            a.xor_rr64(dst, tmp);
        }
        1 => {
            let share_a = target.wrapping_add(share_b) ^ k_rot;
            a.mov_ri64(dst, share_a);
            a.mov_rm64(tmp, r_hdr, HDR_STUB_SEED);
            a.ror_ri64(tmp, rot);
            a.xor_rr64(dst, tmp);
            a.mov_ri64(tmp, share_b);
            a.sub_rr64(dst, tmp);
        }
        2 => {
            let share_a = target.wrapping_sub(k_rot) ^ share_b;
            a.mov_ri64(dst, share_a);
            a.mov_ri64(tmp, share_b);
            a.xor_rr64(dst, tmp);
            a.mov_rm64(tmp, r_hdr, HDR_STUB_SEED);
            a.ror_ri64(tmp, rot);
            a.add_rr64(dst, tmp);
        }
        _ => {
            let share_a = target.rotate_left(u32::from(rot)) ^ share_b ^ k_rot;
            a.mov_ri64(dst, share_a);
            a.mov_ri64(tmp, share_b);
            a.xor_rr64(dst, tmp);
            a.mov_rm64(tmp, r_hdr, HDR_STUB_SEED);
            a.ror_ri64(tmp, rot);
            a.xor_rr64(dst, tmp);
            a.ror_ri64(dst, rot);
        }
    }
}

fn emit_vprotect_phase(a: &mut X64Asm, alloc: &StubRegAlloc, desc_size: i32, unpack_fail: Label) {
    let prot_loop = a.new_label();
    let prot_next = a.new_label();
    let prot_done = a.new_label();

    a.xor_rr32(alloc.r_idx, alloc.r_idx);
    a.mov_rm32(alloc.r_cnt, alloc.r_hdr, HDR_SEC_COUNT);
    a.mov_rm32(Rax, alloc.r_hdr, HDR_SEC_TABLE);
    a.lea_base_index(alloc.r_desc, alloc.r_base, Rax);

    a.bind(prot_loop);
    a.cmp_rr32(alloc.r_idx, alloc.r_cnt);
    a.jae(prot_done);

    a.mov_rm32(Rdx, alloc.r_desc, DESC_VSIZE);
    a.test_rr32(Rdx, Rdx);
    a.je(prot_next);

    a.mov_rm32(Rax, alloc.r_desc, DESC_DEST_RVA);
    a.lea_base_index(Rcx, alloc.r_base, Rax);
    a.mov_rm32(R8, alloc.r_desc, DESC_WIN_PROT);
    a.and_ri32(R8, SEC_PROT_MASK as i32);
    a.lea_mem(R9, Rsp, 0x20);
    a.call_m64(alloc.r_iat, IAT_VIRTUAL_PROTECT);
    a.test_rr32(Rax, Rax);
    a.je(unpack_fail);

    a.bind(prot_next);
    a.add_ri64(alloc.r_desc, desc_size);
    a.inc64(alloc.r_idx);
    a.jmp(prot_loop);

    a.bind(prot_done);
}

fn emit_tls_cb_phase(a: &mut X64Asm, alloc: &StubRegAlloc) {
    let tls_done = a.new_label();
    let tls_loop = a.new_label();

    a.mov_rm32(Rax, alloc.r_hdr, HDR_ORIG_TLS);
    a.test_rr32(Rax, Rax);
    a.je(tls_done);

    a.lea_base_index(alloc.r_idx, alloc.r_base, Rax);
    a.mov_rm64(Rsi, alloc.r_idx, 24);
    a.test_rr64(Rsi, Rsi);
    a.je(tls_done);

    a.bind(tls_loop);
    a.mov_rm64(Rax, Rsi, 0);
    a.test_rr64(Rax, Rax);
    a.je(tls_done);
    a.mov_rr64(Rcx, alloc.r_base);
    a.mov_ri32(Rdx, 1);
    a.xor_rr32(R8, R8);
    a.call_r64(Rax);
    a.add_ri64(Rsi, 8);
    a.jmp(tls_loop);

    a.bind(tls_done);
}

fn emit_post_xform_phase(
    a: &mut X64Asm,
    alloc: &StubRegAlloc,
    cp: Option<ArxCbcParams>,
    seed_val: u64,
    rng: &mut u64,
) {
    let Some(cp) = cp else {
        return;
    };
    let px_done = a.new_label();
    let px_loop = a.new_label();

    a.test_m32_i32(alloc.r_hdr, HDR_FLAGS, FLAG_POST_XFORM);
    a.je(px_done);
    a.mov_rm32(Rdx, alloc.r_hdr, HDR_POST_XFORM_META);
    a.and_ri32(Rdx, 0xFFFF);
    a.test_rr32(Rdx, Rdx);
    a.je(px_done);

    a.mov_rm32(Rax, alloc.r_hdr, HDR_POST_XFORM_RVA);
    a.lea_base_index(Rdi, alloc.r_base, Rax);

    a.mov_rm64(alloc.t0, Rsp, alloc.slot_aux_fnv);
    a.xor_rm64(alloc.t0, alloc.r_hdr, HDR_STREAM_KEY);
    a.xor_rm64(alloc.t0, alloc.r_hdr, HDR_STUB_SEED);
    emit_synth_u64(a, Rax, Rcx, alloc.r_hdr, POST_XFORM_SALT, seed_val, rng);
    a.xor_rr64(alloc.t0, Rax);

    emit_synth_u64(a, Rax, Rcx, alloc.r_hdr, cp.weyl, seed_val, rng);
    a.mov_mr64(Rsp, alloc.slot_weyl, Rax);
    emit_synth_u64(a, alloc.t1, Rcx, alloc.r_hdr, cp.mul1, seed_val, rng);
    emit_synth_u64(a, alloc.t2, Rcx, alloc.r_hdr, cp.mul2, seed_val, rng);
    emit_synth_u64(a, alloc.t3, Rcx, alloc.r_hdr, cp.fb_mul, seed_val, rng);

    a.bind(px_loop);
    a.add_rm64(alloc.t0, Rsp, alloc.slot_weyl);
    a.mov_rr64(Rax, alloc.t0);
    a.mov_rr64(Rcx, Rax);
    a.ror_ri64(Rcx, cp.r1);
    a.xor_rr64(Rax, Rcx);
    a.imul_rr64(Rax, alloc.t1);
    a.mov_rr64(Rcx, Rax);
    a.ror_ri64(Rcx, cp.r2);
    a.xor_rr64(Rax, Rcx);
    a.imul_rr64(Rax, alloc.t2);
    a.mov_rr64(Rcx, Rax);
    a.ror_ri64(Rcx, cp.r3);
    a.xor_rr64(Rax, Rcx);
    a.movzx_r32_m8(Rcx, Rdi, 0);
    a.xor_m8_al(Rdi);
    a.imul_rr64(Rcx, alloc.t3);
    a.xor_rr64(alloc.t0, Rcx);
    a.inc64(Rdi);
    a.dec32(Rdx);
    a.jne(px_loop);

    a.bind(px_done);
}

fn emit_cff_step(a: &mut X64Asm, alloc: &StubRegAlloc, cur: u32, next: u32, odd_mul: u32) {
    let delta = cur.wrapping_mul(odd_mul) ^ next;
    a.mov_rm32(Rax, Rsp, alloc.slot_cff_state);
    a.mov_ri32(Rcx, odd_mul);
    a.imul_rr64(Rax, Rcx);
    a.mov_ri32(Rcx, delta);
    a.xor_rr32(Rax, Rcx);
    a.mov_mr32(Rsp, alloc.slot_cff_state, Rax);
}

pub fn build_x64_unpacker_stub_ex(
    cfg: &StubBuildConfig<'_>,
) -> Result<(Vec<u8>, Option<u32>), String> {
    build_x64_unpacker_stub_hardened(cfg, &StubHardeningConfig::default())
}

pub fn build_x64_unpacker_stub_hardened(
    cfg: &StubBuildConfig<'_>,
    hardening: &StubHardeningConfig,
) -> Result<(Vec<u8>, Option<u32>), String> {
    let alloc = cfg.alloc;
    let mut rng_state = hardening.stub_seed ^ 0x9E37_79B9_7F4A_7C15 ^ u64::from(cfg.stub_entry_rva);
    let mut a = X64Asm::new();

    for &reg in &alloc.save_order {
        a.push(reg);
    }
    a.sub_ri64(Rsp, alloc.frame_size);
    a.cld();

    a.mov_mr64(Rsp, alloc.slot_saved_rcx, Rcx);
    a.mov_mr64(Rsp, alloc.slot_saved_rdx, Rdx);
    a.mov_mr64(Rsp, alloc.slot_saved_r8, R8);

    a.lea_rip_zero(Rax);
    let rip_after_lea_rva = cfg.stub_entry_rva.wrapping_add(a.pos() as u32);
    a.mov_ri32(Rcx, rip_after_lea_rva);
    a.sub_rr64(Rax, Rcx);
    a.mov_rr64(alloc.r_base, Rax);

    a.mov_ri32(Rax, cfg.stub_section_rva);
    a.lea_base_index(alloc.r_hdr, alloc.r_base, Rax);

    a.mov_rm32(Rax, alloc.r_hdr, HDR_STUB_IAT);
    a.lea_base_index(alloc.r_iat, alloc.r_base, Rax);

    let start_unpack = a.new_label();
    let jump_oep = a.new_label();
    let ret_dll_true = a.new_label();
    let ret_dll_false = a.new_label();
    let fail_common = a.new_label();
    let imp_fail_dll = a.new_label();
    let imp_fail_sym = a.new_label();
    let unpack_fail = a.new_label();
    let tamper_fail = a.new_label();

    if cfg.verify_header {
        let hdr_hash_ok = a.new_label();
        let hdr_fnv_loop = a.new_label();
        a.mov_rm32(Rcx, alloc.r_hdr, HDR_HEADER_HASH_BYTES);
        a.test_rr32(Rcx, Rcx);
        a.je(hdr_hash_ok);
        a.mov_rr64(Rsi, alloc.r_hdr);
        a.mov_ri64(alloc.t0, FNV64_OFFSET);
        a.mov_ri64(alloc.t1, FNV64_PRIME);
        a.bind(hdr_fnv_loop);
        a.movzx_r32_m8(Rax, Rsi, 0);
        a.xor_rr64(alloc.t0, Rax);
        a.imul_rr64(alloc.t0, alloc.t1);
        a.inc64(Rsi);
        a.dec64(Rcx);
        a.jne(hdr_fnv_loop);
        a.cmp_rm64(alloc.t0, Rsi, 0);
        a.jne(tamper_fail);
        a.bind(hdr_hash_ok);
    }

    let dll_reenter = a.new_label();
    a.mov_rm32(Rax, alloc.r_hdr, HDR_INIT_STATE_RVA);
    a.test_rr32(Rax, Rax);
    a.je(start_unpack);
    a.lea_base_index(alloc.t3, alloc.r_base, Rax);
    a.xor_rr32(Rax, Rax);
    a.mov_ri32(alloc.t2, 1);
    a.lock_cmpxchg_mr32(alloc.t3, alloc.t2);
    a.jne(dll_reenter);
    a.jmp(start_unpack);

    a.bind(dll_reenter);
    a.mov_rm64(Rax, alloc.t3, 8);
    a.mov_mr64(Rsp, alloc.slot_cum_fnv, Rax);
    a.jmp(jump_oep);

    a.bind(start_unpack);
    a.mov_ri64(Rax, FNV64_OFFSET);
    a.mov_mr64(Rsp, alloc.slot_cum_fnv, Rax);
    a.mov_mr64(Rsp, alloc.slot_aux_fnv, Rax);

    a.xor_rr32(alloc.r_idx, alloc.r_idx);
    a.mov_rm32(alloc.r_cnt, alloc.r_hdr, HDR_SEC_COUNT);
    a.mov_rm32(Rax, alloc.r_hdr, HDR_SEC_TABLE);
    a.lea_base_index(alloc.r_desc, alloc.r_base, Rax);

    let sec_loop = a.new_label();
    let sec_next = a.new_label();
    let sec_done = a.new_label();
    let no_decrypt = a.new_label();
    let key_ready = a.new_label();
    let lz_start = a.new_label();
    let lz_loop = a.new_label();
    let lz_lit_ext = a.new_label();
    let lz_lit_copy = a.new_label();
    let lz_match_ext = a.new_label();
    let lz_match_copy = a.new_label();
    let lz_match_loop = a.new_label();
    let sec_filter = a.new_label();
    let sec_bcj = a.new_label();
    let sec_bcj_jcc = a.new_label();
    let sec_bcj_rip = a.new_label();
    let sec_delta4 = a.new_label();
    let sec_delta8 = a.new_label();
    let bcj_loop = a.new_label();
    let bcj_step1 = a.new_label();
    let bcj_jcc_loop = a.new_label();
    let bcj_jcc_chk = a.new_label();
    let bcj_jcc_step1 = a.new_label();
    let bcj_rip_loop = a.new_label();
    let bcj_rip_chk_0f = a.new_label();
    let bcj_rip_chk_ff = a.new_label();
    let bcj_rip_ff_hit = a.new_label();
    let bcj_rip_chk_rex = a.new_label();
    let bcj_rip_rex_op_ok = a.new_label();
    let bcj_rip_step1 = a.new_label();
    let delta4_loop = a.new_label();
    let delta8_loop = a.new_label();
    let sec_hash = a.new_label();
    let fnv_loop = a.new_label();
    let sec_wipe = a.new_label();

    a.bind(sec_loop);
    a.cmp_rr32(alloc.r_idx, alloc.r_cnt);
    a.jae(sec_done);

    a.mov_rm32(Rcx, alloc.r_desc, DESC_COMP_SIZE);
    a.test_rr32(Rcx, Rcx);
    a.je(sec_next);
    a.mov_rm32(Rax, alloc.r_desc, DESC_UNPACKED_SIZE);
    a.test_rr32(Rax, Rax);
    a.je(sec_next);

    a.mov_rm32(Rax, alloc.r_desc, DESC_COMP_RVA);
    a.lea_base_index(Rsi, alloc.r_base, Rax);

    a.test_m32_i32(alloc.r_hdr, HDR_FLAGS, FLAG_ENCRYPTED);
    a.je(no_decrypt);

    a.mov_rr64(alloc.t0, alloc.r_idx);
    a.mov_ri64(alloc.t1, SEC_KEY_MIX);
    a.imul_rr64(alloc.t0, alloc.t1);
    a.mov_rm64(alloc.t1, alloc.r_hdr, HDR_STREAM_KEY);
    a.xor_rr64(alloc.t0, alloc.t1);
    a.test_m32_i32(alloc.r_hdr, HDR_FLAGS, FLAG_CHAIN_KEYS);
    a.je(key_ready);
    a.xor_rm64(alloc.t0, Rsp, alloc.slot_cum_fnv);

    a.bind(key_ready);
    a.mov_rr64(Rdi, Rsi);
    a.mov_rr32(Rdx, Rcx);

    if let Some(cp) = cfg.arx_cbc_params {
        let dec_arx_cbc_loop = a.new_label();
        a.test_m32_i32(alloc.r_hdr, HDR_FLAGS, FLAG_ARX_CBC);
        a.je(no_decrypt);
        if hardening.stub_seed != 0 || hardening.cff_enabled {
            emit_synth_u64(
                &mut a,
                Rax,
                Rcx,
                alloc.r_hdr,
                cp.weyl,
                hardening.stub_seed,
                &mut rng_state,
            );
            a.mov_mr64(Rsp, alloc.slot_weyl, Rax);
            emit_synth_u64(
                &mut a,
                alloc.t1,
                Rcx,
                alloc.r_hdr,
                cp.mul1,
                hardening.stub_seed,
                &mut rng_state,
            );
            emit_synth_u64(
                &mut a,
                alloc.t2,
                Rcx,
                alloc.r_hdr,
                cp.mul2,
                hardening.stub_seed,
                &mut rng_state,
            );
            emit_synth_u64(
                &mut a,
                alloc.t3,
                Rcx,
                alloc.r_hdr,
                cp.fb_mul,
                hardening.stub_seed,
                &mut rng_state,
            );
        } else {
            a.mov_ri64(Rax, cp.weyl);
            a.mov_mr64(Rsp, alloc.slot_weyl, Rax);
            a.mov_ri64(alloc.t1, cp.mul1);
            a.mov_ri64(alloc.t2, cp.mul2);
            a.mov_ri64(alloc.t3, cp.fb_mul);
        }

        a.bind(dec_arx_cbc_loop);
        a.add_rm64(alloc.t0, Rsp, alloc.slot_weyl);
        a.mov_rr64(Rax, alloc.t0);
        a.mov_rr64(Rcx, Rax);
        a.ror_ri64(Rcx, cp.r1);
        a.xor_rr64(Rax, Rcx);
        a.imul_rr64(Rax, alloc.t1);
        a.mov_rr64(Rcx, Rax);
        a.ror_ri64(Rcx, cp.r2);
        a.xor_rr64(Rax, Rcx);
        a.imul_rr64(Rax, alloc.t2);
        a.mov_rr64(Rcx, Rax);
        a.ror_ri64(Rcx, cp.r3);
        a.xor_rr64(Rax, Rcx);
        a.movzx_r32_m8(Rcx, Rdi, 0);
        a.xor_m8_al(Rdi);
        a.imul_rr64(Rcx, alloc.t3);
        a.xor_rr64(alloc.t0, Rcx);
        a.inc64(Rdi);
        a.dec32(Rdx);
        a.jne(dec_arx_cbc_loop);
    } else {
        let dec_arx = a.new_label();
        let dec_arx_loop = a.new_label();
        let dec_lcg_loop = a.new_label();
        a.test_m32_i32(alloc.r_hdr, HDR_FLAGS, FLAG_ARX_STREAM);
        a.jne(dec_arx);

        a.mov_ri64(alloc.t1, LCG_MULT);
        a.mov_ri64(alloc.t2, LCG_ADD);

        a.bind(dec_lcg_loop);
        a.imul_rr64(alloc.t0, alloc.t1);
        a.add_rr64(alloc.t0, alloc.t2);
        a.mov_rr64(Rax, alloc.t0);
        a.shr_ri64(Rax, 56);
        a.xor_m8_al(Rdi);
        a.inc64(Rdi);
        a.dec32(Rdx);
        a.jne(dec_lcg_loop);
        a.jmp(no_decrypt);

        a.bind(dec_arx);
        a.mov_ri64(alloc.t1, SM_GAMMA);
        a.mov_ri64(alloc.t2, SM_MUL1);
        a.mov_ri64(alloc.t3, SM_MUL2);

        a.bind(dec_arx_loop);
        a.add_rr64(alloc.t0, alloc.t1);
        a.mov_rr64(Rax, alloc.t0);
        a.mov_rr64(Rcx, Rax);
        a.shr_ri64(Rcx, 30);
        a.xor_rr64(Rax, Rcx);
        a.imul_rr64(Rax, alloc.t2);
        a.mov_rr64(Rcx, Rax);
        a.shr_ri64(Rcx, 27);
        a.xor_rr64(Rax, Rcx);
        a.imul_rr64(Rax, alloc.t3);
        a.mov_rr64(Rcx, Rax);
        a.shr_ri64(Rcx, 31);
        a.xor_rr64(Rax, Rcx);
        a.xor_m8_al(Rdi);
        a.inc64(Rdi);
        a.dec32(Rdx);
        a.jne(dec_arx_loop);
    }

    a.bind(no_decrypt);
    a.mov_rm32(Rcx, alloc.r_desc, DESC_COMP_SIZE);
    a.lea_base_index(alloc.t0, Rsi, Rcx);
    a.mov_rm32(Rax, alloc.r_desc, DESC_DEST_RVA);
    a.lea_base_index(Rdi, alloc.r_base, Rax);
    a.mov_mr64(Rsp, alloc.slot_sec_start, Rdi);
    a.mov_rm32(Rax, alloc.r_desc, DESC_UNPACKED_SIZE);
    a.lea_base_index(alloc.t1, Rdi, Rax);
    a.mov_mr64(Rsp, alloc.slot_sec_end, alloc.t1);

    a.test_m32_i32(alloc.r_desc, DESC_WIN_PROT, SEC_FLAG_STORED);
    a.je(lz_start);
    a.cmp_rr32(Rcx, Rax);
    a.ja(unpack_fail);
    a.rep_movsb();
    a.jmp(sec_hash);

    a.bind(lz_start);
    a.bind(lz_loop);
    a.cmp_rr64(Rsi, alloc.t0);
    a.jae(sec_filter);

    a.movzx_r32_m8(Rax, Rsi, 0);
    a.inc64(Rsi);

    a.mov_rr32(Rcx, Rax);
    a.shr_ri32(Rcx, 4);
    a.cmp_ri32(Rcx, 15);
    a.jne(lz_lit_copy);

    a.bind(lz_lit_ext);
    a.cmp_rr64(Rsi, alloc.t0);
    a.jae(unpack_fail);
    a.movzx_r32_m8(Rdx, Rsi, 0);
    a.inc64(Rsi);
    a.add_rr32(Rcx, Rdx);
    a.cmp_ri32(Rdx, 255);
    a.je(lz_lit_ext);

    a.bind(lz_lit_copy);
    a.lea_base_index(alloc.t1, Rsi, Rcx);
    a.cmp_rr64(alloc.t1, alloc.t0);
    a.ja(unpack_fail);
    a.lea_base_index(alloc.t1, Rdi, Rcx);
    a.cmp_rm64(alloc.t1, Rsp, alloc.slot_sec_end);
    a.ja(unpack_fail);
    a.rep_movsb();

    a.cmp_rr64(Rsi, alloc.t0);
    a.jae(sec_filter);

    a.lea_mem(alloc.t1, Rsi, 2);
    a.cmp_rr64(alloc.t1, alloc.t0);
    a.ja(unpack_fail);
    a.movzx_r32_m16(Rdx, Rsi, 0);
    a.add_ri64(Rsi, 2);
    a.test_rr32(Rdx, Rdx);
    a.je(unpack_fail);

    a.and_ri32(Rax, 0x0F);
    a.add_ri32(Rax, 4);
    a.cmp_ri32(Rax, 19);
    a.jne(lz_match_copy);

    a.bind(lz_match_ext);
    a.cmp_rr64(Rsi, alloc.t0);
    a.jae(unpack_fail);
    a.movzx_r32_m8(alloc.t1, Rsi, 0);
    a.inc64(Rsi);
    a.add_rr32(Rax, alloc.t1);
    a.cmp_ri32(alloc.t1, 255);
    a.je(lz_match_ext);

    a.bind(lz_match_copy);
    a.mov_rr64(alloc.t2, Rdi);
    a.sub_rr64(alloc.t2, Rdx);
    a.cmp_rm64(alloc.t2, Rsp, alloc.slot_sec_start);
    a.jb(unpack_fail);
    a.mov_rr32(Rcx, Rax);
    a.lea_base_index(alloc.t1, Rdi, Rcx);
    a.cmp_rm64(alloc.t1, Rsp, alloc.slot_sec_end);
    a.ja(unpack_fail);

    a.bind(lz_match_loop);
    a.mov_al_m8(alloc.t2);
    a.mov_m8_al(Rdi);
    a.inc64(alloc.t2);
    a.inc64(Rdi);
    a.dec32(Rcx);
    a.jne(lz_match_loop);
    a.jmp(lz_loop);

    a.bind(sec_filter);
    a.test_m32_i32(alloc.r_desc, DESC_WIN_PROT, SEC_FLAG_BCJ_RIP);
    a.jne(sec_bcj_rip);
    a.test_m32_i32(alloc.r_desc, DESC_WIN_PROT, SEC_FLAG_BCJ_JCC);
    a.jne(sec_bcj_jcc);
    a.test_m32_i32(alloc.r_desc, DESC_WIN_PROT, SEC_FLAG_BCJ);
    a.jne(sec_bcj);
    a.test_m32_i32(alloc.r_desc, DESC_WIN_PROT, SEC_FLAG_DELTA4);
    a.jne(sec_delta4);
    a.test_m32_i32(alloc.r_desc, DESC_WIN_PROT, SEC_FLAG_DELTA8);
    a.jne(sec_delta8);
    a.jmp(sec_hash);

    a.bind(sec_bcj_rip);
    a.mov_rm64(Rdi, Rsp, alloc.slot_sec_start);
    a.mov_rm64(alloc.t1, Rsp, alloc.slot_sec_end);
    a.sub_rr64(alloc.t1, Rdi);
    a.cmp_ri64(alloc.t1, 5);
    a.jb(sec_hash);
    a.mov_rr64(alloc.t2, alloc.t1);
    a.sub_ri64(alloc.t2, 4);
    a.mov_rr64(alloc.t3, alloc.t1);
    a.sub_ri64(alloc.t3, 5);
    a.xor_rr32(Rcx, Rcx);

    a.bind(bcj_rip_loop);
    a.cmp_rr64(Rcx, alloc.t2);
    a.jae(sec_hash);
    a.movzx_r32_m8_sib(Rax, Rdi, Rcx);
    a.mov_rr32(Rdx, Rax);
    a.and_ri32(Rdx, 0xFE);
    a.cmp_ri32(Rdx, 0xE8);
    a.jne(bcj_rip_chk_0f);
    a.lea_mem32(Rdx, Rcx, 5);
    a.sub_mr32_sib_disp8(Rdi, Rcx, 1, Rdx);
    a.add_ri64(Rcx, 5);
    a.jmp(bcj_rip_loop);

    a.bind(bcj_rip_chk_0f);
    a.cmp_ri32(Rax, 0x0F);
    a.jne(bcj_rip_chk_ff);
    a.cmp_rr64(Rcx, alloc.t3);
    a.jae(bcj_rip_step1);
    a.movzx_r32_m8_sib_disp8(Rax, Rdi, Rcx, 1);
    a.and_ri32(Rax, 0xF0);
    a.cmp_ri32(Rax, 0x80);
    a.jne(bcj_rip_step1);
    a.lea_mem32(Rdx, Rcx, 6);
    a.sub_mr32_sib_disp8(Rdi, Rcx, 2, Rdx);
    a.add_ri64(Rcx, 6);
    a.jmp(bcj_rip_loop);

    a.bind(bcj_rip_chk_ff);
    a.cmp_ri32(Rax, 0xFF);
    a.jne(bcj_rip_chk_rex);
    a.cmp_rr64(Rcx, alloc.t3);
    a.jae(bcj_rip_step1);
    a.movzx_r32_m8_sib_disp8(Rax, Rdi, Rcx, 1);
    a.cmp_ri32(Rax, 0x15);
    a.je(bcj_rip_ff_hit);
    a.cmp_ri32(Rax, 0x25);
    a.jne(bcj_rip_step1);
    a.bind(bcj_rip_ff_hit);
    a.lea_mem32(Rdx, Rcx, 6);
    a.sub_mr32_sib_disp8(Rdi, Rcx, 2, Rdx);
    a.add_ri64(Rcx, 6);
    a.jmp(bcj_rip_loop);

    a.bind(bcj_rip_chk_rex);
    a.and_ri32(Rax, 0xFB);
    a.cmp_ri32(Rax, 0x48);
    a.jne(bcj_rip_step1);
    a.lea_mem(Rdx, Rcx, 7);
    a.cmp_rr64(Rdx, alloc.t1);
    a.ja(bcj_rip_step1);
    a.movzx_r32_m8_sib_disp8(Rax, Rdi, Rcx, 1);
    a.cmp_ri32(Rax, 0x8B);
    a.je(bcj_rip_rex_op_ok);
    a.cmp_ri32(Rax, 0x8D);
    a.jne(bcj_rip_step1);
    a.bind(bcj_rip_rex_op_ok);
    a.movzx_r32_m8_sib_disp8(Rax, Rdi, Rcx, 2);
    a.and_ri32(Rax, 0xC7);
    a.cmp_ri32(Rax, 0x05);
    a.jne(bcj_rip_step1);
    a.lea_mem32(Rdx, Rcx, 7);
    a.sub_mr32_sib_disp8(Rdi, Rcx, 3, Rdx);
    a.add_ri64(Rcx, 7);
    a.jmp(bcj_rip_loop);

    a.bind(bcj_rip_step1);
    a.inc64(Rcx);
    a.jmp(bcj_rip_loop);

    a.bind(sec_bcj);
    a.mov_rm64(Rdi, Rsp, alloc.slot_sec_start);
    a.mov_rm64(alloc.t1, Rsp, alloc.slot_sec_end);
    a.sub_rr64(alloc.t1, Rdi);
    a.cmp_ri64(alloc.t1, 5);
    a.jb(sec_hash);
    a.sub_ri64(alloc.t1, 4);
    a.xor_rr32(Rcx, Rcx);

    a.bind(bcj_loop);
    a.cmp_rr64(Rcx, alloc.t1);
    a.jae(sec_hash);
    a.movzx_r32_m8_sib(Rax, Rdi, Rcx);
    a.and_ri32(Rax, 0xFE);
    a.cmp_ri32(Rax, 0xE8);
    a.jne(bcj_step1);
    a.lea_mem32(Rdx, Rcx, 5);
    a.sub_mr32_sib_disp8(Rdi, Rcx, 1, Rdx);
    a.add_ri64(Rcx, 5);
    a.jmp(bcj_loop);

    a.bind(bcj_step1);
    a.inc64(Rcx);
    a.jmp(bcj_loop);

    a.bind(sec_bcj_jcc);
    a.mov_rm64(Rdi, Rsp, alloc.slot_sec_start);
    a.mov_rm64(alloc.t1, Rsp, alloc.slot_sec_end);
    a.sub_rr64(alloc.t1, Rdi);
    a.cmp_ri64(alloc.t1, 5);
    a.jb(sec_hash);
    a.mov_rr64(alloc.t2, alloc.t1);
    a.sub_ri64(alloc.t2, 4);
    a.mov_rr64(alloc.t3, alloc.t1);
    a.sub_ri64(alloc.t3, 5);
    a.xor_rr32(Rcx, Rcx);

    a.bind(bcj_jcc_loop);
    a.cmp_rr64(Rcx, alloc.t2);
    a.jae(sec_hash);
    a.movzx_r32_m8_sib(Rax, Rdi, Rcx);
    a.mov_rr32(Rdx, Rax);
    a.and_ri32(Rdx, 0xFE);
    a.cmp_ri32(Rdx, 0xE8);
    a.jne(bcj_jcc_chk);
    a.lea_mem32(Rdx, Rcx, 5);
    a.sub_mr32_sib_disp8(Rdi, Rcx, 1, Rdx);
    a.add_ri64(Rcx, 5);
    a.jmp(bcj_jcc_loop);

    a.bind(bcj_jcc_chk);
    a.cmp_ri32(Rax, 0x0F);
    a.jne(bcj_jcc_step1);
    a.cmp_rr64(Rcx, alloc.t3);
    a.jae(bcj_jcc_step1);
    a.movzx_r32_m8_sib_disp8(Rax, Rdi, Rcx, 1);
    a.and_ri32(Rax, 0xF0);
    a.cmp_ri32(Rax, 0x80);
    a.jne(bcj_jcc_step1);
    a.lea_mem32(Rdx, Rcx, 6);
    a.sub_mr32_sib_disp8(Rdi, Rcx, 2, Rdx);
    a.add_ri64(Rcx, 6);
    a.jmp(bcj_jcc_loop);

    a.bind(bcj_jcc_step1);
    a.inc64(Rcx);
    a.jmp(bcj_jcc_loop);

    a.bind(sec_delta4);
    a.mov_rm64(Rdi, Rsp, alloc.slot_sec_start);
    a.mov_rm64(alloc.t1, Rsp, alloc.slot_sec_end);
    a.sub_rr64(alloc.t1, Rdi);
    a.cmp_ri64(alloc.t1, 8);
    a.jb(sec_hash);
    a.shr_ri64(alloc.t1, 2);
    a.dec64(alloc.t1);
    a.mov_rm32(Rax, Rdi, 0);
    a.add_ri64(Rdi, 4);

    a.bind(delta4_loop);
    a.add_mr32(Rdi, Rax);
    a.mov_rm32(Rax, Rdi, 0);
    a.add_ri64(Rdi, 4);
    a.dec64(alloc.t1);
    a.jne(delta4_loop);
    a.jmp(sec_hash);

    a.bind(sec_delta8);
    a.mov_rm64(Rdi, Rsp, alloc.slot_sec_start);
    a.mov_rm64(alloc.t1, Rsp, alloc.slot_sec_end);
    a.sub_rr64(alloc.t1, Rdi);
    a.cmp_ri64(alloc.t1, 16);
    a.jb(sec_hash);
    a.shr_ri64(alloc.t1, 3);
    a.dec64(alloc.t1);
    a.mov_rm64(Rax, Rdi, 0);
    a.add_ri64(Rdi, 8);

    a.bind(delta8_loop);
    a.add_mr64(Rdi, Rax);
    a.mov_rm64(Rax, Rdi, 0);
    a.add_ri64(Rdi, 8);
    a.dec64(alloc.t1);
    a.jne(delta8_loop);

    a.bind(sec_hash);
    a.test_m32_i32(
        alloc.r_hdr,
        HDR_FLAGS,
        FLAG_RUNTIME_HASH | FLAG_CHAIN_KEYS | FLAG_VERIFY_SECTIONS | FLAG_POST_XFORM,
    );
    a.je(sec_wipe);
    a.mov_rm64(Rsi, Rsp, alloc.slot_sec_start);
    a.mov_rm64(Rcx, Rsp, alloc.slot_sec_end);
    a.sub_rr64(Rcx, Rsi);
    a.test_rr64(Rcx, Rcx);
    a.je(sec_wipe);
    a.mov_rm64(alloc.t0, Rsp, alloc.slot_cum_fnv);
    a.mov_ri64(alloc.t2, FNV64_OFFSET);
    a.mov_ri64(alloc.t1, FNV64_PRIME);

    a.bind(fnv_loop);
    a.movzx_r32_m8(Rax, Rsi, 0);
    a.xor_rr64(alloc.t0, Rax);
    a.imul_rr64(alloc.t0, alloc.t1);
    a.xor_rr64(alloc.t2, Rax);
    a.imul_rr64(alloc.t2, alloc.t1);
    a.inc64(Rsi);
    a.dec64(Rcx);
    a.jne(fnv_loop);
    a.mov_mr64(Rsp, alloc.slot_cum_fnv, alloc.t0);

    if hardening.post_xform {
        let skip_aux = a.new_label();
        a.test_m32_i32(alloc.r_hdr, HDR_FLAGS, FLAG_POST_XFORM);
        a.je(skip_aux);
        a.mov_rm32(Rax, alloc.r_hdr, HDR_POST_XFORM_META);
        a.shr_ri32(Rax, 16);
        a.cmp_rr32(Rax, alloc.r_idx);
        a.je(skip_aux);
        a.mov_rm64(Rax, Rsp, alloc.slot_aux_fnv);
        a.xor_rr64(Rax, alloc.t2);
        a.imul_rr64(Rax, alloc.t1);
        a.mov_mr64(Rsp, alloc.slot_aux_fnv, Rax);
        a.bind(skip_aux);
    }

    if cfg.desc_size >= DESC_SIZE_V2 {
        a.test_m32_i32(alloc.r_hdr, HDR_FLAGS, FLAG_VERIFY_SECTIONS);
        a.je(sec_wipe);
        a.cmp_rm64(alloc.t2, alloc.r_desc, DESC_SEC_FNV64);
        a.jne(tamper_fail);
    }

    a.bind(sec_wipe);
    a.test_m32_i32(alloc.r_hdr, HDR_FLAGS, FLAG_WIPE_PACKED);
    a.je(sec_next);
    a.mov_rm32(Rax, alloc.r_desc, DESC_COMP_RVA);
    a.lea_base_index(Rdi, alloc.r_base, Rax);
    a.mov_rm32(Rcx, alloc.r_desc, DESC_COMP_SIZE);
    a.xor_rr32(Rax, Rax);
    a.rep_stosb();

    a.bind(sec_next);
    a.add_ri64(alloc.r_desc, cfg.desc_size);
    a.inc64(alloc.r_idx);
    a.jmp(sec_loop);

    a.bind(sec_done);

    if hardening.cff_enabled {
        let mut states = [0u32; 10];
        for i in 0..10usize {
            loop {
                let cand = (next_prng(&mut rng_state) as u32) | 1;
                if cand != 0 && !states[..i].contains(&cand) {
                    states[i] = cand;
                    break;
                }
            }
        }
        let odd_mul = ((next_prng(&mut rng_state) as u32) | 1).max(3);
        let st_hash = states[0];
        let st_px = states[1];
        let st_pa = states[2];
        let st_pb = states[3];
        let st_pc = states[4];
        let st_vp = states[5];
        let st_tls = states[6];
        let st_oep = states[7];
        let st_decoy0 = states[8];
        let st_decoy1 = states[9];

        let cff_dispatch = a.new_label();
        let lbl_hash = a.new_label();
        let lbl_px = a.new_label();
        let lbl_pa = a.new_label();
        let lbl_pb = a.new_label();
        let lbl_pc = a.new_label();
        let lbl_vp = a.new_label();
        let lbl_tls = a.new_label();
        let lbl_decoy0 = a.new_label();
        let lbl_decoy1 = a.new_label();

        a.mov_ri32(Rax, st_hash);
        a.mov_mr32(Rsp, alloc.slot_cff_state, Rax);

        let mut disp_cases = [
            (st_hash, lbl_hash),
            (st_px, lbl_px),
            (st_pa, lbl_pa),
            (st_pb, lbl_pb),
            (st_pc, lbl_pc),
            (st_vp, lbl_vp),
            (st_tls, lbl_tls),
            (st_oep, jump_oep),
            (st_decoy0, lbl_decoy0),
            (st_decoy1, lbl_decoy1),
        ];
        shuffle_slice(&mut disp_cases, &mut rng_state);

        a.bind(cff_dispatch);
        a.mov_rm32(Rax, Rsp, alloc.slot_cff_state);
        for &(tok, lbl) in &disp_cases {
            a.cmp_ri32(Rax, tok as i32);
            a.je(lbl);
        }
        a.jmp(tamper_fail);

        let mut block_order = [0u8, 1, 2, 3, 4, 5, 6, 7, 8];
        shuffle_slice(&mut block_order, &mut rng_state);
        let phase_order = alloc.phase_order % 3;

        for blk in block_order {
            match blk {
                0 => {
                    a.bind(lbl_hash);
                    let hash_done = a.new_label();
                    a.xor_rr32(Rdx, Rdx);
                    a.test_m32_i32(alloc.r_hdr, HDR_FLAGS, FLAG_RUNTIME_HASH);
                    a.je(hash_done);
                    a.mov_rm64(Rax, Rsp, alloc.slot_cum_fnv);
                    a.cmp_rm64(Rax, alloc.r_hdr, HDR_RUNTIME_FNV64);
                    a.jne(tamper_fail);
                    a.xor_rm64(Rax, alloc.r_hdr, HDR_RUNTIME_FNV64);
                    a.mov_rr64(Rdx, Rax);
                    a.shr_ri64(Rdx, 32);
                    a.xor_rr32(Rdx, Rax);
                    a.bind(hash_done);

                    let dll_save_done = a.new_label();
                    a.mov_rm32(Rax, alloc.r_hdr, HDR_INIT_STATE_RVA);
                    a.test_rr32(Rax, Rax);
                    a.je(dll_save_done);
                    a.lea_base_index(alloc.t3, alloc.r_base, Rax);
                    a.mov_rm64(Rax, Rsp, alloc.slot_cum_fnv);
                    a.mov_mr64(alloc.t3, 8, Rax);
                    a.bind(dll_save_done);

                    let delta = st_hash.wrapping_mul(odd_mul) ^ st_px;
                    a.mov_rm32(Rax, Rsp, alloc.slot_cff_state);
                    a.mov_ri32(Rcx, odd_mul);
                    a.imul_rr64(Rax, Rcx);
                    a.mov_ri32(Rcx, delta);
                    a.xor_rr32(Rax, Rcx);
                    a.xor_rr32(Rax, Rdx);
                    a.mov_mr32(Rsp, alloc.slot_cff_state, Rax);
                    a.jmp(cff_dispatch);
                }
                1 => {
                    a.bind(lbl_px);
                    if hardening.post_xform {
                        emit_post_xform_phase(
                            &mut a,
                            &alloc,
                            cfg.arx_cbc_params,
                            hardening.stub_seed,
                            &mut rng_state,
                        );
                    }
                    emit_cff_step(&mut a, &alloc, st_px, st_pa, odd_mul);
                    a.jmp(cff_dispatch);
                }
                2 => {
                    a.bind(lbl_pa);
                    match phase_order {
                        1 => emit_imports_phase(&mut a, &alloc, imp_fail_dll, imp_fail_sym),
                        _ => emit_relocs_phase(&mut a, &alloc),
                    }
                    emit_cff_step(&mut a, &alloc, st_pa, st_pb, odd_mul);
                    a.jmp(cff_dispatch);
                }
                3 => {
                    a.bind(lbl_pb);
                    match phase_order {
                        1 => emit_relocs_phase(&mut a, &alloc),
                        2 => emit_imports_phase(&mut a, &alloc, imp_fail_dll, imp_fail_sym),
                        _ => emit_tls_idx_phase(&mut a, &alloc),
                    }
                    emit_cff_step(&mut a, &alloc, st_pb, st_pc, odd_mul);
                    a.jmp(cff_dispatch);
                }
                4 => {
                    a.bind(lbl_pc);
                    match phase_order {
                        0 => emit_imports_phase(&mut a, &alloc, imp_fail_dll, imp_fail_sym),
                        _ => emit_tls_idx_phase(&mut a, &alloc),
                    }
                    emit_cff_step(&mut a, &alloc, st_pc, st_vp, odd_mul);
                    a.jmp(cff_dispatch);
                }
                5 => {
                    a.bind(lbl_vp);
                    emit_vprotect_phase(&mut a, &alloc, cfg.desc_size, unpack_fail);
                    emit_cff_step(&mut a, &alloc, st_vp, st_tls, odd_mul);
                    a.jmp(cff_dispatch);
                }
                6 => {
                    a.bind(lbl_tls);
                    emit_tls_cb_phase(&mut a, &alloc);
                    emit_cff_step(&mut a, &alloc, st_tls, st_oep, odd_mul);
                    a.jmp(cff_dispatch);
                }
                7 => {
                    a.bind(lbl_decoy0);
                    emit_cff_step(&mut a, &alloc, st_decoy0, st_decoy1, odd_mul);
                    a.jmp(tamper_fail);
                }
                _ => {
                    a.bind(lbl_decoy1);
                    a.jmp(tamper_fail);
                }
            }
        }
    } else {
        let hash_ok = a.new_label();
        a.test_m32_i32(alloc.r_hdr, HDR_FLAGS, FLAG_RUNTIME_HASH);
        a.je(hash_ok);
        a.mov_rm64(Rax, Rsp, alloc.slot_cum_fnv);
        a.cmp_rm64(Rax, alloc.r_hdr, HDR_RUNTIME_FNV64);
        a.jne(tamper_fail);
        a.bind(hash_ok);

        let dll_save_done = a.new_label();
        a.mov_rm32(Rax, alloc.r_hdr, HDR_INIT_STATE_RVA);
        a.test_rr32(Rax, Rax);
        a.je(dll_save_done);
        a.lea_base_index(alloc.t3, alloc.r_base, Rax);
        a.mov_rm64(Rax, Rsp, alloc.slot_cum_fnv);
        a.mov_mr64(alloc.t3, 8, Rax);
        a.bind(dll_save_done);

        if hardening.post_xform {
            emit_post_xform_phase(
                &mut a,
                &alloc,
                cfg.arx_cbc_params,
                hardening.stub_seed,
                &mut rng_state,
            );
        }

        match alloc.phase_order % 3 {
            1 => {
                emit_imports_phase(&mut a, &alloc, imp_fail_dll, imp_fail_sym);
                emit_relocs_phase(&mut a, &alloc);
                emit_tls_idx_phase(&mut a, &alloc);
            }
            2 => {
                emit_relocs_phase(&mut a, &alloc);
                emit_imports_phase(&mut a, &alloc, imp_fail_dll, imp_fail_sym);
                emit_tls_idx_phase(&mut a, &alloc);
            }
            _ => {
                emit_relocs_phase(&mut a, &alloc);
                emit_tls_idx_phase(&mut a, &alloc);
                emit_imports_phase(&mut a, &alloc, imp_fail_dll, imp_fail_sym);
            }
        }

        emit_vprotect_phase(&mut a, &alloc, cfg.desc_size, unpack_fail);
        emit_tls_cb_phase(&mut a, &alloc);
    }

    let stolen_off: Option<u32>;
    a.bind(jump_oep);
    if cfg.stolen_oep_bytes.is_empty() {
        stolen_off = None;
        a.mov_rm32(Rax, alloc.r_hdr, HDR_ORIG_OEP);
        if hardening.hash_oep {
            let oep_plain = a.new_label();
            a.test_m32_i32(alloc.r_hdr, HDR_FLAGS, FLAG_HASH_OEP);
            a.je(oep_plain);
            a.mov_rm64(Rcx, Rsp, alloc.slot_cum_fnv);
            a.xor_rr32(Rax, Rcx);
            a.shr_ri64(Rcx, 32);
            a.xor_rr32(Rax, Rcx);
            a.mov_rm32(Rcx, alloc.r_hdr, HDR_STUB_SEED);
            a.xor_rr32(Rax, Rcx);
            a.bind(oep_plain);
        }
        a.test_rr32(Rax, Rax);
        a.je(ret_dll_true);
        a.lea_base_index(Rax, alloc.r_base, Rax);
        a.mov_rm64(Rcx, Rsp, alloc.slot_saved_rcx);
        a.mov_rm64(Rdx, Rsp, alloc.slot_saved_rdx);
        a.mov_rm64(R8, Rsp, alloc.slot_saved_r8);
        emit_epilogue_pops(&mut a, &alloc);
        a.jmp_r64(Rax);

        a.bind(ret_dll_true);
        a.mov_ri32(Rax, 1);
        emit_epilogue_pops(&mut a, &alloc);
        a.ret();
    } else if hardening.hash_oep && hardening.dynamic_stolen_jump {
        a.mov_rm32(Rax, alloc.r_hdr, HDR_ORIG_OEP);
        a.mov_rm64(Rcx, Rsp, alloc.slot_cum_fnv);
        a.xor_rr32(Rax, Rcx);
        a.shr_ri64(Rcx, 32);
        a.xor_rr32(Rax, Rcx);
        a.mov_rm32(Rcx, alloc.r_hdr, HDR_STUB_SEED);
        a.xor_rr32(Rax, Rcx);
        a.add_ri32(Rax, cfg.stolen_oep_bytes.len() as i32);
        a.lea_base_index(R11, alloc.r_base, Rax);
        a.mov_rm64(Rcx, Rsp, alloc.slot_saved_rcx);
        a.mov_rm64(Rdx, Rsp, alloc.slot_saved_rdx);
        a.mov_rm64(R8, Rsp, alloc.slot_saved_r8);
        emit_epilogue_pops(&mut a, &alloc);
        stolen_off = Some(a.pos() as u32);
        let relocated = relocate_stolen_bytes(
            cfg.stolen_oep_bytes,
            cfg.stolen_rip_fixups,
            cfg.stub_entry_rva.wrapping_add(a.pos() as u32),
        )?;
        a.emit_bytes(&relocated);
        a.jmp_r64(R11);
        a.bind(ret_dll_true);
    } else {
        a.mov_rm64(Rcx, Rsp, alloc.slot_saved_rcx);
        a.mov_rm64(Rdx, Rsp, alloc.slot_saved_rdx);
        a.mov_rm64(R8, Rsp, alloc.slot_saved_r8);
        emit_epilogue_pops(&mut a, &alloc);
        stolen_off = Some(a.pos() as u32);
        let relocated = relocate_stolen_bytes(
            cfg.stolen_oep_bytes,
            cfg.stolen_rip_fixups,
            cfg.stub_entry_rva.wrapping_add(a.pos() as u32),
        )?;
        a.emit_bytes(&relocated);
        let next_rva = cfg.stub_entry_rva.wrapping_add((a.pos() + 5) as u32);
        let target_rva = cfg
            .orig_oep_rva
            .wrapping_add(cfg.stolen_oep_bytes.len() as u32);
        let rel_i64 = i64::from(target_rva) - i64::from(next_rva);
        let rel32 = i32::try_from(rel_i64)
            .map_err(|_| "Stolen OEP tail jump displacement exceeds i32 range".to_string())?;
        a.jmp_rel32_raw(rel32);
        a.bind(ret_dll_true);
    }

    a.bind(imp_fail_dll);
    a.mov_ri32(Rcx, 0xC000_0135);
    a.jmp(fail_common);

    a.bind(imp_fail_sym);
    a.mov_ri32(Rcx, 0xC000_0139);
    a.jmp(fail_common);

    a.bind(unpack_fail);
    a.mov_ri32(Rcx, 0xC000_0005);
    a.jmp(fail_common);

    a.bind(tamper_fail);
    a.mov_ri32(Rcx, 0xC000_0022);

    a.bind(fail_common);
    a.test_m32_i32(alloc.r_hdr, HDR_FLAGS, FLAG_IS_DLL);
    a.jne(ret_dll_false);
    a.call_m64(alloc.r_iat, IAT_EXIT_PROCESS);

    a.bind(ret_dll_false);
    a.xor_rr32(Rax, Rax);
    emit_epilogue_pops(&mut a, &alloc);
    a.ret();

    let code = a.finish()?;
    Ok((code, stolen_off))
}

fn relocate_stolen_bytes(
    raw: &[u8],
    fixups: &[RipFixup],
    stolen_stub_rva: u32,
) -> Result<Vec<u8>, String> {
    let mut out = raw.to_vec();
    for f in fixups {
        let pos = f.offset_in_stolen + f.disp_offset;
        if pos + 4 > out.len() {
            return Err("Stolen OEP RIP fixup out of bounds".to_string());
        }
        let new_next_rva = stolen_stub_rva
            .wrapping_add(f.offset_in_stolen as u32)
            .wrapping_add(u32::from(f.insn_len));
        let rel_i64 = i64::from(f.orig_target_rva) - i64::from(new_next_rva);
        let rel32 = i32::try_from(rel_i64)
            .map_err(|_| "Stolen OEP RIP-relative displacement exceeds i32 range".to_string())?;
        out[pos..pos + 4].copy_from_slice(&rel32.to_le_bytes());
    }
    Ok(out)
}
