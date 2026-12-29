use crate::compress::{
    FNV64_OFFSET, FNV64_PRIME, LCG_ADD, LCG_MULT, SEC_KEY_MIX, SM_GAMMA, SM_MUL1, SM_MUL2,
};
use crate::x64_asm::{Reg::*, X64Asm};
use crate::{
    FLAG_ARX_STREAM, FLAG_ENCRYPTED, FLAG_IS_DLL, FLAG_RUNTIME_HASH, FLAG_WIPE_PACKED,
    SEC_FLAG_BCJ, SEC_FLAG_BCJ_JCC, SEC_FLAG_STORED, SEC_PROT_MASK,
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

pub const DESC_SIZE: i32 = 32;
pub const DESC_DEST_RVA: i32 = 0;
pub const DESC_UNPACKED_SIZE: i32 = 4;
pub const DESC_COMP_RVA: i32 = 8;
pub const DESC_COMP_SIZE: i32 = 12;
pub const DESC_VSIZE: i32 = 16;
pub const DESC_WIN_PROT: i32 = 20;

pub const IAT_LOAD_LIBRARY_A: i32 = 0;
pub const IAT_GET_PROC_ADDR: i32 = 8;
pub const IAT_VIRTUAL_PROTECT: i32 = 16;
pub const IAT_EXIT_PROCESS: i32 = 24;

pub fn build_x64_unpacker_stub(
    stub_section_rva: u32,
    stub_entry_rva: u32,
) -> Result<Vec<u8>, String> {
    let mut a = X64Asm::new();

    a.push(Rbx);
    a.push(Rbp);
    a.push(Rsi);
    a.push(Rdi);
    a.push(R12);
    a.push(R13);
    a.push(R14);
    a.push(R15);
    a.sub_ri64(Rsp, 0x68);
    a.cld();

    a.mov_mr64(Rsp, 0x38, Rcx);
    a.mov_mr64(Rsp, 0x40, Rdx);
    a.mov_mr64(Rsp, 0x48, R8);

    a.lea_rip_zero(Rax);
    let rip_after_lea_rva = stub_entry_rva.wrapping_add(a.pos() as u32);
    a.mov_ri32(Rcx, rip_after_lea_rva);
    a.sub_rr64(Rax, Rcx);
    a.mov_rr64(R12, Rax);

    a.mov_ri32(Rax, stub_section_rva);
    a.lea_base_index(R13, R12, Rax);

    a.mov_rm32(Rax, R13, HDR_STUB_IAT);
    a.lea_base_index(R14, R12, Rax);

    let start_unpack = a.new_label();
    let jump_oep = a.new_label();
    let ret_dll_true = a.new_label();
    let ret_dll_false = a.new_label();
    let fail_common = a.new_label();

    a.mov_rm32(Rax, R13, HDR_INIT_STATE_RVA);
    a.test_rr32(Rax, Rax);
    a.je(start_unpack);
    a.lea_base_index(R11, R12, Rax);
    a.xor_rr32(Rax, Rax);
    a.mov_ri32(R10, 1);
    a.lock_cmpxchg_mr32(R11, R10);
    a.jne(jump_oep);

    a.bind(start_unpack);
    a.mov_ri64(Rax, FNV64_OFFSET);
    a.mov_mr64(Rsp, 0x50, Rax);

    a.xor_rr32(Rbx, Rbx);
    a.mov_rm32(Rbp, R13, HDR_SEC_COUNT);
    a.mov_rm32(Rax, R13, HDR_SEC_TABLE);
    a.lea_base_index(R15, R12, Rax);

    let sec_loop = a.new_label();
    let sec_next = a.new_label();
    let sec_done = a.new_label();
    let no_decrypt = a.new_label();
    let dec_arx = a.new_label();
    let dec_arx_loop = a.new_label();
    let dec_lcg_loop = a.new_label();
    let lz_start = a.new_label();
    let lz_loop = a.new_label();
    let lz_lit_ext = a.new_label();
    let lz_lit_copy = a.new_label();
    let lz_match_ext = a.new_label();
    let lz_match_copy = a.new_label();
    let lz_match_loop = a.new_label();
    let sec_bcj = a.new_label();
    let sec_bcj_jcc = a.new_label();
    let bcj_loop = a.new_label();
    let bcj_step1 = a.new_label();
    let bcj_jcc_loop = a.new_label();
    let bcj_jcc_chk = a.new_label();
    let bcj_jcc_step1 = a.new_label();
    let sec_hash = a.new_label();
    let fnv_loop = a.new_label();
    let sec_wipe = a.new_label();
    let unpack_fail = a.new_label();
    let tamper_fail = a.new_label();

    a.bind(sec_loop);
    a.cmp_rr32(Rbx, Rbp);
    a.jae(sec_done);

    a.mov_rm32(Rcx, R15, DESC_COMP_SIZE);
    a.test_rr32(Rcx, Rcx);
    a.je(sec_next);
    a.mov_rm32(Rax, R15, DESC_UNPACKED_SIZE);
    a.test_rr32(Rax, Rax);
    a.je(sec_next);

    a.mov_rm32(Rax, R15, DESC_COMP_RVA);
    a.lea_base_index(Rsi, R12, Rax);

    a.test_m32_i32(R13, HDR_FLAGS, FLAG_ENCRYPTED);
    a.je(no_decrypt);

    a.mov_rr64(R8, Rbx);
    a.mov_ri64(R9, SEC_KEY_MIX);
    a.imul_rr64(R8, R9);
    a.mov_rm64(R9, R13, HDR_STREAM_KEY);
    a.xor_rr64(R8, R9);
    a.mov_rr64(Rdi, Rsi);
    a.mov_rr32(Rdx, Rcx);

    a.test_m32_i32(R13, HDR_FLAGS, FLAG_ARX_STREAM);
    a.jne(dec_arx);

    a.mov_ri64(R9, LCG_MULT);
    a.mov_ri64(R10, LCG_ADD);

    a.bind(dec_lcg_loop);
    a.imul_rr64(R8, R9);
    a.add_rr64(R8, R10);
    a.mov_rr64(Rax, R8);
    a.shr_ri64(Rax, 56);
    a.xor_m8_al(Rdi);
    a.inc64(Rdi);
    a.dec32(Rdx);
    a.jne(dec_lcg_loop);
    a.jmp(no_decrypt);

    a.bind(dec_arx);
    a.mov_ri64(R9, SM_GAMMA);
    a.mov_ri64(R10, SM_MUL1);
    a.mov_ri64(R11, SM_MUL2);

    a.bind(dec_arx_loop);
    a.add_rr64(R8, R9);
    a.mov_rr64(Rax, R8);
    a.mov_rr64(Rcx, Rax);
    a.shr_ri64(Rcx, 30);
    a.xor_rr64(Rax, Rcx);
    a.imul_rr64(Rax, R10);
    a.mov_rr64(Rcx, Rax);
    a.shr_ri64(Rcx, 27);
    a.xor_rr64(Rax, Rcx);
    a.imul_rr64(Rax, R11);
    a.mov_rr64(Rcx, Rax);
    a.shr_ri64(Rcx, 31);
    a.xor_rr64(Rax, Rcx);
    a.xor_m8_al(Rdi);
    a.inc64(Rdi);
    a.dec32(Rdx);
    a.jne(dec_arx_loop);

    a.bind(no_decrypt);
    a.mov_rm32(Rcx, R15, DESC_COMP_SIZE);
    a.lea_base_index(R8, Rsi, Rcx);
    a.mov_rm32(Rax, R15, DESC_DEST_RVA);
    a.lea_base_index(Rdi, R12, Rax);
    a.mov_mr64(Rsp, 0x30, Rdi);
    a.mov_rm32(Rax, R15, DESC_UNPACKED_SIZE);
    a.lea_base_index(R9, Rdi, Rax);
    a.mov_mr64(Rsp, 0x28, R9);

    a.test_m32_i32(R15, DESC_WIN_PROT, SEC_FLAG_STORED);
    a.je(lz_start);
    a.cmp_rr32(Rcx, Rax);
    a.ja(unpack_fail);
    a.rep_movsb();
    a.jmp(sec_hash);

    a.bind(lz_start);
    a.bind(lz_loop);
    a.cmp_rr64(Rsi, R8);
    a.jae(sec_bcj);

    a.movzx_r32_m8(Rax, Rsi, 0);
    a.inc64(Rsi);

    a.mov_rr32(Rcx, Rax);
    a.shr_ri32(Rcx, 4);
    a.cmp_ri32(Rcx, 15);
    a.jne(lz_lit_copy);

    a.bind(lz_lit_ext);
    a.cmp_rr64(Rsi, R8);
    a.jae(unpack_fail);
    a.movzx_r32_m8(Rdx, Rsi, 0);
    a.inc64(Rsi);
    a.add_rr32(Rcx, Rdx);
    a.cmp_ri32(Rdx, 255);
    a.je(lz_lit_ext);

    a.bind(lz_lit_copy);
    a.lea_base_index(R9, Rsi, Rcx);
    a.cmp_rr64(R9, R8);
    a.ja(unpack_fail);
    a.lea_base_index(R9, Rdi, Rcx);
    a.cmp_rm64(R9, Rsp, 0x28);
    a.ja(unpack_fail);
    a.rep_movsb();

    a.cmp_rr64(Rsi, R8);
    a.jae(sec_bcj);

    a.lea_mem(R9, Rsi, 2);
    a.cmp_rr64(R9, R8);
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
    a.cmp_rr64(Rsi, R8);
    a.jae(unpack_fail);
    a.movzx_r32_m8(R9, Rsi, 0);
    a.inc64(Rsi);
    a.add_rr32(Rax, R9);
    a.cmp_ri32(R9, 255);
    a.je(lz_match_ext);

    a.bind(lz_match_copy);
    a.mov_rr64(R10, Rdi);
    a.sub_rr64(R10, Rdx);
    a.cmp_rm64(R10, Rsp, 0x30);
    a.jb(unpack_fail);
    a.mov_rr32(Rcx, Rax);
    a.lea_base_index(R9, Rdi, Rcx);
    a.cmp_rm64(R9, Rsp, 0x28);
    a.ja(unpack_fail);

    a.bind(lz_match_loop);
    a.mov_al_m8(R10);
    a.mov_m8_al(Rdi);
    a.inc64(R10);
    a.inc64(Rdi);
    a.dec32(Rcx);
    a.jne(lz_match_loop);
    a.jmp(lz_loop);

    a.bind(sec_bcj);
    a.test_m32_i32(R15, DESC_WIN_PROT, SEC_FLAG_BCJ_JCC);
    a.jne(sec_bcj_jcc);
    a.test_m32_i32(R15, DESC_WIN_PROT, SEC_FLAG_BCJ);
    a.je(sec_hash);

    a.mov_rm64(Rdi, Rsp, 0x30);
    a.mov_rm64(R9, Rsp, 0x28);
    a.sub_rr64(R9, Rdi);
    a.cmp_ri64(R9, 5);
    a.jb(sec_hash);
    a.sub_ri64(R9, 4);
    a.xor_rr32(Rcx, Rcx);

    a.bind(bcj_loop);
    a.cmp_rr64(Rcx, R9);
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
    a.mov_rm64(Rdi, Rsp, 0x30);
    a.mov_rm64(R9, Rsp, 0x28);
    a.sub_rr64(R9, Rdi);
    a.cmp_ri64(R9, 5);
    a.jb(sec_hash);
    a.mov_rr64(R10, R9);
    a.sub_ri64(R10, 4);
    a.mov_rr64(R11, R9);
    a.sub_ri64(R11, 5);
    a.xor_rr32(Rcx, Rcx);

    a.bind(bcj_jcc_loop);
    a.cmp_rr64(Rcx, R10);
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
    a.cmp_rr64(Rcx, R11);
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

    a.bind(sec_hash);
    a.test_m32_i32(R13, HDR_FLAGS, FLAG_RUNTIME_HASH);
    a.je(sec_wipe);
    a.mov_rm64(Rsi, Rsp, 0x30);
    a.mov_rm64(Rcx, Rsp, 0x28);
    a.sub_rr64(Rcx, Rsi);
    a.test_rr64(Rcx, Rcx);
    a.je(sec_wipe);
    a.mov_rm64(R8, Rsp, 0x50);
    a.mov_ri64(R9, FNV64_PRIME);

    a.bind(fnv_loop);
    a.movzx_r32_m8(Rax, Rsi, 0);
    a.xor_rr64(R8, Rax);
    a.imul_rr64(R8, R9);
    a.inc64(Rsi);
    a.dec64(Rcx);
    a.jne(fnv_loop);
    a.mov_mr64(Rsp, 0x50, R8);

    a.bind(sec_wipe);
    a.test_m32_i32(R13, HDR_FLAGS, FLAG_WIPE_PACKED);
    a.je(sec_next);
    a.mov_rm32(Rax, R15, DESC_COMP_RVA);
    a.lea_base_index(Rdi, R12, Rax);
    a.mov_rm32(Rcx, R15, DESC_COMP_SIZE);
    a.xor_rr32(Rax, Rax);
    a.rep_stosb();

    a.bind(sec_next);
    a.add_ri64(R15, DESC_SIZE);
    a.inc64(Rbx);
    a.jmp(sec_loop);

    a.bind(sec_done);

    let hash_ok = a.new_label();
    a.test_m32_i32(R13, HDR_FLAGS, FLAG_RUNTIME_HASH);
    a.je(hash_ok);
    a.mov_rm64(Rax, Rsp, 0x50);
    a.cmp_rm64(Rax, R13, HDR_RUNTIME_FNV64);
    a.jne(tamper_fail);
    a.bind(hash_ok);

    let reloc_done = a.new_label();
    let reloc_blk_loop = a.new_label();
    let reloc_ent_loop = a.new_label();
    let reloc_chk3 = a.new_label();
    let reloc_ent_next = a.new_label();
    let reloc_blk_next = a.new_label();

    a.mov_rr64(Rbp, R12);
    a.mov_rm64(Rax, R13, HDR_ORIG_IMAGE_BASE);
    a.sub_rr64(Rbp, Rax);
    a.test_rr64(Rbp, Rbp);
    a.je(reloc_done);

    a.mov_rm32(Rax, R13, HDR_ORIG_RELOC_RVA);
    a.test_rr32(Rax, Rax);
    a.je(reloc_done);
    a.mov_rm32(Rcx, R13, HDR_ORIG_RELOC_SIZE);
    a.cmp_ri32(Rcx, 8);
    a.jb(reloc_done);

    a.lea_base_index(Rsi, R12, Rax);
    a.lea_base_index(R8, Rsi, Rcx);

    a.bind(reloc_blk_loop);
    a.lea_mem(Rax, Rsi, 8);
    a.cmp_rr64(Rax, R8);
    a.ja(reloc_done);

    a.mov_rm32(R9, Rsi, 0);
    a.mov_rm32(R10, Rsi, 4);
    a.cmp_ri32(R10, 8);
    a.jb(reloc_done);

    a.lea_base_index(Rax, Rsi, R10);
    a.cmp_rr64(Rax, R8);
    a.ja(reloc_done);

    a.mov_rr32(Rcx, R10);
    a.sub_ri32(Rcx, 8);
    a.shr_ri32(Rcx, 1);
    a.lea_mem(Rdx, Rsi, 8);

    a.bind(reloc_ent_loop);
    a.test_rr32(Rcx, Rcx);
    a.je(reloc_blk_next);

    a.movzx_r32_m16(Rax, Rdx, 0);
    a.mov_rr32(R11, Rax);
    a.shr_ri32(R11, 12);
    a.and_ri32(Rax, 0x0FFF);
    a.add_rr32(Rax, R9);
    a.lea_base_index(Rdi, R12, Rax);

    a.cmp_ri32(R11, 10);
    a.jne(reloc_chk3);
    a.add_mr64(Rdi, Rbp);
    a.jmp(reloc_ent_next);

    a.bind(reloc_chk3);
    a.cmp_ri32(R11, 3);
    a.jne(reloc_ent_next);
    a.add_mr32(Rdi, Rbp);

    a.bind(reloc_ent_next);
    a.add_ri64(Rdx, 2);
    a.dec32(Rcx);
    a.jmp(reloc_ent_loop);

    a.bind(reloc_blk_next);
    a.add_rr64(Rsi, R10);
    a.jmp(reloc_blk_loop);

    a.bind(reloc_done);

    let tls_idx_done = a.new_label();
    a.mov_rm32(Rax, R13, HDR_OUTER_TLS_IDX_RVA);
    a.test_rr32(Rax, Rax);
    a.je(tls_idx_done);
    a.mov_rm32(Rcx, R13, HDR_ORIG_TLS);
    a.test_rr32(Rcx, Rcx);
    a.je(tls_idx_done);
    a.lea_base_index(Rdx, R12, Rax);
    a.mov_rm32(Rax, Rdx, 0);
    a.lea_base_index(Rbx, R12, Rcx);
    a.mov_rm64(Rcx, Rbx, 16);
    a.test_rr64(Rcx, Rcx);
    a.je(tls_idx_done);
    a.mov_mr32(Rcx, 0, Rax);
    a.bind(tls_idx_done);

    let imp_done = a.new_label();
    let imp_dll_loop = a.new_label();
    let imp_thunk_loop = a.new_label();
    let imp_by_ord = a.new_label();
    let imp_call_gpa = a.new_label();
    let imp_next_dll = a.new_label();
    let imp_fail_dll = a.new_label();
    let imp_fail_sym = a.new_label();

    a.mov_rm32(Rax, R13, HDR_ORIG_IMPORT);
    a.test_rr32(Rax, Rax);
    a.je(imp_done);
    a.lea_base_index(Rbx, R12, Rax);

    a.bind(imp_dll_loop);
    a.mov_rm32(Rax, Rbx, 12);
    a.test_rr32(Rax, Rax);
    a.je(imp_done);
    a.mov_rm32(Rdx, Rbx, 16);
    a.test_rr32(Rdx, Rdx);
    a.je(imp_done);

    a.lea_base_index(Rcx, R12, Rax);
    a.call_m64(R14, IAT_LOAD_LIBRARY_A);
    a.test_rr64(Rax, Rax);
    a.je(imp_fail_dll);
    a.mov_rr64(Rbp, Rax);

    a.mov_rm32(Rax, Rbx, 0);
    a.mov_rm32(Rdx, Rbx, 16);
    a.test_rr32(Rax, Rax);
    let ilt_ready = a.new_label();
    a.jne(ilt_ready);
    a.mov_rr32(Rax, Rdx);
    a.bind(ilt_ready);

    a.lea_base_index(Rsi, R12, Rax);
    a.lea_base_index(Rdi, R12, Rdx);

    a.bind(imp_thunk_loop);
    a.mov_rm64(Rax, Rsi, 0);
    a.test_rr64(Rax, Rax);
    a.je(imp_next_dll);

    a.bt_ri64(Rax, 63);
    a.jc(imp_by_ord);

    a.lea_base_index(Rdx, R12, Rax);
    a.add_ri64(Rdx, 2);
    a.jmp(imp_call_gpa);

    a.bind(imp_by_ord);
    a.and_ri32(Rax, 0xFFFF);
    a.mov_rr64(Rdx, Rax);

    a.bind(imp_call_gpa);
    a.mov_rr64(Rcx, Rbp);
    a.call_m64(R14, IAT_GET_PROC_ADDR);
    a.test_rr64(Rax, Rax);
    a.je(imp_fail_sym);

    a.mov_mr64(Rdi, 0, Rax);
    a.add_ri64(Rsi, 8);
    a.add_ri64(Rdi, 8);
    a.jmp(imp_thunk_loop);

    a.bind(imp_next_dll);
    a.add_ri64(Rbx, 20);
    a.jmp(imp_dll_loop);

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
    a.test_m32_i32(R13, HDR_FLAGS, FLAG_IS_DLL);
    a.jne(ret_dll_false);
    a.call_m64(R14, IAT_EXIT_PROCESS);

    a.bind(ret_dll_false);
    a.xor_rr32(Rax, Rax);
    a.add_ri64(Rsp, 0x68);
    a.pop(R15);
    a.pop(R14);
    a.pop(R13);
    a.pop(R12);
    a.pop(Rdi);
    a.pop(Rsi);
    a.pop(Rbp);
    a.pop(Rbx);
    a.ret();

    a.bind(imp_done);

    let prot_loop = a.new_label();
    let prot_next = a.new_label();
    let prot_done = a.new_label();

    a.xor_rr32(Rbx, Rbx);
    a.mov_rm32(Rbp, R13, HDR_SEC_COUNT);
    a.mov_rm32(Rax, R13, HDR_SEC_TABLE);
    a.lea_base_index(R15, R12, Rax);

    a.bind(prot_loop);
    a.cmp_rr32(Rbx, Rbp);
    a.jae(prot_done);

    a.mov_rm32(Rdx, R15, DESC_VSIZE);
    a.test_rr32(Rdx, Rdx);
    a.je(prot_next);

    a.mov_rm32(Rax, R15, DESC_DEST_RVA);
    a.lea_base_index(Rcx, R12, Rax);
    a.mov_rm32(R8, R15, DESC_WIN_PROT);
    a.and_ri32(R8, SEC_PROT_MASK as i32);
    a.lea_mem(R9, Rsp, 0x20);
    a.call_m64(R14, IAT_VIRTUAL_PROTECT);
    a.test_rr32(Rax, Rax);
    a.je(unpack_fail);

    a.bind(prot_next);
    a.add_ri64(R15, DESC_SIZE);
    a.inc64(Rbx);
    a.jmp(prot_loop);

    a.bind(prot_done);

    let tls_done = a.new_label();
    let tls_loop = a.new_label();

    a.mov_rm32(Rax, R13, HDR_ORIG_TLS);
    a.test_rr32(Rax, Rax);
    a.je(tls_done);

    a.lea_base_index(Rbx, R12, Rax);
    a.mov_rm64(Rsi, Rbx, 24);
    a.test_rr64(Rsi, Rsi);
    a.je(tls_done);

    a.bind(tls_loop);
    a.mov_rm64(Rax, Rsi, 0);
    a.test_rr64(Rax, Rax);
    a.je(tls_done);
    a.mov_rr64(Rcx, R12);
    a.mov_ri32(Rdx, 1);
    a.xor_rr32(R8, R8);
    a.call_r64(Rax);
    a.add_ri64(Rsi, 8);
    a.jmp(tls_loop);

    a.bind(tls_done);

    a.bind(jump_oep);
    a.mov_rm32(Rax, R13, HDR_ORIG_OEP);
    a.test_rr32(Rax, Rax);
    a.je(ret_dll_true);
    a.lea_base_index(Rax, R12, Rax);
    a.mov_rm64(Rcx, Rsp, 0x38);
    a.mov_rm64(Rdx, Rsp, 0x40);
    a.mov_rm64(R8, Rsp, 0x48);
    a.add_ri64(Rsp, 0x68);
    a.pop(R15);
    a.pop(R14);
    a.pop(R13);
    a.pop(R12);
    a.pop(Rdi);
    a.pop(Rsi);
    a.pop(Rbp);
    a.pop(Rbx);
    a.jmp_r64(Rax);

    a.bind(ret_dll_true);
    a.mov_ri32(Rax, 1);
    a.add_ri64(Rsp, 0x68);
    a.pop(R15);
    a.pop(R14);
    a.pop(R13);
    a.pop(R12);
    a.pop(Rdi);
    a.pop(Rsi);
    a.pop(Rbp);
    a.pop(Rbx);
    a.ret();

    a.finish()
}
