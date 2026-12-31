#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Reg {
    Rax = 0,
    Rcx = 1,
    Rdx = 2,
    Rbx = 3,
    Rsp = 4,
    Rbp = 5,
    Rsi = 6,
    Rdi = 7,
    R8 = 8,
    R9 = 9,
    R10 = 10,
    R11 = 11,
    R12 = 12,
    R13 = 13,
    R14 = 14,
    R15 = 15,
}

impl Reg {
    fn low(self) -> u8 {
        (self as u8) & 7
    }
    fn hi(self) -> bool {
        (self as u8) >= 8
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Label(usize);

struct Fixup {
    patch_offset: usize,
    next_ip: usize,
    label: Label,
}

#[derive(Default)]
pub struct X64Asm {
    code: Vec<u8>,
    labels: Vec<Option<usize>>,
    fixups: Vec<Fixup>,
}

impl X64Asm {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pos(&self) -> usize {
        self.code.len()
    }

    pub fn new_label(&mut self) -> Label {
        let id = self.labels.len();
        self.labels.push(None);
        Label(id)
    }

    pub fn bind(&mut self, label: Label) {
        self.labels[label.0] = Some(self.code.len());
    }

    pub fn finish(mut self) -> Result<Vec<u8>, String> {
        for f in self.fixups {
            let target =
                self.labels[f.label.0].ok_or_else(|| format!("Unbound label {}", f.label.0))?;
            let rel = (target as isize - f.next_ip as isize) as i32;
            self.code[f.patch_offset..f.patch_offset + 4].copy_from_slice(&rel.to_le_bytes());
        }
        Ok(self.code)
    }

    fn emit_rex(&mut self, w: bool, r: bool, x: bool, b: bool) {
        if w || r || x || b {
            let v =
                0x40 | (u8::from(w) << 3) | (u8::from(r) << 2) | (u8::from(x) << 1) | u8::from(b);
            self.code.push(v);
        }
    }

    fn emit_modrm_reg(&mut self, reg_field: u8, rm: Reg) {
        self.code.push(0xC0 | ((reg_field & 7) << 3) | rm.low());
    }

    fn emit_modrm_mem(&mut self, reg_field: u8, base: Reg, disp: i32) {
        let r = (reg_field & 7) << 3;
        let b_low = base.low();
        let needs_sib = b_low == 4;

        if disp == 0 && b_low != 5 {
            self.code.push(r | b_low);
            if needs_sib {
                self.code.push(0x24);
            }
        } else if (-128..=127).contains(&disp) {
            self.code.push(0x40 | r | b_low);
            if needs_sib {
                self.code.push(0x24);
            }
            self.code.push(disp as i8 as u8);
        } else {
            self.code.push(0x80 | r | b_low);
            if needs_sib {
                self.code.push(0x24);
            }
            self.code.extend_from_slice(&disp.to_le_bytes());
        }
    }

    fn emit_modrm_base_index(&mut self, reg_field: u8, base: Reg, index: Reg) {
        assert_ne!(
            index,
            Reg::Rsp,
            "RSP cannot be encoded as SIB index register"
        );
        let r = (reg_field & 7) << 3;
        let sib = (index.low() << 3) | base.low();
        if base.low() == 5 {
            self.code.push(0x40 | r | 4);
            self.code.push(sib);
            self.code.push(0);
        } else {
            self.code.push(r | 4);
            self.code.push(sib);
        }
    }

    pub fn emit_bytes(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    pub fn jmp_rel32_raw(&mut self, rel: i32) {
        self.code.push(0xE9);
        self.code.extend_from_slice(&rel.to_le_bytes());
    }

    pub fn push(&mut self, reg: Reg) {
        self.emit_rex(false, false, false, reg.hi());
        self.code.push(0x50 | reg.low());
    }

    pub fn pop(&mut self, reg: Reg) {
        self.emit_rex(false, false, false, reg.hi());
        self.code.push(0x58 | reg.low());
    }

    pub fn cld(&mut self) {
        self.code.push(0xFC);
    }

    pub fn rep_movsb(&mut self) {
        self.code.push(0xF3);
        self.code.push(0xA4);
    }

    pub fn rep_stosb(&mut self) {
        self.code.push(0xF3);
        self.code.push(0xAA);
    }

    pub fn ret(&mut self) {
        self.code.push(0xC3);
    }

    pub fn lock_cmpxchg_mr32(&mut self, base: Reg, src: Reg) {
        self.code.push(0xF0);
        self.emit_rex(false, src.hi(), false, base.hi());
        self.code.push(0x0F);
        self.code.push(0xB1);
        self.emit_modrm_mem(src.low(), base, 0);
    }

    pub fn lea_rip_zero(&mut self, dst: Reg) {
        self.emit_rex(true, dst.hi(), false, false);
        self.code.push(0x8D);
        self.code.push((dst.low() << 3) | 5);
        self.code.extend_from_slice(&0i32.to_le_bytes());
    }

    pub fn lea_mem(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(true, dst.hi(), false, base.hi());
        self.code.push(0x8D);
        self.emit_modrm_mem(dst.low(), base, disp);
    }

    pub fn lea_mem32(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(false, dst.hi(), false, base.hi());
        self.code.push(0x8D);
        self.emit_modrm_mem(dst.low(), base, disp);
    }

    pub fn lea_base_index(&mut self, dst: Reg, base: Reg, index: Reg) {
        self.emit_rex(true, dst.hi(), index.hi(), base.hi());
        self.code.push(0x8D);
        self.emit_modrm_base_index(dst.low(), base, index);
    }

    pub fn mov_rr64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, src.hi(), false, dst.hi());
        self.code.push(0x89);
        self.emit_modrm_reg(src.low(), dst);
    }

    pub fn mov_rr32(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(false, src.hi(), false, dst.hi());
        self.code.push(0x89);
        self.emit_modrm_reg(src.low(), dst);
    }

    pub fn mov_ri64(&mut self, dst: Reg, imm: u64) {
        self.emit_rex(true, false, false, dst.hi());
        self.code.push(0xB8 | dst.low());
        self.code.extend_from_slice(&imm.to_le_bytes());
    }

    pub fn mov_ri32(&mut self, dst: Reg, imm: u32) {
        self.emit_rex(false, false, false, dst.hi());
        self.code.push(0xB8 | dst.low());
        self.code.extend_from_slice(&imm.to_le_bytes());
    }

    pub fn mov_rm64(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(true, dst.hi(), false, base.hi());
        self.code.push(0x8B);
        self.emit_modrm_mem(dst.low(), base, disp);
    }

    pub fn mov_rm32(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(false, dst.hi(), false, base.hi());
        self.code.push(0x8B);
        self.emit_modrm_mem(dst.low(), base, disp);
    }

    pub fn mov_mr64(&mut self, base: Reg, disp: i32, src: Reg) {
        self.emit_rex(true, src.hi(), false, base.hi());
        self.code.push(0x89);
        self.emit_modrm_mem(src.low(), base, disp);
    }

    pub fn mov_mr32(&mut self, base: Reg, disp: i32, src: Reg) {
        self.emit_rex(false, src.hi(), false, base.hi());
        self.code.push(0x89);
        self.emit_modrm_mem(src.low(), base, disp);
    }

    pub fn movzx_r32_m8(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(false, dst.hi(), false, base.hi());
        self.code.push(0x0F);
        self.code.push(0xB6);
        self.emit_modrm_mem(dst.low(), base, disp);
    }

    pub fn movzx_r32_m8_sib(&mut self, dst: Reg, base: Reg, index: Reg) {
        self.emit_rex(false, dst.hi(), index.hi(), base.hi());
        self.code.push(0x0F);
        self.code.push(0xB6);
        self.emit_modrm_base_index(dst.low(), base, index);
    }

    pub fn movzx_r32_m8_sib_disp8(&mut self, dst: Reg, base: Reg, index: Reg, disp: i8) {
        assert_ne!(
            index,
            Reg::Rsp,
            "RSP cannot be encoded as SIB index register"
        );
        self.emit_rex(false, dst.hi(), index.hi(), base.hi());
        self.code.push(0x0F);
        self.code.push(0xB6);
        self.code.push(0x40 | (dst.low() << 3) | 4);
        self.code.push((index.low() << 3) | base.low());
        self.code.push(disp as u8);
    }

    pub fn movzx_r32_m16(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(false, dst.hi(), false, base.hi());
        self.code.push(0x0F);
        self.code.push(0xB7);
        self.emit_modrm_mem(dst.low(), base, disp);
    }

    pub fn mov_al_m8(&mut self, base: Reg) {
        self.emit_rex(false, false, false, base.hi());
        self.code.push(0x8A);
        self.emit_modrm_mem(0, base, 0);
    }

    pub fn mov_m8_al(&mut self, base: Reg) {
        self.emit_rex(false, false, false, base.hi());
        self.code.push(0x88);
        self.emit_modrm_mem(0, base, 0);
    }

    pub fn xor_m8_al(&mut self, base: Reg) {
        self.emit_rex(false, false, false, base.hi());
        self.code.push(0x30);
        self.emit_modrm_mem(0, base, 0);
    }

    pub fn add_rr64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, src.hi(), false, dst.hi());
        self.code.push(0x01);
        self.emit_modrm_reg(src.low(), dst);
    }

    pub fn add_rr32(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(false, src.hi(), false, dst.hi());
        self.code.push(0x01);
        self.emit_modrm_reg(src.low(), dst);
    }

    pub fn add_mr64(&mut self, base: Reg, src: Reg) {
        self.emit_rex(true, src.hi(), false, base.hi());
        self.code.push(0x01);
        self.emit_modrm_mem(src.low(), base, 0);
    }

    pub fn add_mr32(&mut self, base: Reg, src: Reg) {
        self.emit_rex(false, src.hi(), false, base.hi());
        self.code.push(0x01);
        self.emit_modrm_mem(src.low(), base, 0);
    }

    pub fn add_rm64(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(true, dst.hi(), false, base.hi());
        self.code.push(0x03);
        self.emit_modrm_mem(dst.low(), base, disp);
    }

    pub fn xor_rm64(&mut self, dst: Reg, base: Reg, disp: i32) {
        self.emit_rex(true, dst.hi(), false, base.hi());
        self.code.push(0x33);
        self.emit_modrm_mem(dst.low(), base, disp);
    }

    pub fn sub_rr64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, src.hi(), false, dst.hi());
        self.code.push(0x29);
        self.emit_modrm_reg(src.low(), dst);
    }

    pub fn sub_mr32_sib_disp8(&mut self, base: Reg, index: Reg, disp: i8, src: Reg) {
        assert_ne!(
            index,
            Reg::Rsp,
            "RSP cannot be encoded as SIB index register"
        );
        self.emit_rex(false, src.hi(), index.hi(), base.hi());
        self.code.push(0x29);
        self.code.push(0x40 | (src.low() << 3) | 4);
        self.code.push((index.low() << 3) | base.low());
        self.code.push(disp as u8);
    }

    pub fn xor_rr64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, src.hi(), false, dst.hi());
        self.code.push(0x31);
        self.emit_modrm_reg(src.low(), dst);
    }

    pub fn xor_rr32(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(false, src.hi(), false, dst.hi());
        self.code.push(0x31);
        self.emit_modrm_reg(src.low(), dst);
    }

    pub fn imul_rr64(&mut self, dst: Reg, src: Reg) {
        self.emit_rex(true, dst.hi(), false, src.hi());
        self.code.push(0x0F);
        self.code.push(0xAF);
        self.emit_modrm_reg(dst.low(), src);
    }

    pub fn add_ri64(&mut self, dst: Reg, imm: i32) {
        self.emit_rex(true, false, false, dst.hi());
        if (-128..=127).contains(&imm) {
            self.code.push(0x83);
            self.emit_modrm_reg(0, dst);
            self.code.push(imm as i8 as u8);
        } else {
            self.code.push(0x81);
            self.emit_modrm_reg(0, dst);
            self.code.extend_from_slice(&imm.to_le_bytes());
        }
    }

    pub fn add_ri32(&mut self, dst: Reg, imm: i32) {
        self.emit_rex(false, false, false, dst.hi());
        if (-128..=127).contains(&imm) {
            self.code.push(0x83);
            self.emit_modrm_reg(0, dst);
            self.code.push(imm as i8 as u8);
        } else {
            self.code.push(0x81);
            self.emit_modrm_reg(0, dst);
            self.code.extend_from_slice(&imm.to_le_bytes());
        }
    }

    pub fn sub_ri64(&mut self, dst: Reg, imm: i32) {
        self.emit_rex(true, false, false, dst.hi());
        if (-128..=127).contains(&imm) {
            self.code.push(0x83);
            self.emit_modrm_reg(5, dst);
            self.code.push(imm as i8 as u8);
        } else {
            self.code.push(0x81);
            self.emit_modrm_reg(5, dst);
            self.code.extend_from_slice(&imm.to_le_bytes());
        }
    }

    pub fn sub_ri32(&mut self, dst: Reg, imm: i32) {
        self.emit_rex(false, false, false, dst.hi());
        if (-128..=127).contains(&imm) {
            self.code.push(0x83);
            self.emit_modrm_reg(5, dst);
            self.code.push(imm as i8 as u8);
        } else {
            self.code.push(0x81);
            self.emit_modrm_reg(5, dst);
            self.code.extend_from_slice(&imm.to_le_bytes());
        }
    }

    pub fn and_ri32(&mut self, dst: Reg, imm: i32) {
        self.emit_rex(false, false, false, dst.hi());
        if (-128..=127).contains(&imm) {
            self.code.push(0x83);
            self.emit_modrm_reg(4, dst);
            self.code.push(imm as i8 as u8);
        } else {
            self.code.push(0x81);
            self.emit_modrm_reg(4, dst);
            self.code.extend_from_slice(&imm.to_le_bytes());
        }
    }

    pub fn shr_ri64(&mut self, dst: Reg, imm: u8) {
        self.emit_rex(true, false, false, dst.hi());
        self.code.push(0xC1);
        self.emit_modrm_reg(5, dst);
        self.code.push(imm);
    }

    pub fn ror_ri64(&mut self, dst: Reg, imm: u8) {
        self.emit_rex(true, false, false, dst.hi());
        self.code.push(0xC1);
        self.emit_modrm_reg(1, dst);
        self.code.push(imm);
    }

    pub fn shr_ri32(&mut self, dst: Reg, imm: u8) {
        self.emit_rex(false, false, false, dst.hi());
        self.code.push(0xC1);
        self.emit_modrm_reg(5, dst);
        self.code.push(imm);
    }

    pub fn inc64(&mut self, dst: Reg) {
        self.emit_rex(true, false, false, dst.hi());
        self.code.push(0xFF);
        self.emit_modrm_reg(0, dst);
    }

    pub fn dec64(&mut self, dst: Reg) {
        self.emit_rex(true, false, false, dst.hi());
        self.code.push(0xFF);
        self.emit_modrm_reg(1, dst);
    }

    pub fn dec32(&mut self, dst: Reg) {
        self.emit_rex(false, false, false, dst.hi());
        self.code.push(0xFF);
        self.emit_modrm_reg(1, dst);
    }

    pub fn test_rr64(&mut self, a: Reg, b: Reg) {
        self.emit_rex(true, b.hi(), false, a.hi());
        self.code.push(0x85);
        self.emit_modrm_reg(b.low(), a);
    }

    pub fn test_rr32(&mut self, a: Reg, b: Reg) {
        self.emit_rex(false, b.hi(), false, a.hi());
        self.code.push(0x85);
        self.emit_modrm_reg(b.low(), a);
    }

    pub fn test_m32_i32(&mut self, base: Reg, disp: i32, imm: u32) {
        self.emit_rex(false, false, false, base.hi());
        self.code.push(0xF7);
        self.emit_modrm_mem(0, base, disp);
        self.code.extend_from_slice(&imm.to_le_bytes());
    }

    pub fn cmp_rr64(&mut self, a: Reg, b: Reg) {
        self.emit_rex(true, b.hi(), false, a.hi());
        self.code.push(0x39);
        self.emit_modrm_reg(b.low(), a);
    }

    pub fn cmp_rr32(&mut self, a: Reg, b: Reg) {
        self.emit_rex(false, b.hi(), false, a.hi());
        self.code.push(0x39);
        self.emit_modrm_reg(b.low(), a);
    }

    pub fn cmp_rm64(&mut self, reg: Reg, base: Reg, disp: i32) {
        self.emit_rex(true, reg.hi(), false, base.hi());
        self.code.push(0x3B);
        self.emit_modrm_mem(reg.low(), base, disp);
    }

    pub fn cmp_ri64(&mut self, a: Reg, imm: i32) {
        self.emit_rex(true, false, false, a.hi());
        if (-128..=127).contains(&imm) {
            self.code.push(0x83);
            self.emit_modrm_reg(7, a);
            self.code.push(imm as i8 as u8);
        } else {
            self.code.push(0x81);
            self.emit_modrm_reg(7, a);
            self.code.extend_from_slice(&imm.to_le_bytes());
        }
    }

    pub fn cmp_ri32(&mut self, a: Reg, imm: i32) {
        self.emit_rex(false, false, false, a.hi());
        if (-128..=127).contains(&imm) {
            self.code.push(0x83);
            self.emit_modrm_reg(7, a);
            self.code.push(imm as i8 as u8);
        } else {
            self.code.push(0x81);
            self.emit_modrm_reg(7, a);
            self.code.extend_from_slice(&imm.to_le_bytes());
        }
    }

    pub fn bt_ri64(&mut self, reg: Reg, bit: u8) {
        self.emit_rex(true, false, false, reg.hi());
        self.code.push(0x0F);
        self.code.push(0xBA);
        self.emit_modrm_reg(4, reg);
        self.code.push(bit);
    }

    pub fn call_m64(&mut self, base: Reg, disp: i32) {
        self.emit_rex(false, false, false, base.hi());
        self.code.push(0xFF);
        self.emit_modrm_mem(2, base, disp);
    }

    pub fn call_r64(&mut self, reg: Reg) {
        self.emit_rex(false, false, false, reg.hi());
        self.code.push(0xFF);
        self.emit_modrm_reg(2, reg);
    }

    pub fn jmp_r64(&mut self, reg: Reg) {
        self.emit_rex(false, false, false, reg.hi());
        self.code.push(0xFF);
        self.emit_modrm_reg(4, reg);
    }

    pub fn jmp(&mut self, label: Label) {
        self.code.push(0xE9);
        let patch_offset = self.code.len();
        self.code.extend_from_slice(&0i32.to_le_bytes());
        let next_ip = self.code.len();
        self.fixups.push(Fixup {
            patch_offset,
            next_ip,
            label,
        });
    }

    fn jcc(&mut self, cc: u8, label: Label) {
        self.code.push(0x0F);
        self.code.push(0x80 | (cc & 0x0F));
        let patch_offset = self.code.len();
        self.code.extend_from_slice(&0i32.to_le_bytes());
        let next_ip = self.code.len();
        self.fixups.push(Fixup {
            patch_offset,
            next_ip,
            label,
        });
    }

    pub fn jb(&mut self, label: Label) {
        self.jcc(0x2, label);
    }
    pub fn jc(&mut self, label: Label) {
        self.jcc(0x2, label);
    }
    pub fn jae(&mut self, label: Label) {
        self.jcc(0x3, label);
    }
    pub fn je(&mut self, label: Label) {
        self.jcc(0x4, label);
    }
    pub fn jne(&mut self, label: Label) {
        self.jcc(0x5, label);
    }
    pub fn ja(&mut self, label: Label) {
        self.jcc(0x7, label);
    }
}
