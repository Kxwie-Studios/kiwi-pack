pub use crate::bcj::{
    bcj_x64_decode, bcj_x64_encode, bcj_x64_jcc_decode, bcj_x64_jcc_encode, bcj_x64_rip_decode,
    bcj_x64_rip_encode, delta4_decode, delta4_encode, delta8_decode, delta8_encode,
};
use crate::{CompressionLevel, StreamCipher};

const FAST_HASH_BITS: usize = 14;
const FAST_HASH_SIZE: usize = 1 << FAST_HASH_BITS;
const HC_HASH_BITS: usize = 15;
const MAX_HASH_BITS: usize = 16;
const CHAIN_MASK: usize = 0xFFFF;
const HC_MAX_ATTEMPTS: usize = 64;
const OPT_MAX_ATTEMPTS: usize = 160;
const OPT_WINDOW: usize = 4096;
const MIN_MATCH: usize = 4;
const MAX_DISTANCE: usize = 65535;
const LAST_LITERALS: usize = 5;
const MAX_DECOMPRESS_LEN: usize = 256 * 1024 * 1024;

pub const LCG_MULT: u64 = 6_364_136_223_846_793_005;
pub const LCG_ADD: u64 = 1_442_695_040_888_963_407;
pub const SEC_KEY_MIX: u64 = 0x9E37_79B9_7F4A_7C15;

pub const SM_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
pub const SM_MUL1: u64 = 0xBF58_476D_1CE4_E5B9;
pub const SM_MUL2: u64 = 0x94D0_49BB_1331_11EB;

pub const FNV64_OFFSET: u64 = 0xCBF2_9CE4_8422_2325;
pub const FNV64_PRIME: u64 = 0x0000_0100_0000_01B3;
pub const POST_XFORM_SALT: u64 = 0xD1B5_4A32_D192_ED03;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArxCbcParams {
    pub weyl: u64,
    pub mul1: u64,
    pub mul2: u64,
    pub fb_mul: u64,
    pub r1: u8,
    pub r2: u8,
    pub r3: u8,
}

fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(SM_GAMMA);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(SM_MUL1);
    z = (z ^ (z >> 27)).wrapping_mul(SM_MUL2);
    z ^ (z >> 31)
}

impl ArxCbcParams {
    pub fn from_seed(master_key: u64) -> Self {
        let mut s = master_key ^ 0xA5A5_5A5A_1337_2026;
        let weyl = splitmix64_next(&mut s) | 1;
        let mul1 = splitmix64_next(&mut s) | 1;
        let mul2 = splitmix64_next(&mut s) | 1;
        let fb_mul = splitmix64_next(&mut s) | 1;
        let rot = splitmix64_next(&mut s);
        let r1 = 19 + ((rot & 0x0F) as u8);
        let r2 = 17 + (((rot >> 8) & 0x0F) as u8);
        let r3 = 21 + (((rot >> 16) & 0x0F) as u8);
        Self {
            weyl,
            mul1,
            mul2,
            fb_mul,
            r1,
            r2,
            r3,
        }
    }
}

pub fn section_stream_key(master_key: u64, section_index: u64) -> u64 {
    master_key ^ section_index.wrapping_mul(SEC_KEY_MIX)
}

pub fn apply_stream_mask(buf: &mut [u8], seed: u64) {
    let mut state = seed;
    for byte in buf.iter_mut() {
        state = state.wrapping_mul(LCG_MULT).wrapping_add(LCG_ADD);
        *byte ^= (state >> 56) as u8;
    }
}

pub fn apply_arx_stream_mask(buf: &mut [u8], seed: u64) {
    let mut state = seed;
    for byte in buf.iter_mut() {
        state = state.wrapping_add(SM_GAMMA);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(SM_MUL1);
        z = (z ^ (z >> 27)).wrapping_mul(SM_MUL2);
        z ^= z >> 31;
        *byte ^= z as u8;
    }
}

pub fn apply_arx_cbc_encrypt(buf: &mut [u8], seed: u64, params: ArxCbcParams) {
    let mut state = seed;
    for byte in buf.iter_mut() {
        state = state.wrapping_add(params.weyl);
        let mut z = state;
        z = (z ^ z.rotate_right(u32::from(params.r1))).wrapping_mul(params.mul1);
        z = (z ^ z.rotate_right(u32::from(params.r2))).wrapping_mul(params.mul2);
        z ^= z.rotate_right(u32::from(params.r3));
        let cipher = *byte ^ (z as u8);
        *byte = cipher;
        state ^= u64::from(cipher).wrapping_mul(params.fb_mul);
    }
}

pub fn apply_arx_cbc_decrypt(buf: &mut [u8], seed: u64, params: ArxCbcParams) {
    let mut state = seed;
    for byte in buf.iter_mut() {
        state = state.wrapping_add(params.weyl);
        let mut z = state;
        z = (z ^ z.rotate_right(u32::from(params.r1))).wrapping_mul(params.mul1);
        z = (z ^ z.rotate_right(u32::from(params.r2))).wrapping_mul(params.mul2);
        z ^= z.rotate_right(u32::from(params.r3));
        let cipher = *byte;
        *byte = cipher ^ (z as u8);
        state ^= u64::from(cipher).wrapping_mul(params.fb_mul);
    }
}

pub fn apply_cipher_mask(buf: &mut [u8], seed: u64, cipher: StreamCipher) {
    match cipher {
        StreamCipher::Lcg => apply_stream_mask(buf, seed),
        StreamCipher::Arx => apply_arx_stream_mask(buf, seed),
        StreamCipher::ArxCbc => apply_arx_cbc_encrypt(buf, seed, ArxCbcParams::from_seed(seed)),
    }
}

pub fn apply_cipher_encrypt(buf: &mut [u8], sec_seed: u64, master_key: u64, cipher: StreamCipher) {
    match cipher {
        StreamCipher::Lcg => apply_stream_mask(buf, sec_seed),
        StreamCipher::Arx => apply_arx_stream_mask(buf, sec_seed),
        StreamCipher::ArxCbc => {
            apply_arx_cbc_encrypt(buf, sec_seed, ArxCbcParams::from_seed(master_key));
        }
    }
}

pub fn apply_cipher_decrypt(buf: &mut [u8], sec_seed: u64, master_key: u64, cipher: StreamCipher) {
    match cipher {
        StreamCipher::Lcg => apply_stream_mask(buf, sec_seed),
        StreamCipher::Arx => apply_arx_stream_mask(buf, sec_seed),
        StreamCipher::ArxCbc => {
            apply_arx_cbc_decrypt(buf, sec_seed, ArxCbcParams::from_seed(master_key));
        }
    }
}

pub fn fnv1a_64_update(mut state: u64, data: &[u8]) -> u64 {
    for &b in data {
        state ^= u64::from(b);
        state = state.wrapping_mul(FNV64_PRIME);
    }
    state
}

#[inline]
fn hash4(data: &[u8], pos: usize, bits: usize) -> usize {
    let v = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
    ((v.wrapping_mul(2_654_435_761)) >> (32 - bits)) as usize
}

pub fn lz4_compress_block(input: &[u8]) -> Vec<u8> {
    lz4_compress_block_with_level(input, CompressionLevel::Fast)
}

pub fn lz4_compress_block_with_level(input: &[u8], level: CompressionLevel) -> Vec<u8> {
    match level {
        CompressionLevel::Fast => lz4_compress_fast(input),
        CompressionLevel::Hc => lz4_compress_hc(input),
        CompressionLevel::Max => lz4_compress_max(input),
    }
}

fn emit_sequence(out: &mut Vec<u8>, lits: &[u8], offset: u16, match_len: usize) {
    let lit_len = lits.len();
    let lit_nibble = lit_len.min(15) as u8;
    let m_extra = match_len - MIN_MATCH;
    let match_nibble = m_extra.min(15) as u8;
    out.push((lit_nibble << 4) | match_nibble);

    if lit_len >= 15 {
        let mut rem = lit_len - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }

    out.extend_from_slice(lits);
    out.extend_from_slice(&offset.to_le_bytes());

    if m_extra >= 15 {
        let mut rem = m_extra - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
}

fn lz4_compress_fast(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(input.len() + (input.len() / 255) + 16);
    if input.len() < 13 {
        emit_last_literals(&mut out, input);
        return out;
    }

    let mut table = vec![0usize; FAST_HASH_SIZE];
    let mut anchor = 0usize;
    let mut ip = 0usize;
    let match_limit = input.len() - LAST_LITERALS;
    let mflimit = input.len() - 12;
    let mut miss_count = 64usize;

    while ip < mflimit {
        let h = hash4(input, ip, FAST_HASH_BITS);
        let candidate = table[h];
        table[h] = ip;

        let valid_match = candidate < ip
            && ip - candidate <= MAX_DISTANCE
            && input[candidate] == input[ip]
            && input[candidate + 1] == input[ip + 1]
            && input[candidate + 2] == input[ip + 2]
            && input[candidate + 3] == input[ip + 3];

        if !valid_match {
            let step = (miss_count >> 6).max(1);
            miss_count = miss_count.saturating_add(1);
            ip = ip.saturating_add(step);
            continue;
        }

        miss_count = 64;
        let offset = (ip - candidate) as u16;
        let mut match_len = MIN_MATCH;
        while ip + match_len < match_limit && input[candidate + match_len] == input[ip + match_len]
        {
            match_len += 1;
        }

        emit_sequence(&mut out, &input[anchor..ip], offset, match_len);

        ip += match_len;
        anchor = ip;
        if ip < mflimit {
            let prev_h = hash4(input, ip - 2, FAST_HASH_BITS);
            table[prev_h] = ip - 2;
        }
    }

    if anchor < input.len() {
        emit_last_literals(&mut out, &input[anchor..]);
    }
    out
}

struct HcState {
    head: Vec<u32>,
    chain: Vec<u32>,
    next_to_insert: usize,
    hash_bits: usize,
    max_attempts: usize,
}

impl HcState {
    fn new(hash_bits: usize, max_attempts: usize) -> Self {
        Self {
            head: vec![u32::MAX; 1 << hash_bits],
            chain: vec![u32::MAX; CHAIN_MASK + 1],
            next_to_insert: 0,
            hash_bits,
            max_attempts,
        }
    }

    fn insert_up_to(&mut self, input: &[u8], target: usize) {
        let limit = target.min(input.len().saturating_sub(4));
        while self.next_to_insert <= limit {
            let p = self.next_to_insert;
            let h = hash4(input, p, self.hash_bits);
            self.chain[p & CHAIN_MASK] = self.head[h];
            self.head[h] = p as u32;
            self.next_to_insert += 1;
        }
    }

    fn find_best_match(
        &mut self,
        input: &[u8],
        ip: usize,
        match_limit: usize,
    ) -> Option<(usize, usize)> {
        self.insert_up_to(input, ip);
        let mut cur = self.chain[ip & CHAIN_MASK];
        let mut best_len = MIN_MATCH - 1;
        let mut best_dist = 0usize;
        let mut attempts = 0usize;

        while cur != u32::MAX && attempts < self.max_attempts {
            let cand = cur as usize;
            if cand >= ip || ip - cand > MAX_DISTANCE {
                break;
            }
            if input[cand + best_len] == input[ip + best_len]
                && input[cand] == input[ip]
                && input[cand + 1] == input[ip + 1]
                && input[cand + 2] == input[ip + 2]
                && input[cand + 3] == input[ip + 3]
            {
                let mut mlen = MIN_MATCH;
                while ip + mlen < match_limit && input[cand + mlen] == input[ip + mlen] {
                    mlen += 1;
                }
                if mlen > best_len {
                    best_len = mlen;
                    best_dist = ip - cand;
                    if ip + best_len >= match_limit || best_len >= 256 {
                        break;
                    }
                }
            }
            let next = self.chain[cand & CHAIN_MASK];
            if next >= cur {
                break;
            }
            cur = next;
            attempts += 1;
        }

        if best_len >= MIN_MATCH {
            Some((best_dist, best_len))
        } else {
            None
        }
    }

    fn find_longest_match_unbounded(
        &mut self,
        input: &[u8],
        ip: usize,
        match_limit: usize,
    ) -> Option<(usize, usize)> {
        self.insert_up_to(input, ip);
        let mut cur = self.chain[ip & CHAIN_MASK];
        let mut best_len = MIN_MATCH - 1;
        let mut best_dist = 0usize;
        let mut attempts = 0usize;

        while cur != u32::MAX && attempts < self.max_attempts {
            let cand = cur as usize;
            if cand >= ip || ip - cand > MAX_DISTANCE {
                break;
            }
            if ip + best_len < match_limit
                && input[cand + best_len] == input[ip + best_len]
                && input[cand] == input[ip]
                && input[cand + 1] == input[ip + 1]
                && input[cand + 2] == input[ip + 2]
                && input[cand + 3] == input[ip + 3]
            {
                let mut mlen = MIN_MATCH;
                while ip + mlen < match_limit && input[cand + mlen] == input[ip + mlen] {
                    mlen += 1;
                }
                if mlen > best_len {
                    best_len = mlen;
                    best_dist = ip - cand;
                    if ip + best_len >= match_limit || best_len >= 4096 {
                        break;
                    }
                }
            }
            let next = self.chain[cand & CHAIN_MASK];
            if next >= cur {
                break;
            }
            cur = next;
            attempts += 1;
        }

        if best_len >= MIN_MATCH {
            Some((best_dist, best_len))
        } else {
            None
        }
    }
}

fn lz4_compress_hc(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(input.len() + (input.len() / 255) + 16);
    if input.len() < 13 {
        emit_last_literals(&mut out, input);
        return out;
    }

    let mut hc = HcState::new(HC_HASH_BITS, HC_MAX_ATTEMPTS);
    let mut anchor = 0usize;
    let mut ip = 0usize;
    let match_limit = input.len() - LAST_LITERALS;
    let mflimit = input.len() - 12;

    while ip < mflimit {
        let Some((mut dist, mut mlen)) = hc.find_best_match(input, ip, match_limit) else {
            ip += 1;
            continue;
        };

        while ip + 1 < mflimit {
            if let Some((next_dist, next_len)) = hc.find_best_match(input, ip + 1, match_limit) {
                if next_len > mlen + 1 {
                    ip += 1;
                    dist = next_dist;
                    mlen = next_len;
                    continue;
                }
            }
            break;
        }

        emit_sequence(&mut out, &input[anchor..ip], dist as u16, mlen);
        ip += mlen;
        anchor = ip;
    }

    if anchor < input.len() {
        emit_last_literals(&mut out, &input[anchor..]);
    }
    out
}

#[inline]
fn match_seq_cost(mlen: usize) -> u32 {
    let extra = mlen - MIN_MATCH;
    if extra < 15 {
        3
    } else {
        4 + ((extra - 15) / 255) as u32
    }
}

#[inline]
fn lit_step_cost(new_lit_len: u32) -> u32 {
    if new_lit_len >= 15 && (new_lit_len - 15) % 255 == 0 {
        2
    } else {
        1
    }
}

fn lz4_compress_max(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(input.len() + (input.len() / 255) + 16);
    if input.len() < 13 {
        emit_last_literals(&mut out, input);
        return out;
    }

    let mut hc = HcState::new(MAX_HASH_BITS, OPT_MAX_ATTEMPTS);
    let match_limit = input.len() - LAST_LITERALS;
    let mflimit = input.len() - 12;

    let mut price = vec![0u32; OPT_WINDOW + 1];
    let mut litlen = vec![0u32; OPT_WINDOW + 1];
    let mut off = vec![0u16; OPT_WINDOW + 1];
    let mut mlen_arr = vec![0u16; OPT_WINDOW + 1];
    let mut chosen: Vec<(usize, u16, usize)> = Vec::new();

    let mut anchor = 0usize;
    let mut cur = 0usize;

    while cur < mflimit {
        let Some((first_dist, first_len)) =
            hc.find_longest_match_unbounded(input, cur, match_limit)
        else {
            cur += 1;
            continue;
        };

        if first_len >= 128 {
            emit_sequence(&mut out, &input[anchor..cur], first_dist as u16, first_len);
            cur += first_len;
            anchor = cur;
            continue;
        }

        let win_start = cur;
        let win_end = (win_start + OPT_WINDOW).min(match_limit);
        let win_len = win_end - win_start;

        price[0] = 0;
        litlen[0] = (win_start - anchor) as u32;
        off[0] = 0;
        mlen_arr[0] = 0;
        for slot in &mut price[1..=win_len] {
            *slot = u32::MAX;
        }

        let mut last_pos = 0usize;
        let mut p = 0usize;
        while p < win_len {
            let base_price = price[p];
            if base_price == u32::MAX {
                p += 1;
                continue;
            }
            let cur_lit = if off[p] == 0 { litlen[p] } else { 0 };
            let next_lit = cur_lit + 1;
            let lit_price = base_price + lit_step_cost(next_lit);
            if lit_price < price[p + 1] {
                price[p + 1] = lit_price;
                litlen[p + 1] = next_lit;
                off[p + 1] = 0;
                mlen_arr[p + 1] = 0;
            }

            let abs_p = win_start + p;
            if abs_p < mflimit {
                let best = if p == 0 {
                    Some((first_dist, first_len))
                } else {
                    hc.find_longest_match_unbounded(input, abs_p, win_end)
                };
                if let Some((dist, best_len)) = best {
                    let capped = best_len.min(win_len - p);
                    if capped >= MIN_MATCH {
                        let dist16 = dist as u16;
                        let max_try = capped.min(256);
                        for l in MIN_MATCH..=max_try {
                            let cand_price = base_price + match_seq_cost(l);
                            if cand_price < price[p + l] {
                                price[p + l] = cand_price;
                                litlen[p + l] = 0;
                                off[p + l] = dist16;
                                mlen_arr[p + l] = l as u16;
                            }
                        }
                        if capped > max_try {
                            let cand_price = base_price + match_seq_cost(capped);
                            if cand_price < price[p + capped] {
                                price[p + capped] = cand_price;
                                litlen[p + capped] = 0;
                                off[p + capped] = dist16;
                                mlen_arr[p + capped] = capped as u16;
                            }
                        }
                        if p + capped > last_pos {
                            last_pos = p + capped;
                        }
                    }
                }
            }

            p += 1;
            if p >= last_pos && p >= 64 && off[p] > 0 {
                break;
            }
        }

        let trace_end = if last_pos > 0 { last_pos } else { p };
        chosen.clear();
        let mut back = trace_end;
        while back > 0 {
            if off[back] > 0 {
                let ml = usize::from(mlen_arr[back]);
                let start_p = back - ml;
                chosen.push((win_start + start_p, off[back], ml));
                back = start_p;
            } else {
                back -= 1;
            }
        }
        chosen.reverse();

        if chosen.is_empty() {
            cur = win_start + trace_end.max(1);
        } else {
            for &(m_pos, m_dist, m_len) in &chosen {
                emit_sequence(&mut out, &input[anchor..m_pos], m_dist, m_len);
                anchor = m_pos + m_len;
            }
            cur = anchor;
        }
    }

    if anchor < input.len() {
        emit_last_literals(&mut out, &input[anchor..]);
    }
    out
}

fn emit_last_literals(out: &mut Vec<u8>, lits: &[u8]) {
    let lit_len = lits.len();
    let lit_nibble = lit_len.min(15) as u8;
    out.push(lit_nibble << 4);
    if lit_len >= 15 {
        let mut rem = lit_len - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(lits);
}

pub fn lz4_decompress_block(src: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    if expected_len > MAX_DECOMPRESS_LEN {
        return Err(format!(
            "Requested LZ4 output size {expected_len} exceeds safety limit"
        ));
    }
    if expected_len == 0 {
        return if src.is_empty() {
            Ok(Vec::new())
        } else {
            Err("Unexpected trailing LZ4 bytes for zero-length block".to_string())
        };
    }

    let mut out = Vec::with_capacity(expected_len.min(1 << 20));
    let mut ip = 0usize;

    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                let b = *src.get(ip).ok_or("Truncated LZ4 literal length")?;
                ip += 1;
                lit_len = lit_len
                    .checked_add(usize::from(b))
                    .ok_or("LZ4 literal length overflow")?;
                if lit_len > expected_len.saturating_sub(out.len()) {
                    return Err("LZ4 literal run exceeds expected output size".to_string());
                }
                if b != 255 {
                    break;
                }
            }
        }

        if lit_len > expected_len.saturating_sub(out.len()) {
            return Err("LZ4 literal run exceeds expected output size".to_string());
        }
        let lit_end = ip
            .checked_add(lit_len)
            .ok_or("LZ4 literal slice overflow")?;
        if lit_end > src.len() {
            return Err("Truncated LZ4 literal slice".to_string());
        }
        out.extend_from_slice(&src[ip..lit_end]);
        ip = lit_end;

        if ip >= src.len() {
            break;
        }

        if ip + 2 > src.len() {
            return Err("Truncated LZ4 offset".to_string());
        }
        let offset = usize::from(u16::from_le_bytes([src[ip], src[ip + 1]]));
        ip += 2;
        if offset == 0 || offset > out.len() {
            return Err(format!(
                "Invalid LZ4 back-offset {offset} at out len {}",
                out.len()
            ));
        }

        let mut match_len = usize::from(token & 0x0F) + MIN_MATCH;
        if (token & 0x0F) == 15 {
            loop {
                let b = *src.get(ip).ok_or("Truncated LZ4 match length")?;
                ip += 1;
                match_len = match_len
                    .checked_add(usize::from(b))
                    .ok_or("LZ4 match length overflow")?;
                if match_len > expected_len.saturating_sub(out.len()) {
                    return Err("LZ4 match run exceeds expected output size".to_string());
                }
                if b != 255 {
                    break;
                }
            }
        }

        if match_len > expected_len.saturating_sub(out.len()) {
            return Err("LZ4 match run exceeds expected output size".to_string());
        }

        let start = out.len() - offset;
        for src_pos in start..start + match_len {
            let b = out[src_pos];
            out.push(b);
        }
    }

    if out.len() != expected_len {
        return Err(format!(
            "LZ4 output length mismatch: got {}, expected {}",
            out.len(),
            expected_len
        ));
    }
    Ok(out)
}
