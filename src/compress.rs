const HASH_BITS: usize = 13;
const HASH_SIZE: usize = 1 << HASH_BITS;
const MIN_MATCH: usize = 4;
const MAX_DISTANCE: usize = 65535;
const LAST_LITERALS: usize = 5;

pub const LCG_MULT: u64 = 6_364_136_223_846_793_005;
pub const LCG_ADD: u64 = 1_442_695_040_888_963_407;
pub const SEC_KEY_MIX: u64 = 0x9E37_79B9_7F4A_7C15;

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

fn hash4(data: &[u8], pos: usize) -> usize {
    let v = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
    ((v.wrapping_mul(2_654_435_761)) >> (32 - HASH_BITS)) as usize
}

pub fn lz4_compress_block(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(input.len() + (input.len() / 255) + 16);
    if input.len() < 13 {
        emit_last_literals(&mut out, input);
        return out;
    }

    let mut table = vec![0usize; HASH_SIZE];
    let mut anchor = 0usize;
    let mut ip = 0usize;
    let match_limit = input.len() - LAST_LITERALS;
    let mflimit = input.len() - 12;

    while ip < mflimit {
        let h = hash4(input, ip);
        let candidate = table[h];
        table[h] = ip;

        let valid_match = candidate < ip
            && ip - candidate <= MAX_DISTANCE
            && input[candidate] == input[ip]
            && input[candidate + 1] == input[ip + 1]
            && input[candidate + 2] == input[ip + 2]
            && input[candidate + 3] == input[ip + 3];

        if !valid_match {
            ip += 1;
            continue;
        }

        let offset = (ip - candidate) as u16;
        let mut match_len = MIN_MATCH;
        while ip + match_len < match_limit
            && input[candidate + match_len] == input[ip + match_len]
        {
            match_len += 1;
        }

        let lit_len = ip - anchor;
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

        out.extend_from_slice(&input[anchor..ip]);
        out.extend_from_slice(&offset.to_le_bytes());

        if m_extra >= 15 {
            let mut rem = m_extra - 15;
            while rem >= 255 {
                out.push(255);
                rem -= 255;
            }
            out.push(rem as u8);
        }

        ip += match_len;
        anchor = ip;
        if ip < mflimit {
            let prev_h = hash4(input, ip - 2);
            table[prev_h] = ip - 2;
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
    let mut out = Vec::with_capacity(expected_len);
    let mut ip = 0usize;

    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                let b = *src.get(ip).ok_or("Truncated LZ4 literal length")?;
                ip += 1;
                lit_len += usize::from(b);
                if b != 255 {
                    break;
                }
            }
        }

        if ip + lit_len > src.len() {
            return Err("Truncated LZ4 literal slice".to_string());
        }
        out.extend_from_slice(&src[ip..ip + lit_len]);
        ip += lit_len;

        if ip >= src.len() {
            break;
        }

        if ip + 2 > src.len() {
            return Err("Truncated LZ4 offset".to_string());
        }
        let offset = usize::from(u16::from_le_bytes([src[ip], src[ip + 1]]));
        ip += 2;
        if offset == 0 || offset > out.len() {
            return Err(format!("Invalid LZ4 back-offset {offset} at out len {}", out.len()));
        }

        let mut match_len = usize::from(token & 0x0F) + MIN_MATCH;
        if (token & 0x0F) == 15 {
            loop {
                let b = *src.get(ip).ok_or("Truncated LZ4 match length")?;
                ip += 1;
                match_len += usize::from(b);
                if b != 255 {
                    break;
                }
            }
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
