pub fn bcj_x64_encode(buf: &mut [u8]) {
    if buf.len() < 5 {
        return;
    }
    let limit = buf.len() - 4;
    let mut i = 0usize;
    while i < limit {
        if (buf[i] & 0xFE) == 0xE8 {
            let rel = i32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            let abs = rel.wrapping_add((i + 5) as i32);
            buf[i + 1..i + 5].copy_from_slice(&abs.to_le_bytes());
            i += 5;
        } else {
            i += 1;
        }
    }
}

pub fn bcj_x64_decode(buf: &mut [u8]) {
    if buf.len() < 5 {
        return;
    }
    let limit = buf.len() - 4;
    let mut i = 0usize;
    while i < limit {
        if (buf[i] & 0xFE) == 0xE8 {
            let abs = i32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            let rel = abs.wrapping_sub((i + 5) as i32);
            buf[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
            i += 5;
        } else {
            i += 1;
        }
    }
}

pub fn bcj_x64_jcc_encode(buf: &mut [u8]) {
    if buf.len() < 5 {
        return;
    }
    let len = buf.len();
    let mut i = 0usize;
    while i + 5 <= len {
        if (buf[i] & 0xFE) == 0xE8 {
            let rel = i32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            let abs = rel.wrapping_add((i + 5) as i32);
            buf[i + 1..i + 5].copy_from_slice(&abs.to_le_bytes());
            i += 5;
        } else if buf[i] == 0x0F && i + 6 <= len && (buf[i + 1] & 0xF0) == 0x80 {
            let rel = i32::from_le_bytes([buf[i + 2], buf[i + 3], buf[i + 4], buf[i + 5]]);
            let abs = rel.wrapping_add((i + 6) as i32);
            buf[i + 2..i + 6].copy_from_slice(&abs.to_le_bytes());
            i += 6;
        } else {
            i += 1;
        }
    }
}

pub fn bcj_x64_jcc_decode(buf: &mut [u8]) {
    if buf.len() < 5 {
        return;
    }
    let len = buf.len();
    let mut i = 0usize;
    while i + 5 <= len {
        if (buf[i] & 0xFE) == 0xE8 {
            let abs = i32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            let rel = abs.wrapping_sub((i + 5) as i32);
            buf[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
            i += 5;
        } else if buf[i] == 0x0F && i + 6 <= len && (buf[i + 1] & 0xF0) == 0x80 {
            let abs = i32::from_le_bytes([buf[i + 2], buf[i + 3], buf[i + 4], buf[i + 5]]);
            let rel = abs.wrapping_sub((i + 6) as i32);
            buf[i + 2..i + 6].copy_from_slice(&rel.to_le_bytes());
            i += 6;
        } else {
            i += 1;
        }
    }
}

pub fn bcj_x64_rip_encode(buf: &mut [u8]) {
    if buf.len() < 5 {
        return;
    }
    let len = buf.len();
    let mut i = 0usize;
    while i + 5 <= len {
        if (buf[i] & 0xFE) == 0xE8 {
            let rel = i32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            let abs = rel.wrapping_add((i + 5) as i32);
            buf[i + 1..i + 5].copy_from_slice(&abs.to_le_bytes());
            i += 5;
        } else if i + 6 <= len
            && ((buf[i] == 0x0F && (buf[i + 1] & 0xF0) == 0x80)
                || (buf[i] == 0xFF && (buf[i + 1] == 0x15 || buf[i + 1] == 0x25)))
        {
            let rel = i32::from_le_bytes([buf[i + 2], buf[i + 3], buf[i + 4], buf[i + 5]]);
            let abs = rel.wrapping_add((i + 6) as i32);
            buf[i + 2..i + 6].copy_from_slice(&abs.to_le_bytes());
            i += 6;
        } else if (buf[i] & 0xFB) == 0x48
            && i + 7 <= len
            && (buf[i + 1] == 0x8B || buf[i + 1] == 0x8D)
            && (buf[i + 2] & 0xC7) == 0x05
        {
            let rel = i32::from_le_bytes([buf[i + 3], buf[i + 4], buf[i + 5], buf[i + 6]]);
            let abs = rel.wrapping_add((i + 7) as i32);
            buf[i + 3..i + 7].copy_from_slice(&abs.to_le_bytes());
            i += 7;
        } else {
            i += 1;
        }
    }
}

pub fn bcj_x64_rip_decode(buf: &mut [u8]) {
    if buf.len() < 5 {
        return;
    }
    let len = buf.len();
    let mut i = 0usize;
    while i + 5 <= len {
        if (buf[i] & 0xFE) == 0xE8 {
            let abs = i32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            let rel = abs.wrapping_sub((i + 5) as i32);
            buf[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
            i += 5;
        } else if i + 6 <= len
            && ((buf[i] == 0x0F && (buf[i + 1] & 0xF0) == 0x80)
                || (buf[i] == 0xFF && (buf[i + 1] == 0x15 || buf[i + 1] == 0x25)))
        {
            let abs = i32::from_le_bytes([buf[i + 2], buf[i + 3], buf[i + 4], buf[i + 5]]);
            let rel = abs.wrapping_sub((i + 6) as i32);
            buf[i + 2..i + 6].copy_from_slice(&rel.to_le_bytes());
            i += 6;
        } else if (buf[i] & 0xFB) == 0x48
            && i + 7 <= len
            && (buf[i + 1] == 0x8B || buf[i + 1] == 0x8D)
            && (buf[i + 2] & 0xC7) == 0x05
        {
            let abs = i32::from_le_bytes([buf[i + 3], buf[i + 4], buf[i + 5], buf[i + 6]]);
            let rel = abs.wrapping_sub((i + 7) as i32);
            buf[i + 3..i + 7].copy_from_slice(&rel.to_le_bytes());
            i += 7;
        } else {
            i += 1;
        }
    }
}

pub fn delta4_encode(buf: &mut [u8]) {
    let count = buf.len() / 4;
    if count < 2 {
        return;
    }
    for i in (1..count).rev() {
        let off = i * 4;
        let cur = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        let prev = u32::from_le_bytes([buf[off - 4], buf[off - 3], buf[off - 2], buf[off - 1]]);
        let diff = cur.wrapping_sub(prev);
        buf[off..off + 4].copy_from_slice(&diff.to_le_bytes());
    }
}

pub fn delta4_decode(buf: &mut [u8]) {
    let count = buf.len() / 4;
    if count < 2 {
        return;
    }
    let mut acc = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    for i in 1..count {
        let off = i * 4;
        let diff = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        acc = acc.wrapping_add(diff);
        buf[off..off + 4].copy_from_slice(&acc.to_le_bytes());
    }
}

pub fn delta8_encode(buf: &mut [u8]) {
    let count = buf.len() / 8;
    if count < 2 {
        return;
    }
    for i in (1..count).rev() {
        let off = i * 8;
        let cur = u64::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ]);
        let prev = u64::from_le_bytes([
            buf[off - 8],
            buf[off - 7],
            buf[off - 6],
            buf[off - 5],
            buf[off - 4],
            buf[off - 3],
            buf[off - 2],
            buf[off - 1],
        ]);
        let diff = cur.wrapping_sub(prev);
        buf[off..off + 8].copy_from_slice(&diff.to_le_bytes());
    }
}

pub fn delta8_decode(buf: &mut [u8]) {
    let count = buf.len() / 8;
    if count < 2 {
        return;
    }
    let mut acc = u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    for i in 1..count {
        let off = i * 8;
        let diff = u64::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ]);
        acc = acc.wrapping_add(diff);
        buf[off..off + 8].copy_from_slice(&acc.to_le_bytes());
    }
}
