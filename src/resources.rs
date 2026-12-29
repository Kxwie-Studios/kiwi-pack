use crate::pe::{
    align_up_usize, read_u16_le, read_u32_le, write_u16_le, write_u32_le, ParsedPe64, DIR_RESOURCE,
};

const RT_ICON: u32 = 3;
const RT_GROUP_ICON: u32 = 14;
const RT_VERSION: u32 = 16;
const RT_MANIFEST: u32 = 24;
const MAX_RSRC_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
enum ResKey {
    Name(Vec<u16>),
    Id(u32),
}

#[derive(Debug, Clone)]
struct ResDataLeaf {
    bytes: Vec<u8>,
    code_page: u32,
}

#[derive(Debug, Clone)]
enum ResNode {
    Dir(Vec<(ResKey, ResNode)>),
    Data(ResDataLeaf),
}

fn is_preserved_type(key: &ResKey) -> bool {
    matches!(
        key,
        ResKey::Id(RT_ICON | RT_GROUP_ICON | RT_VERSION | RT_MANIFEST)
    )
}

fn parse_dir(
    pe: &ParsedPe64,
    input: &[u8],
    rsrc_base: usize,
    rsrc_len: usize,
    rel_off: usize,
    depth: u8,
    total_bytes: &mut usize,
) -> Option<ResNode> {
    if depth > 4 || rel_off + 16 > rsrc_len {
        return None;
    }
    let dir_off = rsrc_base.checked_add(rel_off)?;
    if dir_off + 16 > input.len() {
        return None;
    }

    let num_named = usize::from(read_u16_le(input, dir_off + 12).ok()?);
    let num_id = usize::from(read_u16_le(input, dir_off + 14).ok()?);
    let total = num_named.checked_add(num_id)?;
    if total == 0 || total > 1024 || rel_off + 16 + total * 8 > rsrc_len {
        return None;
    }

    let mut entries = Vec::with_capacity(total);
    for i in 0..total {
        let e_off = dir_off + 16 + i * 8;
        if e_off + 8 > input.len() {
            return None;
        }
        let name_or_id = read_u32_le(input, e_off).ok()?;
        let data_or_sub = read_u32_le(input, e_off + 4).ok()?;

        let key = if (name_or_id & 0x8000_0000) != 0 {
            let str_rel = (name_or_id & 0x7FFF_FFFF) as usize;
            let str_off = rsrc_base.checked_add(str_rel)?;
            if str_rel + 2 > rsrc_len || str_off + 2 > input.len() {
                continue;
            }
            let ch_len = usize::from(read_u16_le(input, str_off).ok()?);
            if ch_len == 0 || ch_len > 256 || str_off + 2 + ch_len * 2 > input.len() {
                continue;
            }
            let mut chars = Vec::with_capacity(ch_len);
            for k in 0..ch_len {
                chars.push(read_u16_le(input, str_off + 2 + k * 2).ok()?);
            }
            ResKey::Name(chars)
        } else {
            ResKey::Id(name_or_id)
        };

        if depth == 0 && !is_preserved_type(&key) {
            continue;
        }

        if (data_or_sub & 0x8000_0000) != 0 {
            let sub_rel = (data_or_sub & 0x7FFF_FFFF) as usize;
            if let Some(child) = parse_dir(
                pe,
                input,
                rsrc_base,
                rsrc_len,
                sub_rel,
                depth + 1,
                total_bytes,
            ) {
                if let ResNode::Dir(ref v) = child {
                    if !v.is_empty() {
                        entries.push((key, child));
                    }
                }
            }
        } else {
            let de_rel = data_or_sub as usize;
            let de_off = rsrc_base.checked_add(de_rel)?;
            if de_rel + 16 > rsrc_len || de_off + 16 > input.len() {
                continue;
            }
            let data_rva = read_u32_le(input, de_off).ok()?;
            let data_size = read_u32_le(input, de_off + 4).ok()? as usize;
            let code_page = read_u32_le(input, de_off + 8).ok()?;
            if data_size == 0 || *total_bytes + data_size > MAX_RSRC_BYTES {
                continue;
            }
            let data_off = match pe.rva_to_offset(data_rva, input.len()) {
                Some(o) => o,
                None => continue,
            };
            let data_end = match data_off.checked_add(data_size) {
                Some(e) if e <= input.len() => e,
                _ => continue,
            };
            *total_bytes += data_size;
            entries.push((
                key,
                ResNode::Data(ResDataLeaf {
                    bytes: input[data_off..data_end].to_vec(),
                    code_page,
                }),
            ));
        }
    }

    Some(ResNode::Dir(entries))
}

struct RsrcBuilder {
    dirs_buf: Vec<u8>,
    data_entries_buf: Vec<u8>,
    strings_buf: Vec<u8>,
    payload_buf: Vec<u8>,
    data_entry_patches: Vec<(usize, usize)>,
    dir_entry_data_patches: Vec<(usize, usize)>,
    dir_entry_name_patches: Vec<(usize, usize)>,
}

impl RsrcBuilder {
    fn new() -> Self {
        Self {
            dirs_buf: Vec::new(),
            data_entries_buf: Vec::new(),
            strings_buf: Vec::new(),
            payload_buf: Vec::new(),
            data_entry_patches: Vec::new(),
            dir_entry_data_patches: Vec::new(),
            dir_entry_name_patches: Vec::new(),
        }
    }

    fn emit_node(&mut self, node: &ResNode) -> usize {
        match node {
            ResNode::Dir(entries) => {
                let mut named: Vec<(&[u16], &ResNode)> = Vec::new();
                let mut ids: Vec<(u32, &ResNode)> = Vec::new();
                for (k, child) in entries {
                    match k {
                        ResKey::Name(w) => named.push((w.as_slice(), child)),
                        ResKey::Id(id) => ids.push((*id, child)),
                    }
                }
                named.sort_by(|a, b| a.0.cmp(b.0));
                ids.sort_by_key(|a| a.0);

                let dir_off = self.dirs_buf.len();
                let total = named.len() + ids.len();
                self.dirs_buf.resize(dir_off + 16 + total * 8, 0);
                write_u16_le(&mut self.dirs_buf, dir_off + 12, named.len() as u16);
                write_u16_le(&mut self.dirs_buf, dir_off + 14, ids.len() as u16);

                let mut slot = 0usize;
                for (wstr, child) in named {
                    let e_off = dir_off + 16 + slot * 8;
                    slot += 1;
                    let str_off = align_up_usize(self.strings_buf.len(), 2);
                    self.strings_buf.resize(str_off, 0);
                    self.strings_buf
                        .extend_from_slice(&(wstr.len() as u16).to_le_bytes());
                    for &ch in wstr {
                        self.strings_buf.extend_from_slice(&ch.to_le_bytes());
                    }
                    self.dir_entry_name_patches.push((e_off, str_off));
                    self.emit_child_link(e_off + 4, child);
                }

                for (id, child) in ids {
                    let e_off = dir_off + 16 + slot * 8;
                    slot += 1;
                    write_u32_le(&mut self.dirs_buf, e_off, id);
                    self.emit_child_link(e_off + 4, child);
                }

                dir_off
            }
            ResNode::Data(_) => 0,
        }
    }

    fn emit_child_link(&mut self, link_off: usize, child: &ResNode) {
        match child {
            ResNode::Dir(_) => {
                let child_off = self.emit_node(child);
                write_u32_le(
                    &mut self.dirs_buf,
                    link_off,
                    (child_off as u32) | 0x8000_0000,
                );
            }
            ResNode::Data(leaf) => {
                let de_off = self.data_entries_buf.len();
                self.data_entries_buf.resize(de_off + 16, 0);
                let pay_off = align_up_usize(self.payload_buf.len(), 4);
                self.payload_buf.resize(pay_off, 0);
                self.payload_buf.extend_from_slice(&leaf.bytes);

                write_u32_le(
                    &mut self.data_entries_buf,
                    de_off + 4,
                    leaf.bytes.len() as u32,
                );
                write_u32_le(&mut self.data_entries_buf, de_off + 8, leaf.code_page);
                self.data_entry_patches.push((de_off, pay_off));
                self.dir_entry_data_patches.push((link_off, de_off));
            }
        }
    }

    fn finish(mut self, rsrc_section_va: u32) -> Vec<u8> {
        let de_base = align_up_usize(self.dirs_buf.len(), 4);
        self.dirs_buf.resize(de_base, 0);
        let str_base = align_up_usize(de_base + self.data_entries_buf.len(), 2);
        let pay_base = align_up_usize(str_base + self.strings_buf.len(), 4);

        for (e_off, str_off) in self.dir_entry_name_patches {
            write_u32_le(
                &mut self.dirs_buf,
                e_off,
                ((str_base + str_off) as u32) | 0x8000_0000,
            );
        }
        for (link_off, de_off) in self.dir_entry_data_patches {
            write_u32_le(&mut self.dirs_buf, link_off, (de_base + de_off) as u32);
        }
        for (de_off, pay_off) in self.data_entry_patches {
            let rva = rsrc_section_va.saturating_add((pay_base + pay_off) as u32);
            write_u32_le(&mut self.data_entries_buf, de_off, rva);
        }

        let mut out = Vec::with_capacity(pay_base + self.payload_buf.len());
        out.extend_from_slice(&self.dirs_buf);
        out.extend_from_slice(&self.data_entries_buf);
        out.resize(str_base, 0);
        out.extend_from_slice(&self.strings_buf);
        out.resize(pay_base, 0);
        out.extend_from_slice(&self.payload_buf);
        out
    }
}

pub fn build_preserved_rsrc_section(
    pe: &ParsedPe64,
    input: &[u8],
    rsrc_section_va: u32,
) -> Option<Vec<u8>> {
    let dir = pe.data_dirs[DIR_RESOURCE];
    if dir.rva == 0 || dir.size < 16 {
        return None;
    }
    let rsrc_off = pe.rva_to_offset(dir.rva, input.len())?;
    let rsrc_len = (dir.size as usize).min(input.len().saturating_sub(rsrc_off));
    if rsrc_len < 16 {
        return None;
    }

    let mut total_bytes = 0usize;
    let root = parse_dir(pe, input, rsrc_off, rsrc_len, 0, 0, &mut total_bytes)?;
    match &root {
        ResNode::Dir(entries) if !entries.is_empty() => {}
        _ => return None,
    }

    let mut builder = RsrcBuilder::new();
    builder.emit_node(&root);
    Some(builder.finish(rsrc_section_va))
}
