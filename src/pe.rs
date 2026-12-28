pub const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D;
pub const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
pub const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_DLL: u16 = 0x2000;

pub const DIR_EXPORT: usize = 0;
pub const DIR_IMPORT: usize = 1;
pub const DIR_RESOURCE: usize = 2;
pub const DIR_EXCEPTION: usize = 3;
pub const DIR_SECURITY: usize = 4;
pub const DIR_BASERELOC: usize = 5;
pub const DIR_DEBUG: usize = 6;
pub const DIR_TLS: usize = 9;
pub const DIR_LOAD_CONFIG: usize = 10;
pub const DIR_BOUND_IMPORT: usize = 11;
pub const DIR_IAT: usize = 12;
pub const DIR_DELAY_IMPORT: usize = 13;
pub const DIR_COM_DESCRIPTOR: usize = 14;

pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

pub const PAGE_READONLY: u32 = 0x02;
pub const PAGE_READWRITE: u32 = 0x04;
pub const PAGE_EXECUTE: u32 = 0x10;
pub const PAGE_EXECUTE_READ: u32 = 0x20;
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;

#[derive(Debug, Clone, Copy, Default)]
pub struct DataDir {
    pub rva: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct SectionHeader {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
}

impl SectionHeader {
    pub fn to_win_protect(&self) -> u32 {
        let exec = (self.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        let write = (self.characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        let read = (self.characteristics & IMAGE_SCN_MEM_READ) != 0;
        match (exec, write, read) {
            (true, true, _) => PAGE_EXECUTE_READWRITE,
            (true, false, true) => PAGE_EXECUTE_READ,
            (true, false, false) => PAGE_EXECUTE,
            (false, true, _) => PAGE_READWRITE,
            (false, false, _) => PAGE_READONLY,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ParsedPe64 {
    pub e_lfanew: usize,
    pub coff_offset: usize,
    pub optional_offset: usize,
    pub size_of_optional_header: usize,
    pub data_dirs_offset: usize,
    pub section_table_offset: usize,
    pub machine: u16,
    pub characteristics: u16,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub checksum_offset: usize,
    pub data_dirs: [DataDir; 16],
    pub sections: Vec<SectionHeader>,
}

impl ParsedPe64 {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < 0x40 {
            return Err("File is smaller than DOS header".to_string());
        }
        if read_u16_le(data, 0)? != IMAGE_DOS_SIGNATURE {
            return Err("Missing MZ signature".to_string());
        }
        let e_lfanew = read_u32_le(data, 0x3C)? as usize;
        if e_lfanew < 0x40 || e_lfanew + 24 > data.len() {
            return Err("Invalid e_lfanew".to_string());
        }
        if read_u32_le(data, e_lfanew)? != IMAGE_NT_SIGNATURE {
            return Err("Missing PE\\0\\0 signature".to_string());
        }

        let coff_offset = e_lfanew + 4;
        let machine = read_u16_le(data, coff_offset)?;
        if machine != IMAGE_FILE_MACHINE_AMD64 {
            return Err(format!("Unsupported machine 0x{machine:04x} (only x86_64 PE32+ is supported)"));
        }
        let num_sections = read_u16_le(data, coff_offset + 2)?;
        let size_of_optional_header = read_u16_le(data, coff_offset + 16)? as usize;
        let characteristics = read_u16_le(data, coff_offset + 18)?;

        let optional_offset = coff_offset + 20;
        if size_of_optional_header < 112 || optional_offset + size_of_optional_header > data.len() {
            return Err("Truncated PE32+ optional header".to_string());
        }
        if read_u16_le(data, optional_offset)? != IMAGE_NT_OPTIONAL_HDR64_MAGIC {
            return Err("Not a PE32+ (64-bit) image".to_string());
        }

        let entry_point_rva = read_u32_le(data, optional_offset + 16)?;
        let image_base = read_u64_le(data, optional_offset + 24)?;
        let section_alignment = read_u32_le(data, optional_offset + 32)?.max(0x1000);
        let file_alignment = read_u32_le(data, optional_offset + 36)?.max(0x200);
        let size_of_image = read_u32_le(data, optional_offset + 56)?;
        let size_of_headers = read_u32_le(data, optional_offset + 60)?;
        let checksum_offset = optional_offset + 64;
        let checksum = read_u32_le(data, checksum_offset)?;
        let subsystem = read_u16_le(data, optional_offset + 68)?;
        let dll_characteristics = read_u16_le(data, optional_offset + 70)?;
        let num_rva_and_sizes = read_u32_le(data, optional_offset + 108)?.min(16);
        let data_dirs_offset = optional_offset + 112;

        let mut data_dirs = [DataDir::default(); 16];
        for (i, d) in data_dirs.iter_mut().enumerate().take(num_rva_and_sizes as usize) {
            let off = data_dirs_offset + i * 8;
            if off + 8 <= optional_offset + size_of_optional_header {
                d.rva = read_u32_le(data, off)?;
                d.size = read_u32_le(data, off + 4)?;
            }
        }

        let section_table_offset = optional_offset + size_of_optional_header;
        if section_table_offset + usize::from(num_sections) * 40 > data.len() {
            return Err("Section table extends past EOF".to_string());
        }

        let mut sections = Vec::with_capacity(usize::from(num_sections));
        for i in 0..usize::from(num_sections) {
            let off = section_table_offset + i * 40;
            let raw_name = &data[off..off + 8];
            let nul = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&raw_name[..nul]).into_owned();
            sections.push(SectionHeader {
                name,
                virtual_size: read_u32_le(data, off + 8)?,
                virtual_address: read_u32_le(data, off + 12)?,
                raw_size: read_u32_le(data, off + 16)?,
                raw_offset: read_u32_le(data, off + 20)?,
                characteristics: read_u32_le(data, off + 36)?,
            });
        }

        Ok(Self {
            e_lfanew,
            coff_offset,
            optional_offset,
            size_of_optional_header,
            data_dirs_offset,
            section_table_offset,
            machine,
            characteristics,
            subsystem,
            dll_characteristics,
            entry_point_rva,
            image_base,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            checksum,
            checksum_offset,
            data_dirs,
            sections,
        })
    }

    pub fn rva_to_offset(&self, rva: u32, buf_len: usize) -> Option<usize> {
        if rva < self.size_of_headers {
            let idx = rva as usize;
            return (idx < buf_len).then_some(idx);
        }
        for sec in &self.sections {
            let span = sec.virtual_size.max(sec.raw_size);
            if rva >= sec.virtual_address && rva < sec.virtual_address.saturating_add(span) {
                let delta = rva - sec.virtual_address;
                if delta < sec.raw_size {
                    let off = sec.raw_offset.saturating_add(delta) as usize;
                    if off < buf_len {
                        return Some(off);
                    }
                }
            }
        }
        None
    }
}

pub fn compute_pe_checksum(data: &[u8], checksum_field_offset: usize) -> u32 {
    let mut sum: u64 = 0;
    let mut idx = 0usize;
    while idx < data.len() {
        if idx == checksum_field_offset || idx == checksum_field_offset + 2 {
            idx += 2;
            continue;
        }
        let lo = u64::from(data[idx]);
        let hi = if idx + 1 < data.len() {
            u64::from(data[idx + 1])
        } else {
            0
        };
        sum += lo | (hi << 8);
        sum = (sum & 0xFFFF) + (sum >> 16);
        idx += 2;
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    ((sum as u32) & 0xFFFF).wrapping_add(data.len() as u32)
}

pub fn align_up_u32(val: u32, align: u32) -> u32 {
    if align <= 1 {
        return val;
    }
    let rem = val % align;
    if rem == 0 {
        val
    } else {
        val.saturating_add(align - rem)
    }
}

pub fn align_up_usize(val: usize, align: usize) -> usize {
    if align <= 1 {
        return val;
    }
    let rem = val % align;
    if rem == 0 {
        val
    } else {
        val.saturating_add(align - rem)
    }
}

pub fn read_u16_le(data: &[u8], off: usize) -> Result<u16, String> {
    let s = data.get(off..off + 2).ok_or("Unexpected EOF reading u16")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

pub fn read_u32_le(data: &[u8], off: usize) -> Result<u32, String> {
    let s = data.get(off..off + 4).ok_or("Unexpected EOF reading u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn read_u64_le(data: &[u8], off: usize) -> Result<u64, String> {
    let s = data.get(off..off + 8).ok_or("Unexpected EOF reading u64")?;
    Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

pub fn write_u16_le(data: &mut [u8], off: usize, v: u16) {
    data[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

pub fn write_u32_le(data: &mut [u8], off: usize, v: u32) {
    data[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn write_u64_le(data: &mut [u8], off: usize, v: u64) {
    data[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
