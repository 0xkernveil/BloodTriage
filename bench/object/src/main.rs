//! Small native reference over the pinned x86-64 ELF, PE32+ and 64-bit Mach-O corpus.
use object::read::elf::{Dyn, SectionHeader};
use object::read::macho::{FatArch, MachOFatFile32, Section};
use object::read::pe::Import;
use object::{File, FileKind, LittleEndian as LE, Object, ObjectSection, ObjectSymbol};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{BufWriter, Write};
use std::{fs, path::PathBuf, str};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Default, Serialize)]
struct Image {
    libraries: Vec<String>,
    imports: Vec<String>,
    sections: Vec<(String, u64, u64, f64)>,
}

#[derive(Serialize)]
struct Report {
    sha256: String,
    size: usize,
    images: Vec<Image>,
}

fn entropy(data: &[u8]) -> f64 {
    let mut hist = [0usize; 256];
    for &byte in data {
        hist[byte as usize] += 1;
    }
    let mut h = 0.0;
    for n in hist {
        if n == 0 {
            continue;
        }
        let p = n as f64 / data.len() as f64;
        h -= p * p.log2();
    }
    (h * 1000.0).round() / 1000.0
}

impl Image {
    fn section(&mut self, data: &[u8], name: String, off: u64, size: u64) -> Result<()> {
        let h = if size == 0 {
            0.0
        } else {
            let end = off.checked_add(size).ok_or("offset overflow")?;
            entropy(
                data.get(off as usize..end as usize)
                    .ok_or("bad section range")?,
            )
        };
        self.sections.push((name, off, size, h));
        Ok(())
    }
}

fn parse(data: &[u8]) -> Result<Image> {
    let mut img = Image::default();
    match File::parse(data)? {
        File::Elf64(f) => {
            let e = f.endian();
            let table = f.elf_section_table();
            if let Some((entries, link)) = table.dynamic(e, data)? {
                let names = table.strings(e, data, link)?;
                for d in entries {
                    if d.tag(e) == object::elf::DT_NEEDED as i64 {
                        img.libraries
                            .push(str::from_utf8(d.string(e, names)?)?.to_owned());
                    }
                }
            }
            for s in f.dynamic_symbols() {
                if s.is_undefined() && !s.is_local() && !s.name()?.is_empty() {
                    img.imports.push(s.name()?.to_owned());
                }
            }
            for s in f.sections() {
                let off = s.elf_section_header().sh_offset(e);
                img.section(
                    data,
                    s.name()?.to_owned(),
                    off,
                    s.file_range().map_or(0, |v| v.1),
                )?;
            }
        }
        File::Pe64(f) => {
            if let Some(table) = f.import_table()? {
                let mut descs = table.descriptors()?;
                while let Some(d) = descs.next()? {
                    let dll = str::from_utf8(table.name(d.name.get(LE))?)?;
                    img.libraries.push(dll.to_owned());
                    let at = d.original_first_thunk.get(LE);
                    let mut thunks =
                        table.thunks(if at == 0 { d.first_thunk.get(LE) } else { at })?;
                    type Pe = object::pe::ImageNtHeaders64;
                    while let Some(t) = thunks.next::<Pe>()? {
                        let name = match table.import::<Pe>(t)? {
                            Import::Ordinal(n) => format!("{dll}!#{n}"),
                            Import::Name(_, bytes) => format!("{dll}!{}", str::from_utf8(bytes)?),
                        };
                        img.imports.push(name);
                    }
                }
            }
            for s in f.sections() {
                let hdr = s.pe_section();
                img.section(
                    data,
                    s.name()?.to_owned(),
                    hdr.pointer_to_raw_data.get(LE) as u64,
                    hdr.size_of_raw_data.get(LE) as u64,
                )?;
            }
        }
        File::MachO64(f) => {
            let e = f.endian();
            let mut cmds = f.macho_load_commands()?;
            while let Some(c) = cmds.next()? {
                if let Some(lib) = c.dylib()? {
                    img.libraries
                        .push(str::from_utf8(c.string(e, lib.dylib.name)?)?.to_owned());
                }
            }
            for s in f.symbols() {
                if s.is_undefined() && !s.is_local() && !s.name()?.is_empty() {
                    img.imports.push(s.name()?.to_owned());
                }
            }
            for s in f.sections() {
                let name = format!("{},{}", s.segment_name()?.unwrap_or(""), s.name()?);
                img.section(
                    data,
                    name,
                    s.macho_section().offset(e) as u64,
                    s.file_range().map_or(0, |v| v.1),
                )?;
            }
        }
        _ => return Err("unexpected benchmark format".into()),
    }
    for values in [&mut img.libraries, &mut img.imports] {
        values.sort_unstable();
        values.dedup();
    }
    Ok(img)
}

fn inspect(data: &[u8]) -> Result<Report> {
    let mut images = Vec::new();
    if FileKind::parse(data)? == FileKind::MachOFat32 {
        for arch in MachOFatFile32::parse(data)?.arches() {
            images.push(parse(arch.data(data)?)?);
        }
    } else {
        images.push(parse(data)?);
    }
    Ok(Report {
        sha256: hex::encode(Sha256::digest(data)),
        size: data.len(),
        images,
    })
}

fn main() -> Result<()> {
    let mut out = BufWriter::new(std::io::stdout().lock());
    for name in std::env::args_os().skip(1) {
        let path = PathBuf::from(name);
        let mut files = if path.is_dir() {
            fs::read_dir(path)?
                .map(|e| e.map(|v| v.path()))
                .collect::<std::io::Result<Vec<_>>>()?
        } else {
            vec![path]
        };
        files.sort();
        for f in files {
            let report = inspect(&fs::read(&f)?)?;
            serde_json::to_writer(&mut out, &report)?;
            out.write_all(b"\n")?;
        }
    }
    out.flush()?;
    Ok(())
}
