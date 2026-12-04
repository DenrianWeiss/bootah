// Append data to a plain ISO9660 volume. Keep the original system files and identifiers.
use std::{
    collections::BTreeMap,
    io::{self, Read, Seek, SeekFrom, Write},
};
const BLOCK: usize = 2048;
const PVD: usize = 16 * BLOCK;
const ROOT: usize = PVD + 156;
fn bad() -> io::Error {
    io::Error::other("Unsupported XP PE ISO directory layout")
}
fn le(bytes: &[u8]) -> usize {
    u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize
}
fn dual(n: usize) -> [u8; 8] {
    let n = n as u32;
    let mut b = [0; 8];
    b[..4].copy_from_slice(&n.to_le_bytes());
    b[4..].copy_from_slice(&n.to_be_bytes());
    b
}
fn plain(b: &[u8]) -> io::Result<()> {
    if b.get(PVD..PVD + 6) != Some(b"\x01CD001")
        || b.get(PVD + 128..PVD + 130) != Some(&[0, 8])
        || b.get(ROOT) != Some(&34)
        || b.get(ROOT + 32) != Some(&1)
        || b.len() % BLOCK != 0
    {
        return Err(bad());
    }
    for descriptor in b[PVD + BLOCK..].chunks_exact(BLOCK).take(32) {
        match descriptor[0] {
            255 if &descriptor[1..6] == b"CD001" => return Ok(()),
            0 if &descriptor[1..6] == b"CD001" => (),
            _ => return Err(bad()),
        }
    }
    Err(bad())
}
fn rows(b: &[u8], r: &[u8]) -> io::Result<Vec<usize>> {
    if r[1] != 0 || r[26] != 0 || r[27] != 0 || r[25] & 0x80 != 0 {
        return Err(bad());
    }
    let start = le(&r[2..]).checked_mul(BLOCK).ok_or_else(bad)?;
    let size = le(&r[10..]);
    if size > 16 * 1024 * 1024 {
        return Err(bad());
    }
    let data = b
        .get(start..start.checked_add(size).ok_or_else(bad)?)
        .ok_or_else(bad)?;
    let mut offsets = Vec::new();
    let mut p = 0;
    while p < data.len() {
        let n = data[p] as usize;
        if n == 0 {
            p = (p / BLOCK + 1) * BLOCK;
            continue;
        }
        let row = data.get(p..p + n).ok_or_else(bad)?;
        if n < 34 || 33 + usize::from(row[32]) > n || p % BLOCK + n > BLOCK {
            return Err(bad());
        }
        offsets.push(start + p);
        p += n;
    }
    Ok(offsets)
}
fn record(b: &[u8], off: usize) -> &[u8] {
    &b[off..off + b[off] as usize]
}
fn name(r: &[u8]) -> &[u8] {
    &r[33..33 + r[32] as usize]
}
fn component(r: &[u8]) -> &[u8] {
    name(r).split(|c| *c == b';').next().unwrap_or_default()
}
fn point(r: &mut [u8], lba: usize, size: usize) {
    r[2..10].copy_from_slice(&dual(lba));
    r[10..18].copy_from_slice(&dual(size));
}
fn append(b: &mut Vec<u8>, data: &[u8]) -> io::Result<usize> {
    let start = b.len();
    let end = start
        .checked_add(data.len())
        .ok_or_else(bad)?
        .next_multiple_of(BLOCK);
    if end > 512 * 1024 * 1024 {
        return Err(io::Error::other("XP PE derived volume exceeds size limit"));
    }
    b.extend_from_slice(data);
    b.resize(end, 0);
    Ok(start / BLOCK)
}
fn new_record(id: &[u8], dir: bool) -> io::Result<Vec<u8>> {
    let n = (33 + id.len()).next_multiple_of(2);
    if n > 254 {
        return Err(bad());
    }
    let mut r = vec![0; n];
    r[0] = n as u8;
    r[18..25].copy_from_slice(&[100, 1, 1, 0, 0, 0, 0]);
    r[25] = if dir { 2 } else { 0 };
    r[28] = 1;
    r[31] = 1;
    r[32] = id.len() as u8;
    r[33..33 + id.len()].copy_from_slice(id);
    Ok(r)
}
fn pack(records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in records {
        if out.len() % BLOCK + r.len() > BLOCK {
            out.resize(out.len().next_multiple_of(BLOCK), 0)
        }
        out.extend_from_slice(r)
    }
    out.resize(out.len().next_multiple_of(BLOCK), 0);
    out
}
fn child(parent: &str, id: &str) -> String {
    if parent.is_empty() {
        id.to_string()
    } else {
        format!("{parent}/{id}")
    }
}
fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}
type Tree = BTreeMap<String, Vec<Vec<u8>>>;
fn directories(b: &[u8], r: &[u8], path: &str, tree: &mut Tree) -> io::Result<()> {
    if path.split('/').count() > 32 || tree.len() > 16_384 {
        return Err(bad());
    }
    let mut records = Vec::new();
    for off in rows(b, r)? {
        let row = record(b, off);
        if row[25] & 2 != 0 && !matches!(name(row), [0] | [1]) {
            let dir = std::str::from_utf8(name(row)).map_err(|_| bad())?;
            directories(b, row, &child(path, dir), tree)?;
        }
        records.push(row.to_vec());
    }
    if records.len() < 2 || name(&records[0]) != [0] || name(&records[1]) != [1] {
        return Err(bad());
    }
    tree.insert(path.to_string(), records);
    Ok(())
}
pub(super) fn graft(b: &mut Vec<u8>, files: BTreeMap<String, Vec<u8>>) -> io::Result<()> {
    plain(b)?;
    let mut tree = Tree::new();
    directories(b, record(b, ROOT), "", &mut tree)?;
    for (path, bytes) in files {
        let mut parent = String::new();
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            if !part.is_ascii() || !crate::media_source::valid(part) {
                return Err(bad());
            }
            let dir = parts.peek().is_some();
            let records = tree.get_mut(&parent).ok_or_else(bad)?;
            if let Some(existing) = records
                .iter()
                .find(|r| component(r).eq_ignore_ascii_case(part.as_bytes()))
            {
                if !dir || existing[25] & 2 == 0 {
                    return Err(bad());
                }
                parent = child(
                    &parent,
                    std::str::from_utf8(name(existing)).map_err(|_| bad())?,
                );
                continue;
            }
            let mut row = new_record(part.as_bytes(), dir)?;
            if !dir {
                point(&mut row, append(b, &bytes)?, bytes.len())
            }
            records.push(row);
            parent = child(&parent, part);
            if dir {
                tree.insert(
                    parent.clone(),
                    vec![new_record(&[0], true)?, new_record(&[1], true)?],
                );
            }
        }
    }
    let mut places = BTreeMap::new();
    for (path, records) in &mut tree {
        records[2..].sort_by(|a, b| name(a).cmp(name(b)));
        let data = pack(records);
        places.insert(path.clone(), (append(b, &data)?, data.len()));
    }
    for (path, records) in &mut tree {
        for r in records.iter_mut().filter(|r| r[25] & 2 != 0) {
            let dest = match name(r) {
                [0] => path.clone(),
                [1] => split(path).0.into(),
                id => child(path, std::str::from_utf8(id).map_err(|_| bad())?),
            };
            let &(off, len) = places.get(&dest).ok_or_else(bad)?;
            point(r, off, len)
        }
        let (off, len) = places[path];
        b[off * BLOCK..off * BLOCK + len].copy_from_slice(&pack(records))
    }
    let (off, len) = places[""];
    point(&mut b[ROOT..ROOT + 34], off, len);
    let mut order: Vec<_> = places.keys().collect();
    order.sort_by_key(|k| (k.split('/').count() + usize::from(!k.is_empty()), *k));
    if order.len() > u16::MAX as usize {
        return Err(bad());
    }
    let ids: BTreeMap<_, _> = order
        .iter()
        .enumerate()
        .map(|(i, k)| (k.as_str(), (i + 1) as u16))
        .collect();
    for (big, field) in [(false, 140), (true, 148)] {
        let mut table = Vec::new();
        for k in &order {
            let (parent, id) = split(k);
            let id = if k.is_empty() {
                &[0][..]
            } else {
                id.as_bytes()
            };
            table.extend([id.len() as u8, 0]);
            let lba = places[*k].0 as u32;
            let p = ids[parent];
            table.extend(if big {
                lba.to_be_bytes()
            } else {
                lba.to_le_bytes()
            });
            table.extend(if big {
                p.to_be_bytes()
            } else {
                p.to_le_bytes()
            });
            table.extend(id);
            if id.len() % 2 == 1 {
                table.push(0)
            }
        }
        let lba = append(b, &table)? as u32;
        b[PVD + 132..PVD + 140].copy_from_slice(&dual(table.len()));
        b[PVD + field..PVD + field + 4].copy_from_slice(&if big {
            lba.to_be_bytes()
        } else {
            lba.to_le_bytes()
        });
        b[PVD + field + 4..PVD + field + 8].fill(0);
    }
    let sectors = b.len() / BLOCK;
    b[PVD + 80..PVD + 88].copy_from_slice(&dual(sectors));
    Ok(())
}
pub(super) fn replace(path: &str, data: &[u8], out: std::fs::File) -> io::Result<()> {
    replace_records(path, data, data.len() as u64, out, false)
}

fn file_location(
    path: &str,
    out: &mut std::fs::File,
    length: u64,
    descriptor: &[u8],
    descriptor_offset: u64,
    joliet: bool,
) -> io::Result<(u64, usize, usize)> {
    if descriptor[156] != 34 || descriptor[128..132] != [0, 8, 8, 0] {
        return Err(bad());
    }
    let mut row = record(descriptor, 156).to_vec();
    let mut offset = descriptor_offset + 156;
    for part in path.split('/') {
        if row[25] & 2 == 0 {
            return Err(bad());
        }
        let start = le(&row[2..]) as u64 * BLOCK as u64;
        let size = le(&row[10..]);
        if size > 16 * 1024 * 1024 || start + size as u64 > length {
            return Err(bad());
        }
        let mut bytes = vec![0; size];
        out.seek(SeekFrom::Start(start))?;
        out.read_exact(&mut bytes)?;
        point(&mut row, 0, size);
        let pos = rows(&bytes, &row)?
            .into_iter()
            .find(|p| {
                let id = name(record(&bytes, *p));
                if joliet {
                    if id.len() % 2 != 0 {
                        return false;
                    }
                    let units: Vec<_> = id
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect();
                    String::from_utf16(&units).is_ok_and(|n| {
                        n.split(';')
                            .next()
                            .is_some_and(|v| v.eq_ignore_ascii_case(part))
                    })
                } else {
                    component(record(&bytes, *p)).eq_ignore_ascii_case(part.as_bytes())
                }
            })
            .ok_or_else(bad)?;
        row = record(&bytes, pos).to_vec();
        offset = start + pos as u64;
    }
    if row[25] & 0x82 != 0 || row[1] != 0 || row[26] != 0 || row[27] != 0 {
        return Err(bad());
    }
    Ok((offset, le(&row[2..]), le(&row[10..])))
}

// In a bridged volume both directory trees must identify the same original file.
pub(super) fn replace_records(
    path: &str,
    data: impl Read,
    data_size: u64,
    mut out: std::fs::File,
    bridged: bool,
) -> io::Result<()> {
    let length = out.metadata()?.len();
    if length % BLOCK as u64 != 0
        || length
            .checked_add(data_size)
            .is_none_or(|n| n > u32::MAX as u64)
    {
        return Err(bad());
    }
    let mut descriptors = vec![0; 32 * BLOCK];
    out.read_exact(&mut descriptors)?;
    if !bridged {
        plain(&descriptors)?;
    }
    let mut volumes = Vec::new();
    let mut original = None;
    let mut terminated = false;
    for (i, desc) in descriptors[PVD..].chunks_exact(BLOCK).enumerate() {
        if &desc[1..7] != b"CD001\x01" {
            return Err(bad());
        }
        let joliet = match desc[0] {
            1 if i == 0 => false,
            0 => continue,
            2 if bridged && matches!(&desc[88..91], b"%/@" | b"%/C" | b"%/E") => true,
            255 => {
                terminated = true;
                break;
            }
            _ => return Err(bad()),
        };
        let sector = ((16 + i) * BLOCK) as u64;
        let (offset, extent, old_size) =
            file_location(path, &mut out, length, desc, sector, joliet)?;
        if original
            .replace((extent, old_size))
            .is_some_and(|v| v != (extent, old_size))
        {
            return Err(bad());
        }
        volumes.push((sector, offset));
    }
    if !terminated || volumes.is_empty() {
        return Err(bad());
    }
    // Some BIOS loaders address small configuration files by their original sector.
    if let Some((extent, old_size)) = original
        && old_size as u64 == data_size
    {
        let start = extent as u64 * BLOCK as u64;
        if start + data_size > length {
            return Err(bad());
        }
        out.seek(SeekFrom::Start(start))?;
        if io::copy(&mut data.take(data_size + 1), &mut out)? != data_size {
            return Err(bad());
        }
        return out.sync_all();
    }
    out.seek(SeekFrom::End(0))?;
    if io::copy(&mut data.take(data_size + 1), &mut out)? != data_size {
        return Err(bad());
    }
    let size = (length + data_size).next_multiple_of(BLOCK as u64);
    out.set_len(size)?;
    for (sector, offset) in volumes {
        out.seek(SeekFrom::Start(offset + 2))?;
        out.write_all(&dual((length / BLOCK as u64) as usize))?;
        out.write_all(&dual(data_size as usize))?;
        out.seek(SeekFrom::Start(sector + 80))?;
        out.write_all(&dual((size / BLOCK as u64) as usize))?;
    }
    out.sync_all()
}
