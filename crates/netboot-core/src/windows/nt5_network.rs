use super::nt5_iso;
use crate::media_source::Image;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Cursor, Read, Seek, SeekFrom, Write},
    path::Path,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, String>;
const MIB: usize = 1024 * 1024;
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn parent(s: &str) -> &str {
    s.rsplit_once('/').map_or("", |(d, _)| d)
}

fn leaf(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

fn under(path: &str, dir: &str) -> bool {
    path.get(..dir.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(dir))
        && path.as_bytes().get(dir.len()) == Some(&b'/')
}

fn text(bytes: &[u8]) -> String {
    if let Some(b) = bytes.strip_prefix(&[255, 254]) {
        String::from_utf16_lossy(
            &b.chunks_exact(2)
                .map(|v| u16::from_le_bytes([v[0], v[1]]))
                .collect::<Vec<_>>(),
        )
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}
#[derive(Default)]
struct Inventory {
    packages: BTreeSet<String>,
    files: BTreeSet<String>,
    ids: BTreeSet<String>,
}
pub(super) struct Driver {
    pub(super) ids: BTreeSet<String>,
    files: BTreeSet<String>,
}

pub(super) fn merge_ids(ids: &mut BTreeSet<String>, found: BTreeSet<String>) -> io::Result<()> {
    for id in found {
        ids.insert(id);
        if ids.len() > 65_536 {
            return Err(io::Error::other("XP driver hardware ID limit reached"));
        }
    }
    Ok(())
}

fn model_x86(dec: &str) -> bool {
    let mut fields = dec.split('.');
    if !matches!(fields.next(), Some("nt" | "ntx86")) {
        return false;
    }
    let Ok(major) = fields.next().unwrap_or("0").parse::<u32>() else {
        return false;
    };
    let Ok(minor) = fields.next().unwrap_or("0").parse::<u32>() else {
        return false;
    };
    (major, minor) <= (5, 1)
}

pub(super) fn driver(bytes: &[u8]) -> Option<Driver> {
    let source = text(bytes).to_ascii_lowercase();
    let mut sections = BTreeMap::<&str, Vec<(&str, &str)>>::new();
    let mut section = "";
    for raw in source.lines() {
        let line = raw.split(';').next()?.trim();
        if let Some(s) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.trim()
        } else if let Some((k, v)) = line.split_once('=') {
            sections
                .entry(section)
                .or_default()
                .push((k.trim(), v.trim().trim_matches('"')))
        }
    }
    if !sections.get("version")?.iter().any(|&(k, v)| {
        (k == "class" && v == "net")
            || (k == "classguid" && v == "{4d36e972-e325-11ce-bfc1-08002be10318}")
    }) {
        return None;
    }
    let mut ids = BTreeSet::new();
    let mut files = BTreeSet::new();
    for &(_, models) in sections.get("manufacturer")? {
        let mut parts = models.split(',').map(str::trim);
        let base = parts.next()?;
        let decorations: Vec<_> = parts.collect();
        let mut names = Vec::new();
        if decorations.is_empty() {
            names.push(base.to_string())
        }
        for d in decorations.into_iter().filter(|d| model_x86(d)) {
            names.push(format!("{base}.{d}"))
        }
        for name in names {
            for &(_, model) in sections.get(name.as_str()).into_iter().flatten() {
                let mut fields = model.split(',').map(str::trim);
                let _install = fields.next();
                ids.extend(fields.filter(|v| v.contains('\\')).map(str::to_owned));
            }
        }
    }
    if ids.is_empty() {
        return None;
    }
    let mut copy_lists = BTreeSet::new();
    for (&s, lines) in &sections {
        for &(k, v) in lines {
            if k == "copyfiles" {
                for item in v.split(',').map(str::trim) {
                    if let Some(file) = item.strip_prefix('@') {
                        files.insert(file.to_string());
                    } else {
                        copy_lists.insert(item);
                    }
                }
            }
            if k == "servicebinary" {
                files.insert(v.rsplit(['\\', '/']).next()?.to_string());
            }
            if s == "sourcedisksfiles" || s == "sourcedisksfiles.x86" {
                files.insert(k.trim_matches('"').into());
            }
            if s == "version" && k.starts_with("catalogfile") {
                files.insert(v.into());
            }
        }
    }
    let mut copying = false;
    for raw in source.lines() {
        let line = raw.split(';').next()?.trim();
        if let Some(s) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            copying = copy_lists.contains(s.trim());
        } else if copying && !line.is_empty() {
            let mut fields = line.split(',').map(|s| s.trim().trim_matches('"'));
            let dest = fields.next()?;
            let src = fields.next().filter(|s| !s.is_empty()).unwrap_or(dest);
            files.insert(src.into());
        }
    }
    Some(Driver { ids, files })
}

// CAB member lookups may decompress earlier blocks in the same solid folder.
pub(super) struct TimedInput<R> {
    pub(super) inner: R,
    pub(super) deadline: Instant,
}

fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "XP PE driver scan time limit reached",
        ));
    }
    Ok(())
}

impl<R: Read> Read for TimedInput<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        check_deadline(self.deadline)?;
        self.inner.read(buf)
    }
}

impl<R: Seek> Seek for TimedInput<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        check_deadline(self.deadline)?;
        self.inner.seek(pos)
    }
}

fn scan(
    image: &Image,
    skip: &str,
    system: &BTreeSet<String>,
    deadline: Instant,
) -> Result<Inventory> {
    let mut inv = Inventory::default();
    let mut budget = 128 * MIB;
    let mut seek_budget = 16u64 * 1024 * MIB as u64;
    let mut archive_budget = 512 * MIB;
    let mut by_name: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for (path, entry) in image.entries() {
        check_deadline(deadline).map_err(err)?;
        if !entry.is_dir {
            by_name
                .entry(leaf(path).to_ascii_lowercase())
                .or_default()
                .push(path);
        }
    }
    for (path, entry) in image.entries() {
        check_deadline(deadline).map_err(err)?;
        if entry.is_dir || path == skip {
            continue;
        }
        if path.to_ascii_lowercase().ends_with(".inf") && entry.size <= MIB as u64 {
            budget = budget
                .checked_sub(entry.size as usize)
                .ok_or("INF scan limit reached")?;
            if let Some(d) = driver(&image.read(path, MIB)?) {
                let dir = parent(path);
                inv.files.insert(path.clone());
                for file in d.files {
                    let mut found = false;
                    for &candidate in by_name.get(&file).into_iter().flatten() {
                        check_deadline(deadline).map_err(err)?;
                        if dir.is_empty() || under(candidate, dir) {
                            inv.files.insert(candidate.into());
                            found = true;
                        }
                    }
                    if !found && !system.contains(&file) {
                        return Err(format!("Incomplete loose network driver: {path} ({file})"));
                    }
                }
                inv.packages.insert(path.clone());
                merge_ids(&mut inv.ids, d.ids).map_err(err)?;
            }
        } else if entry.size >= 36
            && entry.size <= 128 * MIB as u64
            && image.read_range(path, 0, 4)? == b"MSCF"
        {
            archive_budget = archive_budget
                .checked_sub(entry.size as usize)
                .ok_or("Driver cabinet scan exceeds work limit")?;
            let bytes = image.read(path, 128 * MIB)?;
            let mut cab = cab::Cabinet::new(TimedInput {
                inner: Cursor::new(bytes),
                deadline,
            })
            .map_err(|e| format!("Cannot read driver cabinet {path}: {e}"))?;
            let members: Vec<_> = cab
                .folder_entries()
                .flat_map(|f| {
                    f.file_entries()
                        .map(move |entry| (entry, u64::from(f.num_data_blocks()) * 32768))
                })
                .filter(|(e, _)| e.name().to_ascii_lowercase().ends_with(".inf"))
                .map(|(e, cost)| (e.name().to_owned(), e.uncompressed_size() as usize, cost))
                .collect();
            for (name, n, cost) in members {
                check_deadline(deadline).map_err(err)?;
                seek_budget = seek_budget
                    .checked_sub(cost)
                    .ok_or("Driver cabinet scan exceeds work limit")?;
                if n > MIB || n > budget {
                    return Err(format!("INF scan limit reached in {path}"));
                }
                budget -= n;
                let mut inf = Vec::new();
                cab.read_file(&name)
                    .map_err(err)?
                    .take(n as u64 + 1)
                    .read_to_end(&mut inf)
                    .map_err(err)?;
                if inf.len() != n {
                    return Err(format!("Truncated driver INF in {path}"));
                }
                if let Some(d) = driver(&inf) {
                    merge_ids(&mut inv.ids, d.ids).map_err(err)?;
                    inv.packages.insert(path.clone());
                    inv.files.insert(path.clone());
                }
            }
        }
    }
    Ok(inv)
}

fn rooted(s: &str) -> Option<String> {
    let s = s.trim().trim_matches('"');
    let s = if s
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("%curdrv%"))
    {
        &s[8..]
    } else {
        s
    };
    let path = s.strip_prefix('\\')?.replace('\\', "/");
    crate::media_source::valid(&path).then_some(path)
}

fn loads(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    bytes
        .split(|c| *c == b'\n')
        .filter_map(|raw| {
            let line = std::str::from_utf8(raw).ok()?.trim();
            let (op, arg) = line.split_once(char::is_whitespace)?;
            if !op.eq_ignore_ascii_case("load") {
                return None;
            }
            Some((
                rooted(arg)?,
                [raw.strip_suffix(b"\r").unwrap_or(raw), b"\r\n"].concat(),
            ))
        })
        .collect()
}

fn targets(bytes: &[u8]) -> Vec<String> {
    text(bytes)
        .lines()
        .filter_map(|l| {
            let (op, args) = l.trim().split_once(char::is_whitespace)?;
            if !op.eq_ignore_ascii_case("link") {
                return None;
            }
            rooted(args.split(',').nth(1)?)
        })
        .collect()
}

fn subtree(image: &Image, dir: &str, paths: &mut BTreeSet<String>) -> Result<()> {
    if dir.is_empty() {
        return Err("Cannot isolate a dependency package in the disc root".into());
    }
    paths.extend(
        image
            .entries()
            .iter()
            .filter(|(p, e)| !e.is_dir && under(p, dir))
            .map(|(p, _)| p.clone()),
    );
    Ok(())
}
// Match the medium's own DEVI selection, including a DIR wildcard on another volume-relative path.
fn references_package(script: &str, dir: &str, packages: &BTreeSet<String>) -> bool {
    for line in script
        .lines()
        .map(str::trim)
        .filter(|line| line.contains("pecmd.exe devi"))
    {
        if line.starts_with("rem ")
            || line.starts_with("::")
            || (line.starts_with("if ") && !line.starts_with("if '%1'==''"))
        {
            continue;
        }
        for raw in line.split('"') {
            let raw = raw.trim_matches('^');
            if !raw.ends_with(".cab") && !raw.ends_with(".inf") {
                continue;
            }
            let path = if let Some(s) = raw.strip_prefix(".\\") {
                format!("{dir}/{}", s.replace('\\', "/"))
            } else if let Some(s) = rooted(raw) {
                s
            } else {
                continue;
            };
            let (prefix, suffix) = leaf(&path).split_once('*').unwrap_or((leaf(&path), ""));
            if packages.iter().any(|p| {
                parent(p).eq_ignore_ascii_case(parent(&path)) && {
                    let n = leaf(p).to_ascii_lowercase();
                    if !leaf(&path).contains('*') {
                        n == prefix
                    } else {
                        n.starts_with(prefix) && n.ends_with(suffix)
                    }
                }
            }) {
                return true;
            }
        }
    }
    false
}

fn activation(
    inner: &Image,
    outer: &Image,
    packages: &BTreeSet<String>,
) -> Result<(BTreeSet<String>, BTreeMap<String, Vec<u8>>)> {
    let locate = |name: &str| {
        inner
            .find(name)
            .map(|p| (inner, p))
            .or_else(|| outer.find(name).map(|p| (outer, p)))
    };
    let mut files = BTreeSet::new();
    let mut configs = BTreeMap::new();
    let mut found = false;
    for (ini, _) in inner.entries().iter().filter(|(p, e)| {
        !e.is_dir && leaf(p).eq_ignore_ascii_case("pecmd.ini") && e.size <= MIB as u64
    }) {
        for (settings, _) in loads(&inner.read(ini, MIB)?) {
            let Some((settings_image, actual)) = locate(&settings) else {
                continue;
            };
            let mut selected = Vec::new();
            for (menu, line) in loads(&settings_image.read(actual, MIB)?) {
                let Some((menu_image, menu)) = locate(&menu) else {
                    continue;
                };
                let links = targets(&menu_image.read(menu, MIB)?);
                let mut matched = false;
                for link in &links {
                    let Some((script_image, cmd)) =
                        locate(link).filter(|(_, p)| p.to_ascii_lowercase().ends_with(".cmd"))
                    else {
                        continue;
                    };
                    let script = text(&script_image.read(cmd, MIB)?).to_ascii_lowercase();
                    if !script.contains("net.exe start dhcp") || !script.contains("pecmd.exe devi")
                    {
                        continue;
                    }
                    let dir = parent(cmd);
                    if !references_package(&script, dir, packages) {
                        continue;
                    }
                    files.insert(cmd.into());
                    for line in script.lines().map(str::trim).filter(|l| {
                        l.starts_with("pecmd.exe exec =") || l.starts_with("start /wait .")
                    }) {
                        let dep = line
                            .split_once("%tp%\\")
                            .or_else(|| line.split_once(".\\"))
                            .map(|(_, s)| s.trim_end_matches('"').trim());
                        let Some(dep) = dep else {
                            return Err(format!("Unresolved activation command in {cmd}: {line}"));
                        };
                        let dep = dep
                            .split('"')
                            .next()
                            .unwrap_or(dep)
                            .split_ascii_whitespace()
                            .next()
                            .unwrap_or("");
                        let path = format!("{dir}/{}", dep.replace('\\', "/"));
                        let (_, actual) = locate(&path)
                            .ok_or_else(|| format!("Missing activation dependency: {path}"))?;
                        files.insert(actual.into());
                    }
                    matched = true;
                }
                if matched {
                    found = true;
                    files.insert(menu.to_string());
                    selected.extend(line);
                    for link in links {
                        if let Some(exe) = outer
                            .find(&link)
                            .filter(|p| p.to_ascii_lowercase().ends_with(".exe"))
                        {
                            subtree(outer, parent(exe), &mut files)?
                        }
                    }
                }
            }
            if !selected.is_empty() {
                configs.insert(actual.to_string(), selected);
            }
        }
    }
    if !found {
        return Err("No supported PECMD LOAD/LINK chain to a network activation script and its driver packages".into());
    }
    Ok((files, configs))
}

fn prepare(outer: &Image, target: &str, root: &Path, work: &Path) -> Result<String> {
    let packed = outer.read(target, 256 * MIB)?;
    let iso = work.join("inner.iso");
    let member = if packed.starts_with(b"MSCF") {
        let mut cab = cab::Cabinet::new(Cursor::new(packed)).map_err(err)?;
        let mut members = cab
            .folder_entries()
            .flat_map(|f| f.file_entries())
            .map(|e| (e.name().to_string(), e.uncompressed_size(), e.datetime()));
        let (name, size, date) = members.next().ok_or("Empty RAM disk cabinet")?;
        if members.next().is_some() || !name.to_ascii_lowercase().ends_with(".iso") {
            return Err("Unsupported RAM disk cabinet layout".into());
        }
        if size > 256 * MIB as u32 {
            return Err("RAM disk exceeds size limit".into());
        }
        let mut f = fs::File::create(&iso).map_err(err)?;
        let n = std::io::copy(
            &mut cab.read_file(&name).map_err(err)?.take(u64::from(size) + 1),
            &mut f,
        )
        .map_err(err)?;
        if n != u64::from(size) {
            return Err("Truncated RAM disk".into());
        }
        Some((name, date))
    } else {
        fs::write(&iso, packed).map_err(err)?;
        None
    };
    let inner = Image::open(&iso)?;
    let system = inner
        .entries()
        .iter()
        .filter(|(_, e)| !e.is_dir)
        .map(|(p, _)| leaf(p).to_ascii_lowercase())
        .collect();
    let deadline = Instant::now() + Duration::from_secs(240);
    let inside = scan(&inner, "", &system, deadline)?;
    let outside = scan(outer, target, &system, deadline)?;
    let packages = outside.packages.len();
    let ids = outside.ids.union(&inside.ids).count();
    if outside.packages.is_empty() {
        return Ok(format!(
            "External network driver packages: 0. Internal network driver packages: {}.",
            inside.packages.len()
        ));
    }
    if !outer.is_plain_iso9660() || !inner.is_plain_iso9660() {
        return Err("Network RAM disk generation requires plain ISO9660".into());
    }
    let all = inside.packages.union(&outside.packages).cloned().collect();
    let (mut files, mut adds) = activation(&inner, outer, &all).map_err(|e| {
        let names = outside
            .packages
            .iter()
            .take(8)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        format!("External network driver packages: {packages} ({names}). {e}")
    })?;
    files.extend(outside.files);
    adds.retain(|p, _| inner.find(p).is_none());
    let mut limit = 192 * MIB;
    for p in files {
        if inner.find(&p).is_none() {
            let b = outer.read(&p, limit)?;
            limit -= b.len();
            adds.insert(p, b);
        }
    }
    if adds.is_empty() {
        return Ok(format!(
            "XP PE network components already present. Hardware IDs: {ids}."
        ));
    }
    let mut b = fs::read(&iso).map_err(err)?;
    nt5_iso::graft(&mut b, adds).map_err(err)?;
    let payload = if let Some((name, date)) = member {
        let mut builder = cab::CabinetBuilder::new();
        let file = builder
            .add_folder(cab::CompressionType::MsZip)
            .add_file(name);
        if let Some(date) = date {
            file.set_datetime(date)
        }
        let mut writer = builder.build(Cursor::new(Vec::new())).map_err(err)?;
        writer
            .next_file()
            .map_err(err)?
            .ok_or("Missing CAB member")?
            .write_all(&b)
            .map_err(err)?;
        writer.finish().map_err(err)?.into_inner()
    } else {
        b
    };
    let temp = work.join("media.iso");
    outer.materialize("media.iso", &temp)?;
    nt5_iso::replace(
        target,
        &payload,
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&temp)
            .map_err(err)?,
    )
    .map_err(err)?;
    let check = Image::open(&temp)?;
    if check.entries().get(target).map(|e| e.size) != Some(payload.len() as u64) {
        return Err("Derived RAM disk directory verification failed".into());
    }
    fs::rename(temp, root.join("media.iso")).map_err(err)?;
    Ok(format!(
        "XP PE network RAM disk prepared. External network driver packages: {packages}. Hardware IDs: {ids}."
    ))
}
pub(super) fn derive(outer: &Image, target: &str, root: &Path) -> Result<String> {
    let work = root.join(".bootah-nt5-work");
    fs::create_dir(&work).map_err(err)?;
    let result = prepare(outer, target, root, &work);
    fs::remove_dir_all(work).map_err(err)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_scan_interrupts_cabinet_reads_and_seeks() {
        let mut input = TimedInput {
            inner: Cursor::new([1]),
            deadline: Instant::now(),
        };
        assert_eq!(
            input.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            input.seek(SeekFrom::Start(0)).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn identifies_xp_network_models_and_copy_sources_from_utf16_inf() {
        let inf = r"[Version]
ClassGuid={4d36e972-e325-11ce-bfc1-08002be10318}
[Manufacturer]
%vendor%=models,NTx86.5.1,NTamd64
[models.NTx86.5.1]
%nic%=install,PCI\VEN_10EC&DEV_8139
[models.NTamd64]
%nic%=install,PCI\OTHER
[install]
CopyFiles=list,@co.dll
[list]
driver.sys,source.sys";
        let bytes: Vec<_> = [255, 254]
            .into_iter()
            .chain(inf.encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        let found = driver(&bytes).unwrap();
        assert_eq!(found.ids, BTreeSet::from([r"pci\ven_10ec&dev_8139".into()]));
        assert_eq!(
            found.files,
            BTreeSet::from(["co.dll".into(), "source.sys".into()])
        );
        assert!(driver(inf.replace("NTx86.5.1", "NTx86.6.0").as_bytes()).is_none());
    }
}
