use super::{ramdisk_path, x86_nt_loader};
use crate::media_source::Image;

pub(super) fn discover(image: &Image) -> Result<bool, String> {
    if !image
        .entries()
        .keys()
        .any(|p| p.to_ascii_lowercase().ends_with(".wim"))
    {
        return Ok(false);
    }
    let mut budget = 4usize * 1024 * 1024;
    for (menu, e) in image.entries() {
        if e.is_dir
            || !menu
                .rsplit('/')
                .next()
                .is_some_and(|n| n.eq_ignore_ascii_case("menu.lst"))
            || e.size > 64 * 1024
        {
            continue;
        }
        budget = budget
            .checked_sub(e.size as usize)
            .ok_or("XP boot menu scan limit reached")?;
        let bytes = image.read(menu, 64 * 1024)?;
        let source = String::from_utf8_lossy(&bytes);
        let lines: Vec<_> = source.lines().collect();
        let starts: Vec<_> = lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| l.trim_start().starts_with("title ").then_some(i))
            .chain([lines.len()])
            .collect();
        for bounds in starts.windows(2) {
            let stanza = &lines[bounds[0]..bounds[1]];
            let Some(loader) = stanza
                .iter()
                .find_map(|l| l.trim().strip_prefix("chainloader /"))
                .and_then(|p| image.find(p))
            else {
                continue;
            };
            if !x86_nt_loader(image, loader) {
                continue;
            }
            let dir = loader.rsplit_once('/').map_or("", |v| v.0);
            for (config, entry) in image.entries() {
                if entry.is_dir
                    || entry.size > 8192
                    || config.rsplit_once('/').map_or("", |v| v.0) != dir
                {
                    continue;
                }
                budget = budget
                    .checked_sub(entry.size as usize)
                    .ok_or("XP boot configuration scan limit reached")?;
                let bytes = image.read(config, 8192)?;
                let text = String::from_utf8_lossy(&bytes);
                let Some(target) = ramdisk_path(&text).and_then(|p| image.find(&p)) else {
                    continue;
                };
                if image.read_range(target, 0, 8)? != b"MSWIM\0\0\0" {
                    continue;
                }
                return Ok(true);
            }
        }
    }
    Ok(false)
}
