use std::{io::Read, path::Path};

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn inspect_cpio(input: &mut impl Read) -> Result<(), String> {
    let mut nbd = false;
    let mut livekit = false;
    let mut hooks = false;
    let mut total = 0u64;
    for _ in 0..100_000 {
        let mut header = [0u8; 110];
        input.read_exact(&mut header).map_err(err)?;
        if !matches!(&header[..6], b"070701" | b"070702") {
            return Err("AOSC initrd requires a supported newc CPIO".into());
        }
        let field = |a, b| {
            std::str::from_utf8(&header[a..b])
                .map_err(err)
                .and_then(|s| u64::from_str_radix(s, 16).map_err(err))
        };
        let size = field(54, 62)?;
        let namesize = field(94, 102)?;
        if namesize == 0 || namesize > 8192 {
            return Err("Invalid AOSC initrd path".into());
        }
        total = total.checked_add(size).ok_or("AOSC initrd size overflow")?;
        if total > 1024 * 1024 * 1024 {
            return Err("AOSC initrd exceeds 1 GiB inspection limit".into());
        }
        let mut name = vec![0; namesize as usize];
        input.read_exact(&mut name).map_err(err)?;
        let name = std::str::from_utf8(&name[..name.len() - 1])
            .map_err(err)?
            .trim_start_matches("./");
        if name == "TRAILER!!!" {
            break;
        }
        nbd |= name.ends_with("/kernel/drivers/block/nbd.ko");
        livekit |= name == "var/lib/dracut/hooks/cmdline/30-parse-aosc-cmdline.sh";
        hooks |= name == "var/lib/dracut/hooks/initqueue/online"
            || name.starts_with("var/lib/dracut/hooks/initqueue/online/");
        let pad = (4 - (110 + namesize) % 4) % 4;
        std::io::copy(&mut input.take(pad), &mut std::io::sink()).map_err(err)?;
        if std::io::copy(&mut input.take(size), &mut std::io::sink()).map_err(err)? != size {
            return Err("Truncated AOSC initrd entry".into());
        }
        let pad = (4 - size % 4) % 4;
        std::io::copy(&mut input.take(pad), &mut std::io::sink()).map_err(err)?;
    }
    if !nbd || !livekit || !hooks {
        return Err(
            "AOSC initrd lacks matching NBD module or expected LiveKit/dracut hooks".into(),
        );
    }
    Ok(())
}

pub fn prepare(
    original: &Path,
    output: &Path,
    cache: &Path,
    architecture: &str,
) -> Result<(), String> {
    inspect_cpio(&mut crate::archive::decoded(original)?)?;
    crate::linux_compat::prepare_dracut(
        original,
        output,
        cache,
        &crate::linux_compat::client_for_initrd(original, architecture)?,
    )
}
