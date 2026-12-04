use crate::media_source::Image;
use std::path::Path;

pub(crate) struct Installer {
    pub config: String,
    pub title: String,
    pub kernel: String,
    pub initrd: String,
    pub arguments: String,
}

fn install_arguments<'a>(words: impl Iterator<Item = &'a str>) -> Option<String> {
    let words: Vec<_> = words
        .filter(|word| !matches!(*word, "${isoboot}" | "$isoboot"))
        .collect();
    if !words.contains(&"cdinst=1")
        || !words.iter().any(|w| {
            w.strip_prefix("root=install:CDLABEL=")
                .is_some_and(|label| !label.is_empty())
        })
        || words.iter().any(|w| w.contains(['$', '`', ';']))
    {
        return None;
    }
    Some(words.join(" "))
}

pub(crate) fn installer(image: &Image) -> Option<Installer> {
    let descriptor = image.read(image.find("config.isoclient")?, 65536).ok()?;
    let raw = std::str::from_utf8(&descriptor)
        .ok()?
        .lines()
        .find_map(|line| line.trim().strip_prefix("IMAGE="))?
        .trim_matches(['"', '\'']);
    if raw.contains('/') || !raw.ends_with(".raw") {
        return None;
    }
    image.find(&format!("{raw}.squashfs"))?;
    let resolve = |token: &str| {
        let path = token
            .strip_prefix("($root)")
            .unwrap_or(token)
            .strip_prefix('/')?;
        image.find(path).map(str::to_owned)
    };
    for config in ["boot/grub/grub.cfg", "boot/grub2/grub.cfg"] {
        let Some(bytes) = image
            .find(config)
            .and_then(|p| image.read(p, 256 * 1024).ok())
        else {
            continue;
        };
        let mut title = None;
        let mut linux = None;
        for line in String::from_utf8_lossy(&bytes).lines().map(str::trim) {
            if let Some(entry) = line.strip_prefix("menuentry ") {
                linux = None;
                let quote = entry.chars().next()?;
                title = entry
                    .strip_prefix(['"', '\''])
                    .and_then(|s| s.split_once(quote))
                    .map(|(s, _)| s.to_owned());
            } else if line == "}" {
                title = None;
                linux = None;
            } else if title.is_some() {
                let mut words = line.split_whitespace();
                match words.next() {
                    Some("linux" | "linuxefi") => {
                        linux = words.next().and_then(resolve).zip(install_arguments(words));
                    }
                    Some("initrd" | "initrdefi") => {
                        if let Some((kernel, arguments)) = linux.take()
                            && let Some(initrd) = words.next().and_then(resolve)
                            && words.next().is_none()
                        {
                            return Some(Installer {
                                config: config.into(),
                                title: title.take()?,
                                kernel,
                                initrd,
                                arguments,
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    None
}

pub(crate) fn prepare(
    original: &Path,
    output: &Path,
    cache: &Path,
    architecture: &str,
) -> Result<(), String> {
    let mut nbd = false;
    let mut dump = false;
    let mut online = false;
    let mut shell = None;
    let valid = crate::archive::visit_initrd(original, |name, _, _, prefix| {
        nbd |= name
            .split_once("/kernel/drivers/block/")
            .is_some_and(|(_, file)| {
                matches!(file, "nbd.ko" | "nbd.ko.xz" | "nbd.ko.gz" | "nbd.ko.zst")
            });
        dump |= name
            .strip_prefix("var/lib/dracut/hooks/pre-mount/")
            .is_some_and(|hook| {
                hook.split_once('-')
                    .is_some_and(|(_, script)| script == "kiwi-dump-image.sh")
            });
        online |= name == "var/lib/dracut/hooks/initqueue/online"
            || name.starts_with("var/lib/dracut/hooks/initqueue/online/");
        if matches!(name, "usr/bin/bash" | "bin/bash") && prefix.starts_with(b"\x7fELF") {
            shell = crate::media::binary_arch_bytes(prefix);
        }
    })?;
    if !valid || !nbd || !dump || !online || shell != Some(architecture) {
        return Err("KIWI installer requires matching userspace, NBD module and dracut online/install hooks".into());
    }
    crate::linux_compat::prepare_dracut(
        original,
        output,
        cache,
        &crate::linux_compat::client(architecture)?,
    )
}

#[cfg(test)]
mod tests {
    use super::install_arguments;

    #[test]
    fn keeps_install_source_and_omits_grub_loopback_argument() {
        let args = "cdinst=1 ${isoboot} rw root=install:CDLABEL=OEM";
        assert_eq!(
            install_arguments(args.split_whitespace()).as_deref(),
            Some("cdinst=1 rw root=install:CDLABEL=OEM")
        );
        for args in [
            "mediacheck=1 root=install:CDLABEL=OEM",
            "cdinst=1 root=live:CDLABEL=LIVE",
            "cdinst=1 root=install:CDLABEL=$label",
        ] {
            assert!(install_arguments(args.split_whitespace()).is_none());
        }
    }
}
