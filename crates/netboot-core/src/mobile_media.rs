use crate::model::Store;
use std::path::{Component, Path, PathBuf};

pub(crate) struct RemovedMedia {
    generated: Option<PathBuf>,
    source: Option<PathBuf>,
}

impl RemovedMedia {
    pub(crate) fn for_profile(store: &Store, id: &str) -> Option<Self> {
        let removed = store.config.profiles.iter().find(|profile| profile.id == id)?;
        let directory = store.path.parent()?;
        let library = directory.join("media");
        #[cfg(target_os = "ios")]
        let source_name = "Sources";
        #[cfg(target_os = "android")]
        let source_name = "imports";
        let sources = directory.canonicalize().ok()?.join(source_name);
        let generated = managed_directory(&library, &removed.root, "iso-");
        let source = crate::media_source::source_path(&removed.root).ok()
            .and_then(|iso| managed_directory(&sources, iso.parent()?, ""));
        let remaining = store.config.profiles.iter().filter(|profile| profile.id != id);
        #[cfg(target_os = "ios")]
        let remaining = remaining.chain(&store.hidden_profiles);
        let remaining = remaining.collect::<Vec<_>>();
        let generated = generated.filter(|root| {
            !remaining.iter().any(|profile| profile.root.starts_with(root))
        });
        let source = source.filter(|folder| {
            remaining.iter().all(|profile| {
                crate::media_source::source_path(&profile.root).is_ok_and(|iso| !iso.starts_with(folder))
            })
        });
        Some(Self { generated, source })
    }

    pub(crate) fn cleanup(self) -> Result<(), String> {
        let mut errors = Vec::new();
        for path in self.generated.into_iter().chain(self.source) {
            if let Err(error) = std::fs::remove_dir_all(&path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                errors.push(format!("{}: {error}", path.display()));
            }
        }
        if errors.is_empty() { Ok(()) } else { Err(errors.join("\n")) }
    }
}

fn managed_directory(parent: &Path, path: &Path, prefix: &str) -> Option<PathBuf> {
    let mut components = path.strip_prefix(parent).ok()?.components();
    let Component::Normal(name) = components.next()? else { return None };
    if components.any(|component| !matches!(component, Component::Normal(_))) {
        return None;
    }
    if !std::fs::symlink_metadata(parent).ok()?.file_type().is_dir() {
        return None;
    }
    let name = name.to_str()?;
    if prefix.is_empty() {
        uuid::Uuid::parse_str(name).ok()?;
    } else if !name.strip_prefix(prefix).is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    }) {
        return None;
    }
    Some(parent.join(name))
}
