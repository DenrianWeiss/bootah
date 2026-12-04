use crate::{boot, media, model::Store, web};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    ffi::{CStr, CString, c_char},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
};
use tokio::runtime::Runtime;

pub(crate) fn supports_profile(profile: &crate::model::Profile) -> bool {
    matches!(
        profile.architecture.as_str(),
        "x86" | "x64" | "arm64" | "riscv32" | "riscv64" | "ia64"
    )
}

pub struct Core {
    runtime: Runtime,
    manager: web::Manager,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Request {
    Open {
        path: PathBuf,
    },
    Snapshot,
    ExportEvents,
    ClearEvents,
    SetDefaultProfile { architecture: String, id: Option<String> },
    Start {
        #[serde(default)]
        address: Option<IpAddr>,
        #[serde(default)]
        ipv4_address: Option<Ipv4Addr>,
        #[serde(default)]
        ipv6_address: Option<Ipv6Addr>,
        #[serde(default)]
        interface_index: u32,
        http_port: u16,
        tftp_port: u16,
    },
    Stop,
    Import {
        path: PathBuf,
    },
    SaveDevice {
        device: crate::model::Device,
    },
    RemoveDevice {
        id: String,
    },
    RemoveImage {
        id: String,
    },
    BootInstructions {
        id: String,
        chinese: bool,
    },
}

impl Core {
    fn open(path: PathBuf) -> Result<Self, String> {
        let state = Store::open(path)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;
        let manager = {
            let _guard = runtime.enter();
            web::Manager::new(state)
        };
        Ok(Self { runtime, manager })
    }

    async fn run(&self, request: Request) -> Result<Value, String> {
        let manager = &self.manager;
        match request {
            Request::Open { .. } => Err("Core already open".into()),
            Request::Snapshot => {
                let store = manager.state.lock().unwrap();
                Ok(json!({
                    "running": manager.is_running(),
                    "settings": store.config.settings,
                    "profiles": store.config.profiles,
                    "devices": store.config.devices,
                    "default_profiles": store.config.default_profiles,
                    "firmware_architectures": crate::model::FIRMWARE_ARCHITECTURES.iter().filter(|key| {
                        key.starts_with("x86-") || key.starts_with("x64-") || key.starts_with("ia32-")
                            || key.starts_with("arm64-") || key.starts_with("riscv") || **key == "ia64"
                    }).collect::<Vec<_>>(),
                    "events": store.events.iter().rev().take(100).collect::<Vec<_>>(),
                }))
            }
            Request::ExportEvents => {
                let store = manager.state.lock().unwrap();
                Ok(json!(store.export_events()?))
            }
            Request::ClearEvents => {
                manager.state.lock().unwrap().clear_events()?;
                Ok(Value::Null)
            }
            Request::Start {
                address,
                ipv4_address,
                ipv6_address,
                interface_index,
                http_port,
                tftp_port,
            } => {
                let v4 = ipv4_address.or_else(|| match address { Some(IpAddr::V4(ip)) => Some(ip), _ => None });
                let v6 = ipv6_address.or_else(|| match address { Some(IpAddr::V6(ip)) => Some(ip), _ => None });
                if v4.is_none() && v6.is_none() {
                    return Err("Select a local network address".into());
                }
                if v4.is_some_and(|ip| ip.is_unspecified() || ip.is_loopback() || ip.is_broadcast() || ip.is_multicast())
                    || v6.is_some_and(|ip| ip.is_unspecified() || ip.is_loopback() || ip.is_multicast())
                {
                    return Err("Select a local network address".into());
                }
                let mut settings = manager.state.lock().unwrap().config.settings.clone();
                settings.server_ip = v4.unwrap_or(Ipv4Addr::UNSPECIFIED);
                settings.bind_ip = Ipv4Addr::UNSPECIFIED;
                settings.server_ipv6 = v6;
                settings.bind_ipv6 = None;
                settings.ipv6_interface = interface_index;
                settings.dhcpv6_enabled = v6.is_some();
                settings.http_port = http_port;
                settings.tftp_port = tftp_port;
                settings.dhcp_auto = false;
                settings.dhcp_enabled = false;
                settings.proxy_dhcp_enabled = v4.is_some();
                settings.ethernet_enabled = false;
                web::settings_local(manager.clone(), settings)
                    .await
                    .map_err(|(_, error)| error)?;
                manager.start().await?;
                Ok(Value::Null)
            }
            Request::Stop => {
                if manager.is_running() {
                    manager.stop().await;
                }
                Ok(Value::Null)
            }
            Request::Import { path } => {
                let result = web::import_media_local(
                    manager.clone(),
                    media::ImportRequest {
                        path,
                        trust_local_iso: false,
                        linux_compat: false,
                        native_uefi: false,
                    },
                )
                .await
                .map_err(|(_, error)| error)?;
                Ok(json!(result.warnings))
            }
            Request::SetDefaultProfile { architecture, id } => {
                web::update_default_profiles(manager.clone(), [(architecture, id)], false)
                    .await.map_err(|(_, error)| error)?;
                Ok(Value::Null)
            }
            Request::SaveDevice { device } => {
                web::device_local(manager.clone(), device)
                    .await
                    .map_err(|(_, error)| error)?;
                Ok(Value::Null)
            }
            Request::RemoveDevice { id } => {
                web::remove_device_local(manager.clone(), id)
                    .await
                    .map_err(|(_, error)| error)?;
                Ok(Value::Null)
            }
            Request::RemoveImage { id } => {
                web::remove_profile_local(manager.clone(), id)
                    .await
                    .map_err(|(_, error)| error)?;
                Ok(Value::Null)
            }
            Request::BootInstructions { id, chinese } => {
                let store = manager.state.lock().unwrap();
                let profile = store
                    .config
                    .profiles
                    .iter()
                    .find(|p| p.id == id)
                    .ok_or("Unknown system")?;
                let manual = boot::manual_boot(profile, &store.config.settings, chinese);
                let files = profile
                    .boot_files
                    .keys()
                    .map(|key| (key, boot::pxe_loader(profile, key)))
                    .collect::<std::collections::BTreeMap<_, _>>();
                Ok(json!({
                    "title": manual.title,
                    "commands": manual.commands,
                    "notes": if manual.firmware == "pxe" { vec![] } else { manual.notes },
                    "boot_files": files,
                }))
            }
        }
    }
}

// Called from a single serial queue. Rust owns the handle and each returned string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bootah_ios_call(
    slot: *mut *mut Core,
    request: *const c_char,
) -> *mut c_char {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let request = serde_json::from_slice(unsafe { CStr::from_ptr(request) }.to_bytes())
            .map_err(|error| error.to_string())?;
        let slot = unsafe { &mut *slot };
        if let Request::Open { path } = request {
            if slot.is_null() {
                *slot = Box::into_raw(Box::new(Core::open(path)?));
                return Ok(Value::Null);
            }
            return Err("Core already open".into());
        }
        let core = unsafe { slot.as_ref() }.ok_or("Core is closed")?;
        core.runtime.block_on(core.run(request))
    }))
    .unwrap_or_else(|_| Err("Unexpected core failure".into()));
    let response = match result {
        Ok(value) => json!({ "value": value }),
        Err(error) => json!({ "error": error }),
    };
    CString::new(response.to_string()).unwrap().into_raw()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bootah_ios_free_string(response: *mut c_char) {
    drop(unsafe { CString::from_raw(response) });
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bootah_ios_close(core: *mut Core) {
    if !core.is_null() {
        let core = unsafe { Box::from_raw(core) };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            core.runtime.block_on(core.manager.stop());
        }));
    }
}
