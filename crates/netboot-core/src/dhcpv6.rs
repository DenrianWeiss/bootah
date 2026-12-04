use crate::model::{Device, Shared, Store, architecture, now};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use tokio::net::UdpSocket;

fn options(mut data: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut result = Vec::new();
    while !data.is_empty() {
        if data.len() < 4 {
            return None;
        }
        let code = u16::from_be_bytes([data[0], data[1]]);
        let size = usize::from(u16::from_be_bytes([data[2], data[3]]));
        let end = 4usize.checked_add(size)?;
        result.push((code, data.get(4..end)?));
        data = data.get(end..)?;
    }
    Some(result)
}
fn option(out: &mut Vec<u8>, code: u16, value: &[u8]) {
    out.extend(code.to_be_bytes());
    out.extend((value.len() as u16).to_be_bytes());
    out.extend(value);
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn duid_mac(duid: &[u8]) -> Option<String> {
    let offset = match duid.get(..4)? {
        [0, 1, 0, 1] => 8,
        [0, 3, 0, 1] => 4,
        _ => return None,
    };
    let bytes = duid.get(offset..)?.get(..6)?;
    (duid.len() == offset + 6).then(|| crate::model::mac(bytes))
}
fn boot_key(key: &str) -> String {
    key.strip_suffix("-http")
        .map(|arch| format!("{arch}-efi"))
        .unwrap_or_else(|| key.into())
}

fn observe(
    store: &mut Store,
    duid: &[u8],
    peer: Ipv6Addr,
    addresses: &[Ipv6Addr],
    key: &str,
    handoff: bool,
) -> Option<usize> {
    let id = hex(duid);
    let mac = duid_mac(duid).unwrap_or_default();
    let index = store
        .config
        .devices
        .iter()
        .position(|d| d.duid == id)
        .or_else(|| {
            store
                .config
                .devices
                .iter()
                .position(|d| !mac.is_empty() && d.mac == mac)
        })
        .or_else(|| {
            store.config.devices.iter().position(|d| {
                (d.duid.is_empty() || handoff && now().saturating_sub(d.last_seen) < 300)
                    && d.ipv6.contains(&peer)
            })
        });
    let index = match index {
        Some(index) => index,
        None => {
            if store.config.devices.len() >= 4096 {
                return None;
            }
            store.config.devices.push(Device {
                id: if mac.is_empty() {
                    format!("duid-{id}")
                } else {
                    mac.replace(':', "")
                },
                mac: mac.clone(),
                duid: id.clone(),
                auto_registered: true,
                ..Default::default()
            });
            store.config.devices.len() - 1
        }
    };
    let device = &store.config.devices[index];
    if (!device.duid.is_empty()
        && device.duid != id
        && (mac.is_empty() || device.mac != mac)
        && !(handoff
            && device.ipv6.contains(&peer)
            && now().saturating_sub(device.last_seen) < 300))
        || (!device.architecture.is_empty() && boot_key(&device.architecture) != boot_key(key))
        || addresses.iter().chain(std::iter::once(&peer)).any(|ip| {
            store
                .config
                .devices
                .iter()
                .enumerate()
                .any(|(other, d)| other != index && d.ipv6.contains(ip))
        })
    {
        store.event(
            &id,
            "DHCPv6",
            "Device identity conflicts with an existing assignment",
        );
        return None;
    }
    let device = &mut store.config.devices[index];
    if !handoff || device.duid.is_empty() {
        device.duid = id;
    }
    if !handoff || device.architecture.is_empty() {
        device.architecture = key.into();
    }
    device.protocol = "DHCPv6".into();
    device.last_seen = now();
    for address in std::iter::once(&peer).chain(addresses) {
        if !address.is_unspecified()
            && !address.is_multicast()
            && !device.ipv6.contains(address)
            && device.ipv6.len() < 32
        {
            device.ipv6.push(*address);
        }
    }
    Some(index)
}

fn reply(store: &mut Store, packet: &[u8], peer: Ipv6Addr, depth: usize) -> Option<Vec<u8>> {
    if depth > 8 {
        return None;
    }
    if packet.first() == Some(&12) {
        if packet.len() < 34 || packet[1] >= 32 {
            return None;
        }
        let fields = options(&packet[34..])?;
        let inner = fields.iter().find(|(code, _)| *code == 9)?.1;
        let address = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[18..34]).ok()?);
        let response = reply(store, inner, address, depth + 1)?;
        let mut out = packet[..34].to_vec();
        out[0] = 13;
        for (code, value) in fields {
            if code == 18 {
                option(&mut out, code, value);
            }
        }
        option(&mut out, 9, &response);
        return Some(out);
    }
    if packet.len() < 4 || !matches!(packet[0], 1 | 3 | 11) {
        return None;
    }
    let fields = options(&packet[4..])?;
    for code in [1, 2, 15, 16, 61] {
        if fields.iter().filter(|(kind, _)| *kind == code).count() > 1 {
            return None;
        }
    }
    let get = |code| {
        fields
            .iter()
            .find(|(kind, _)| *kind == code)
            .map(|(_, value)| *value)
    };
    if (packet[0] == 1 && get(2).is_some()) || (packet[0] == 11 && get(3).is_some()) {
        return None;
    }
    let duid = get(1)?;
    if !(4..=128).contains(&duid.len()) {
        return None;
    }
    let server = hex_to_bytes(&store.config.dhcpv6_server_id)?;
    if get(2).is_some_and(|id| !(4..=128).contains(&id.len()))
        || (packet[0] == 3 && get(2).is_none())
    {
        return None;
    }
    let selected_server = get(2).is_none_or(|id| id == server);
    let vendor = get(16).unwrap_or_default();
    let ipxe = get(15).is_some_and(|value| value.windows(4).any(|word| word == b"iPXE"));
    let http = vendor.windows(10).any(|word| word == b"HTTPClient");
    if !ipxe && !http && !vendor.windows(9).any(|word| word == b"PXEClient") {
        return None;
    }
    let codes = get(61)?;
    if codes.is_empty() || codes.len() % 2 != 0 {
        return None;
    }
    let available: Vec<_> = codes
        .chunks_exact(2)
        .map(|code| architecture(u16::from_be_bytes([code[0], code[1]])))
        .filter(|key| *key != "unknown")
        .collect();
    let handoff = ipxe && duid_mac(duid).is_none();
    let known = store.config.devices.iter().find(|d| {
        d.duid == hex(duid)
            || duid_mac(duid).is_some_and(|mac| d.mac == mac)
            || handoff && d.ipv6.contains(&peer) && now().saturating_sub(d.last_seen) < 300
    });
    let explicit = known.and_then(|d| d.profile_id.as_ref());
    let (key, profile) = available
        .iter()
        .find_map(|key| {
            let id = explicit
                .or_else(|| store.config.default_profiles.get(*key))
                .or_else(|| store.config.default_profiles.get(&boot_key(key)))?;
            let profile = store.config.profiles.iter().find(|p| &p.id == id)?;
            let file = profile
                .boot_files
                .get(*key)
                .or_else(|| profile.boot_files.get(&boot_key(key)))?;
            Some((*key, (profile.clone(), file.clone())))
        })
        .or_else(|| {
            let key = *available.first()?;
            observe(store, duid, peer, &[], key, handoff)?;
            let _ = store.save();
            None
        })?;
    let mut addresses = Vec::new();
    for (_, ia) in fields.iter().filter(|(code, _)| *code == 3) {
        if ia.len() < 12 {
            return None;
        }
        for (code, value) in options(&ia[12..])? {
            if code == 5 {
                if value.len() < 24 {
                    return None;
                }
                options(&value[24..])?;
                addresses.push(Ipv6Addr::from(<[u8; 16]>::try_from(&value[..16]).ok()?));
            }
        }
    }
    let index = observe(store, duid, peer, &addresses, key, handoff)?;
    if !selected_server {
        let _ = store.save();
        return None;
    }
    let mut settings = store.config.settings.for_client(IpAddr::V6(peer));
    let (profile, file) = profile;
    let device = store.config.devices[index].id.clone();
    settings.boot_token = Some(crate::ipv6::grant(store, &device, &profile.id)?);
    let base = crate::boot::http_root(&settings, &profile);
    let url = if ipxe {
        format!("{base}/boot.ipxe")
    } else if http {
        format!("{base}/{file}")
    } else {
        format!(
            "tftp://{}/.bootah/{}/{file}",
            settings.server_host(),
            settings.boot_token.as_deref()?
        )
    };
    let mut out = vec![if packet[0] == 1 { 2 } else { 7 }];
    out.extend(&packet[1..4]);
    option(&mut out, 1, duid);
    option(&mut out, 2, &server);
    option(&mut out, 59, url.as_bytes());
    if !vendor.is_empty() {
        option(&mut out, 16, vendor);
    }
    // ProxyDHCPv6 supplies boot information; address leases belong to the network's DHCPv6 server.
    let device = store.config.devices[index].id.clone();
    store.event(&device, "DHCPv6", format!("Boot URL {url}"));
    if let Err(error) = store.save() {
        store.event(&device, "storage", error);
        return None;
    }
    Some(out)
}

fn hex_to_bytes(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(text, 16).ok()
        })
        .collect()
}

pub async fn sockets(state: &Shared) -> Result<Vec<UdpSocket>, String> {
    let settings = {
        let mut store = state.lock().unwrap();
        if !store.config.settings.dhcpv6_enabled || store.config.settings.server_ipv6.is_none() {
            return Ok(vec![]);
        }
        if store.config.dhcpv6_server_id.is_empty() {
            store.config.dhcpv6_server_id = format!("0004{}", uuid::Uuid::new_v4().simple());
            store.save()?;
        }
        store.config.settings.clone()
    };
    let index = crate::ipv6::interface(&settings)?;
    let mut result = Vec::new();
    for port in [settings.dhcpv6_port, settings.pxe_port] {
        let socket =
            crate::privilege::udp(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0)).await?;
        crate::ipv6::bind_interface(&socket, index).map_err(|error| error.to_string())?;
        if port == settings.dhcpv6_port {
            socket
                .join_multicast_v6(&"ff02::1:2".parse().unwrap(), index)
                .map_err(|error| error.to_string())?;
        }
        result.push(socket);
    }
    Ok(result)
}

pub async fn run(state: Shared, socket: UdpSocket) -> Result<(), String> {
    let mut buffer = [0; 8192];
    loop {
        let (size, peer) = socket
            .recv_from(&mut buffer)
            .await
            .map_err(|error| error.to_string())?;
        let SocketAddr::V6(peer) = peer else { continue };
        let response = reply(&mut state.lock().unwrap(), &buffer[..size], *peer.ip(), 0);
        if let Some(response) = response {
            let mut destination = peer;
            if destination.scope_id() == 0 && destination.ip().is_unicast_link_local() {
                let settings = state.lock().unwrap().config.settings.clone();
                destination.set_scope_id(crate::ipv6::interface(&settings)?);
            }
            if let Err(error) = socket.send_to(&response, destination).await {
                state.lock().unwrap().event(
                    "server",
                    "DHCPv6",
                    format!("Send to {destination}: {error}"),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uefi_proxy_boot_options_and_relay_keep_ipv6_identity() {
        let root = std::env::temp_dir().join(format!("bootah-dhcp6-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let state = Store::open(root.join("state.json")).unwrap();
        let mut store = state.lock().unwrap();
        store.config.dhcpv6_server_id = "000400112233445566778899aabbccddeeff".into();
        store.config.settings.server_ipv6 = Some("2001:db8::1".parse().unwrap());
        store.config.profiles.push(
            serde_json::from_value(serde_json::json!({
                "id":"linux", "name":"Linux", "root":root, "architecture":"x64", "kind":"linux",
                "boot_files":{"x64-efi":"ipxe-x64.efi"}
            }))
            .unwrap(),
        );
        store
            .config
            .default_profiles
            .insert("x64-efi".into(), "linux".into());
        let client = [0, 3, 0, 1, 0x52, 0x54, 0, 0x12, 0x34, 0x56];
        let mut request = vec![1, 1, 2, 3];
        option(&mut request, 1, &client);
        option(&mut request, 61, &[0, 7]);
        let mut vendor = vec![0, 0, 0, 0, 0, 9];
        vendor.extend(b"PXEClient");
        option(&mut request, 16, &vendor);
        let peer = "fe80::5054:ff:fe12:3456".parse().unwrap();
        let response = reply(&mut store, &request, peer, 0).unwrap();
        assert_eq!(&response[..4], &[2, 1, 2, 3]);
        let fields = options(&response[4..]).unwrap();
        let url =
            std::str::from_utf8(fields.iter().find(|(code, _)| *code == 59).unwrap().1).unwrap();
        assert!(url.starts_with("tftp://[2001:db8::1]/.bootah/"));
        assert!(url.ends_with("/ipxe-x64.efi"));
        let token = url.split('/').nth(4).unwrap();
        let address = "2001:db8::100".parse::<std::net::IpAddr>().unwrap();
        crate::ipv6::claim(&mut store, token, address, Some("linux")).unwrap();
        assert_eq!(store.profile_for_address(address).unwrap().id, "linux");
        assert!(
            crate::ipv6::claim(
                &mut store,
                token,
                std::net::Ipv4Addr::LOCALHOST.into(),
                None
            )
            .is_err()
        );
        assert!(crate::ipv6::claim(&mut store, token, address, Some("other")).is_err());
        store.config.ipv6_boot_grants.get_mut(token).unwrap().2 = 0;
        assert!(crate::ipv6::claim(&mut store, token, address, None).is_err());
        assert!(fields.iter().all(|(code, _)| *code != 3));
        assert_eq!(store.config.devices[0].mac, "52:54:00:12:34:56");
        assert_eq!(
            store.profile_for_address(IpAddr::V6(peer)).unwrap().id,
            "linux"
        );
        let mut relay = vec![12, 0];
        relay.extend("2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        relay.extend(peer.octets());
        option(&mut relay, 18, b"test-link");
        option(&mut relay, 9, &request);
        let response = reply(&mut store, &relay, "2001:db8::2".parse().unwrap(), 0).unwrap();
        assert_eq!(response[0], 13);
        assert!(
            options(&response[34..])
                .unwrap()
                .iter()
                .any(|(code, value)| *code == 18 && *value == b"test-link")
        );
        let mut rebooted = vec![1, 4, 5, 6];
        let changed_duid = [0, 1, 0, 1, 0, 0, 0, 1, 0x52, 0x54, 0, 0x12, 0x34, 0x56];
        option(&mut rebooted, 1, &changed_duid);
        option(&mut rebooted, 61, &[0, 7]);
        option(&mut rebooted, 16, &vendor);
        assert!(reply(&mut store, &rebooted, peer, 0).is_some());
        assert_eq!(store.config.devices.len(), 1);
        let mut ipxe = vec![11, 7, 8, 9];
        option(
            &mut ipxe,
            1,
            &[0, 4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        );
        option(&mut ipxe, 61, &[0, 7]);
        option(&mut ipxe, 15, &[0, 4, b'i', b'P', b'X', b'E']);
        let identity = store.config.devices[0].duid.clone();
        assert!(reply(&mut store, &ipxe, peer, 0).is_some());
        assert_eq!(store.config.devices.len(), 1);
        assert_eq!(store.config.devices[0].duid, identity);
        let allocated: Ipv6Addr = "2001:db8::200".parse().unwrap();
        let mut foreign = vec![3, 10, 11, 12];
        option(&mut foreign, 1, &changed_duid);
        option(&mut foreign, 2, &[0, 3, 0, 1, 1, 2, 3, 4, 5, 6]);
        option(&mut foreign, 61, &[0, 7]);
        option(&mut foreign, 16, &vendor);
        let mut ia = vec![0; 12];
        let mut address = allocated.octets().to_vec();
        address.extend([0; 8]);
        option(&mut ia, 5, &address);
        option(&mut foreign, 3, &ia);
        assert!(reply(&mut store, &foreign, peer, 0).is_none());
        assert_eq!(
            store.profile_for_address(allocated.into()).unwrap().id,
            "linux"
        );
        let original = request.clone();
        option(&mut request, 1, &client);
        assert!(reply(&mut store, &request, peer, 0).is_none());
        let mut truncated = original.clone();
        truncated.push(0);
        assert!(reply(&mut store, &truncated, peer, 0).is_none());
        store.save().unwrap();
        let reopened = Store::open(root.join("state.json")).unwrap();
        assert_eq!(
            reopened.lock().unwrap().config.dhcpv6_server_id,
            store.config.dhcpv6_server_id
        );
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }
}
