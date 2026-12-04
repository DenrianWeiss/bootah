use socket2::{Domain, Protocol, Socket, Type};
use std::{io, net::SocketAddr};

pub fn interface(settings: &crate::model::Settings) -> Result<u32, String> {
    crate::network::interfaces()?
        .into_iter()
        .find(|interface| {
            interface.up
                && (settings.ipv6_interface == 0 || settings.ipv6_interface == interface.ipv6_index)
                && settings
                    .server_ipv6
                    .is_some_and(|ip| interface.ipv6_addresses.contains(&ip))
        })
        .map(|interface| interface.ipv6_index)
        .filter(|index| *index != 0)
        .ok_or_else(|| "Select an interface for IPv6 boot discovery".into())
}

pub fn bind_interface(socket: &tokio::net::UdpSocket, index: u32) -> io::Result<()> {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        use std::os::fd::AsRawFd;
        if unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_BOUND_IF,
                (&raw const index).cast(),
                std::mem::size_of_val(&index) as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(any(target_os = "ios", target_os = "macos")))]
    let _ = (socket, index);
    Ok(())
}

pub async fn tftp_listener(
    settings: &crate::model::Settings,
) -> Result<tokio::net::UdpSocket, String> {
    let ip = settings.server_ipv6.ok_or("Select a local IPv6 address")?;
    #[cfg(target_os = "ios")]
    let bind = std::net::Ipv6Addr::UNSPECIFIED;
    #[cfg(not(target_os = "ios"))]
    let bind = settings.bind_ipv6.unwrap_or(ip);
    let scope = if ip.is_unicast_link_local() {
        interface(settings)?
    } else {
        0
    };
    let socket = crate::privilege::udp(std::net::SocketAddrV6::new(
        bind,
        settings.tftp_port,
        0,
        scope,
    ))
    .await?;
    #[cfg(target_os = "ios")]
    bind_interface(&socket, interface(settings)?).map_err(|error| error.to_string())?;
    Ok(socket)
}

fn socket(address: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), kind, Some(protocol))?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    #[cfg(unix)]
    if kind == Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    socket.bind(&address.into())?;
    Ok(socket)
}

pub async fn udp(address: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    let socket = bind_udp(address)?;
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}

pub async fn tcp(address: SocketAddr) -> io::Result<tokio::net::TcpListener> {
    let listener = bind_tcp(address)?;
    listener.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(listener)
}

pub fn bind_udp(address: SocketAddr) -> io::Result<std::net::UdpSocket> {
    Ok(socket(address, Type::DGRAM, Protocol::UDP)?.into())
}

pub fn bind_tcp(address: SocketAddr) -> io::Result<std::net::TcpListener> {
    let socket = socket(address, Type::STREAM, Protocol::TCP)?;
    socket.listen(128)?;
    Ok(socket.into())
}

pub fn listen_addresses(settings: &crate::model::Settings, port: u16) -> Vec<SocketAddr> {
    let mut addresses = Vec::new();
    if !settings.server_ip.is_unspecified() {
        addresses.push((settings.bind_ip, port).into());
    }
    if let Some(ip) = settings.server_ipv6 {
        let bind = settings.bind_ipv6.unwrap_or(ip);
        addresses.push(
            std::net::SocketAddrV6::new(
                bind,
                port,
                0,
                if bind.is_unicast_link_local() {
                    settings.ipv6_interface
                } else {
                    0
                },
            )
            .into(),
        );
    }
    addresses
}

pub fn grant(store: &mut crate::model::Store, device: &str, profile: &str) -> Option<String> {
    let now = crate::model::now();
    store
        .config
        .ipv6_boot_grants
        .retain(|_, (_, _, until)| *until > now);
    if let Some((token, (_, _, until))) = store
        .config
        .ipv6_boot_grants
        .iter_mut()
        .find(|(_, (id, image, _))| id == device && image == profile)
    {
        *until = now + 86400;
        return Some(token.clone());
    }
    if store.config.ipv6_boot_grants.len() >= 4096 {
        return None;
    }
    let token = uuid::Uuid::new_v4().simple().to_string();
    store
        .config
        .ipv6_boot_grants
        .insert(token.clone(), (device.into(), profile.into(), now + 86400));
    Some(token)
}

pub fn claim(
    store: &mut crate::model::Store,
    token: &str,
    peer: std::net::IpAddr,
    profile: Option<&str>,
) -> Result<(), String> {
    let std::net::IpAddr::V6(peer) = peer else {
        return Err("IPv6 boot token requires IPv6 transport".into());
    };
    if peer.to_ipv4_mapped().is_some() {
        return Err("IPv6 boot token requires IPv6 transport".into());
    }
    let (device, image, until) = store
        .config
        .ipv6_boot_grants
        .get(token)
        .cloned()
        .ok_or("Unknown IPv6 boot token")?;
    if until <= crate::model::now() || profile.is_some_and(|id| id != image) {
        return Err("Expired or mismatched IPv6 boot token".into());
    }
    let index = store
        .config
        .devices
        .iter()
        .position(|d| d.id == device)
        .ok_or("Unknown boot device")?;
    let d = &store.config.devices[index];
    let selected = d
        .profile_id
        .as_ref()
        .or_else(|| store.config.default_profiles.get(&d.architecture))
        .or_else(|| {
            d.architecture
                .strip_suffix("-http")
                .and_then(|arch| store.config.default_profiles.get(&format!("{arch}-efi")))
        });
    if selected != Some(&image)
        || store
            .config
            .devices
            .iter()
            .enumerate()
            .any(|(other, d)| other != index && d.ipv6.contains(&peer))
    {
        return Err("IPv6 boot device assignment changed or conflicts".into());
    }
    let d = &mut store.config.devices[index];
    if !d.ipv6.contains(&peer) {
        if d.ipv6.len() >= 32 {
            return Err("IPv6 boot device address capacity reached".into());
        }
        d.ipv6.push(peer);
        store.save()?;
    }
    Ok(())
}

pub fn token_path(path: &str) -> Option<(&str, &str)> {
    let (token, file) = path
        .trim_start_matches('/')
        .strip_prefix(".bootah/")?
        .split_once('/')?;
    (token.len() == 32 && token.bytes().all(|c| c.is_ascii_hexdigit()) && !file.is_empty())
        .then_some((token, file))
}
