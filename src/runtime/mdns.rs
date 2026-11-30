//! mDNS register / browse helpers using `mdns-sd`.

use crate::constants::MDNS_SERVICE_TYPE;
use crate::discovery::{MdnsTxt, ServerCandidate};
use crate::error::{Error, Result};
use mdns_sd::{ServiceDaemon, ServiceEvent};
#[cfg(not(target_os = "macos"))]
use mdns_sd::ServiceInfo;
use std::collections::HashMap;
use std::net::IpAddr;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "macos")]
use std::sync::Arc;
use std::time::Duration;

/// Keep the mDNS advertisement alive while this guard is held.
pub struct MdnsRegistration {
    #[cfg(not(target_os = "macos"))]
    daemon: ServiceDaemon,
    #[cfg(not(target_os = "macos"))]
    fullname: String,
    /// macOS：走系统 `dns-sd -R`（Bonjour/mDNSResponder），自建 mdns-sd 绑 5353 时局域网设备看不到。
    #[cfg(target_os = "macos")]
    child: Option<std::process::Child>,
    /// macOS：额外周期组播完整记录。鸿蒙 mdnsmanager 经常发不出查询，只靠被动收宣告才能发现。
    #[cfg(target_os = "macos")]
    announce_stop: Arc<AtomicBool>,
    #[cfg(target_os = "macos")]
    announce_thread: Option<std::thread::JoinHandle<()>>,
}

impl MdnsRegistration {
    /// 广告进程/守护是否仍存活。false 时应重新 register。
    pub fn is_alive(&mut self) -> bool {
        #[cfg(target_os = "macos")]
        {
            let child_ok = match self.child.as_mut() {
                Some(child) => match child.try_wait() {
                    Ok(None) => true,
                    Ok(Some(status)) => {
                        eprintln!("[lan-sync] dns-sd -R exited: {status}");
                        false
                    }
                    Err(e) => {
                        eprintln!("[lan-sync] dns-sd try_wait error: {e}");
                        false
                    }
                },
                None => false,
            };
            let announce_ok = self
                .announce_thread
                .as_ref()
                .map(|t| !t.is_finished())
                .unwrap_or(false);
            child_ok && announce_ok
        }
        #[cfg(not(target_os = "macos"))]
        {
            // mdns-sd 无廉价存活探测；由网卡指纹变化触发重注册。
            true
        }
    }
}

impl Drop for MdnsRegistration {
    fn drop(&mut self) {
        #[cfg(not(target_os = "macos"))]
        {
            let _ = self.daemon.unregister(&self.fullname);
        }
        #[cfg(target_os = "macos")]
        {
            self.announce_stop.store(true, Ordering::SeqCst);
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            if let Some(handle) = self.announce_thread.take() {
                let _ = handle.join();
            }
        }
    }
}

/// 当前可用于 LAN Sync 的 IPv4 列表指纹（排序后），用于检测 WiFi/VPN 切换。
/// 跳过回环、链路本地与常见虚拟/VPN 网卡。
pub fn lan_iface_fingerprint() -> Vec<String> {
    lan_ipv4s()
        .into_iter()
        .map(|ip| ip.to_string())
        .collect()
}

fn lan_ipv4s() -> Vec<IpAddr> {
    let mut ips: Vec<IpAddr> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|a| !a.is_loopback())
        .filter(|a| {
            let n = a.name.to_ascii_lowercase();
            !(n.starts_with("utun")
                || n.starts_with("awdl")
                || n.starts_with("llw")
                || n.starts_with("bridge")
                || n.starts_with("ap")
                || n.starts_with("anpi")
                || n.starts_with("tun")
                || n.starts_with("tap")
                || n.starts_with("wg")
                || n.starts_with("ipsec")
                || n.starts_with("ppp"))
        })
        .map(|a| a.ip())
        .filter(|ip| match ip {
            IpAddr::V4(v) => !v.is_link_local(),
            IpAddr::V6(_) => false,
        })
        .collect();
    ips.sort_by_key(|ip| ip.to_string());
    ips.dedup();
    ips
}

/// Register `_lansync._tcp` for the local server.
pub fn register_server(
    instance_name: &str,
    port: u16,
    txt: &MdnsTxt,
    host_ips: &[IpAddr],
) -> Result<MdnsRegistration> {
    let instance = sanitize_instance_name(instance_name);
    let properties: HashMap<String, String> = txt
        .to_txt_strings()
        .into_iter()
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            Some((k.to_string(), v.to_string()))
        })
        .collect();

    #[cfg(target_os = "macos")]
    {
        return register_server_macos(&instance, port, &properties, host_ips);
    }

    #[cfg(not(target_os = "macos"))]
    {
        register_server_mdns_sd(&instance, port, &properties, host_ips)
    }
}

#[cfg(target_os = "macos")]
fn register_server_macos(
    instance: &str,
    port: u16,
    properties: &HashMap<String, String>,
    host_ips: &[IpAddr],
) -> Result<MdnsRegistration> {
    // dns-sd -R name type domain port [key=value ...]
    let mut cmd = std::process::Command::new("dns-sd");
    cmd.arg("-R")
        .arg(instance)
        .arg("_lansync._tcp")
        .arg("local.")
        .arg(port.to_string());
    // 稳定顺序便于日志对照
    let mut keys: Vec<&String> = properties.keys().collect();
    keys.sort();
    for k in keys {
        if let Some(v) = properties.get(k) {
            cmd.arg(format!("{k}={v}"));
        }
    }
    eprintln!(
        "[lan-sync] mDNS register via dns-sd -R instance={instance} port={port} txt={properties:?}"
    );
    let child = cmd
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| Error::Storage(format!("dns-sd -R spawn: {e}")))?;
    let fullname = format!("{instance}._lansync._tcp.local.");
    // 给 Bonjour 一点时间宣布
    std::thread::sleep(Duration::from_millis(300));

    let ipv4s: Vec<std::net::Ipv4Addr> = {
        let from_arg: Vec<std::net::Ipv4Addr> = host_ips
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v) => Some(*v),
                IpAddr::V6(_) => None,
            })
            .collect();
        if from_arg.is_empty() {
            lan_ipv4s()
                .into_iter()
                .filter_map(|ip| match ip {
                    IpAddr::V4(v) => Some(v),
                    IpAddr::V6(_) => None,
                })
                .collect()
        } else {
            from_arg
        }
    };

    let announce_stop = Arc::new(AtomicBool::new(false));
    let announce_thread = spawn_macos_announce_loop(
        instance.to_string(),
        port,
        properties.clone(),
        ipv4s.clone(),
        announce_stop.clone(),
    );

    eprintln!(
        "[lan-sync] mDNS registered (Bonjour+announce) fullname={fullname} port={port} ips={ipv4s:?}"
    );
    Ok(MdnsRegistration {
        child: Some(child),
        announce_stop,
        announce_thread: Some(announce_thread),
    })
}

/// 周期向 224.0.0.251:5353 组播完整 PTR/SRV/TXT/A。
/// 鸿蒙 NetworkKit 发现常收不到对 dns-sd 查询的应答，但能解析这类主动宣告。
#[cfg(target_os = "macos")]
fn spawn_macos_announce_loop(
    instance: String,
    port: u16,
    properties: HashMap<String, String>,
    ips: Vec<std::net::Ipv4Addr>,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("lan-sync-mdns-announce".into())
        .spawn(move || {
            if ips.is_empty() {
                eprintln!("[lan-sync] mDNS announce skipped: no LAN IPv4");
                return;
            }
            let pkt = match build_mdns_announce_packet(&instance, port, &properties, &ips) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("[lan-sync] mDNS announce packet build failed: {e}");
                    return;
                }
            };
            // 按网卡 IP bind，保证组播从对应接口出去（不必依赖 set_multicast_if）。
            let mut socks: Vec<(std::net::Ipv4Addr, std::net::UdpSocket)> = Vec::new();
            for ip in &ips {
                match std::net::UdpSocket::bind(std::net::SocketAddr::from((*ip, 0))) {
                    Ok(s) => {
                        let _ = s.set_multicast_ttl_v4(255);
                        socks.push((*ip, s));
                    }
                    Err(e) => {
                        eprintln!("[lan-sync] mDNS announce bind {ip} failed: {e}");
                    }
                }
            }
            if socks.is_empty() {
                eprintln!("[lan-sync] mDNS announce aborted: no usable sockets");
                return;
            }
            eprintln!(
                "[lan-sync] mDNS announce loop start instance={instance} port={port} ips={ips:?}"
            );
            let mut tick: u64 = 0;
            while !stop.load(Ordering::SeqCst) {
                for (ip, sock) in &socks {
                    if let Err(e) = sock.send_to(&pkt, "224.0.0.251:5353") {
                        if tick % 20 == 0 {
                            eprintln!("[lan-sync] mDNS announce send via {ip} failed: {e}");
                        }
                    }
                }
                tick = tick.wrapping_add(1);
                // ~1.5s 一轮，兼顾发现延迟与流量
                for _ in 0..15 {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            eprintln!("[lan-sync] mDNS announce loop stop");
        })
        .expect("spawn mDNS announce thread")
}

#[cfg(target_os = "macos")]
fn encode_dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for lab in name.trim_matches('.').split('.') {
        let bytes = lab.as_bytes();
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    out
}

#[cfg(target_os = "macos")]
fn append_rr(buf: &mut Vec<u8>, name: &str, rtype: u16, ttl: u32, rdata: &[u8]) {
    buf.extend_from_slice(&encode_dns_name(name));
    // class = IN | cache-flush (0x8001)
    buf.extend_from_slice(&rtype.to_be_bytes());
    buf.extend_from_slice(&0x8001u16.to_be_bytes());
    buf.extend_from_slice(&ttl.to_be_bytes());
    buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    buf.extend_from_slice(rdata);
}

#[cfg(target_os = "macos")]
fn build_mdns_announce_packet(
    instance: &str,
    port: u16,
    properties: &HashMap<String, String>,
    ips: &[std::net::Ipv4Addr],
) -> std::result::Result<Vec<u8>, String> {
    if ips.is_empty() {
        return Err("no ips".into());
    }
    let service = "_lansync._tcp.local";
    let full_instance = format!("{instance}._lansync._tcp.local");
    // 稳定短主机名，避免依赖本机 Bonjour 主机名解析。
    let host = format!("lan-sync-{}.local", ips[0].octets().iter().map(|b| format!("{b:02x}")).collect::<String>());

    let mut answers: Vec<u8> = Vec::new();
    // PTR
    append_rr(
        &mut answers,
        service,
        12,
        120,
        &encode_dns_name(&full_instance),
    );
    // SRV priority=0 weight=0
    let mut srv = Vec::new();
    srv.extend_from_slice(&0u16.to_be_bytes());
    srv.extend_from_slice(&0u16.to_be_bytes());
    srv.extend_from_slice(&port.to_be_bytes());
    srv.extend_from_slice(&encode_dns_name(&host));
    append_rr(&mut answers, &full_instance, 33, 120, &srv);
    // TXT
    let mut txt = Vec::new();
    let mut keys: Vec<&String> = properties.keys().collect();
    keys.sort();
    for k in keys {
        let Some(v) = properties.get(k) else { continue };
        let pair = format!("{k}={v}");
        let bytes = pair.as_bytes();
        if bytes.len() > 255 {
            return Err(format!("TXT too long: {k}"));
        }
        txt.push(bytes.len() as u8);
        txt.extend_from_slice(bytes);
    }
    append_rr(&mut answers, &full_instance, 16, 120, &txt);
    // A（每个局域网 IPv4 一条）
    for ip in ips {
        append_rr(&mut answers, &host, 1, 120, &ip.octets());
    }

    let ancount = 3u16 + ips.len() as u16;
    let mut pkt = Vec::with_capacity(12 + answers.len());
    // id=0, flags=0x8400 (response + authoritative), qd=0, an=..., ns=0, ar=0
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0x8400u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&ancount.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&answers);
    Ok(pkt)
}

#[cfg(not(target_os = "macos"))]
fn register_server_mdns_sd(
    instance: &str,
    port: u16,
    properties: &HashMap<String, String>,
    host_ips: &[IpAddr],
) -> Result<MdnsRegistration> {
    let daemon = ServiceDaemon::new().map_err(|e| Error::Storage(format!("mdns: {e}")))?;
    let host = hostname_best_effort();
    let addrs: Vec<IpAddr> = if host_ips.is_empty() {
        lan_ipv4s()
    } else {
        host_ips.to_vec()
    };

    tracing::info!(
        target: "lan_sync_mdns",
        instance = %instance,
        host = %host,
        port,
        addrs = ?addrs,
        service = MDNS_SERVICE_TYPE,
        "mdns register_server"
    );

    let info = if addrs.is_empty() {
        ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            instance,
            &host,
            (),
            port,
            Some(properties.clone()),
        )
        .map_err(|e| Error::Storage(format!("mdns service: {e}")))?
        .enable_addr_auto()
    } else {
        ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            instance,
            &host,
            &addrs[..],
            port,
            Some(properties.clone()),
        )
        .map_err(|e| Error::Storage(format!("mdns service: {e}")))?
    };

    let fullname = info.get_fullname().to_string();
    daemon
        .register(info)
        .map_err(|e| Error::Storage(format!("mdns register: {e}")))?;

    tracing::info!(target: "lan_sync_mdns", %fullname, "mdns registered");
    eprintln!(
        "[lan-sync] mDNS registered fullname={fullname} port={port} host={host} addrs={addrs:?}"
    );

    Ok(MdnsRegistration { daemon, fullname })
}

/// Browse for LAN Sync servers for up to `timeout`.
pub fn browse_servers(timeout: Duration) -> Result<Vec<ServerCandidate>> {
    tracing::info!(
        target: "lan_sync_mdns",
        ?timeout,
        service = MDNS_SERVICE_TYPE,
        "mdns browse_servers start"
    );
    eprintln!(
        "[lan-sync] mDNS browse start timeout={:?} service={}",
        timeout, MDNS_SERVICE_TYPE
    );

    let daemon = ServiceDaemon::new().map_err(|e| Error::Storage(format!("mdns: {e}")))?;
    let receiver = daemon
        .browse(MDNS_SERVICE_TYPE)
        .map_err(|e| Error::Storage(format!("mdns browse: {e}")))?;

    let mut by_name: HashMap<String, ServerCandidate> = HashMap::new();
    let deadline = std::time::Instant::now() + timeout;
    let mut event_count = 0u32;
    let mut resolved_count = 0u32;

    while std::time::Instant::now() < deadline {
        let remain = deadline.saturating_duration_since(std::time::Instant::now());
        if remain.is_zero() {
            break;
        }
        match receiver.recv_timeout(remain.min(Duration::from_millis(200))) {
            Ok(ServiceEvent::ServiceResolved(info)) => {
                event_count += 1;
                resolved_count += 1;
                let txt_pairs: Vec<String> = info
                    .get_properties()
                    .iter()
                    .map(|p| format!("{}={}", p.key(), p.val_str()))
                    .collect();
                let Ok(txt) = MdnsTxt::from_txt_strings(&txt_pairs) else {
                    tracing::warn!(
                        target: "lan_sync_mdns",
                        fullname = %info.get_fullname(),
                        ?txt_pairs,
                        "mdns resolved but TXT parse failed"
                    );
                    eprintln!(
                        "[lan-sync] mDNS resolved TXT parse failed name={} txt={:?}",
                        info.get_fullname(),
                        txt_pairs
                    );
                    continue;
                };
                let addresses: Vec<String> = info
                    .get_addresses()
                    .iter()
                    .map(|a| a.to_string())
                    .collect();
                let instance = info
                    .get_fullname()
                    .trim_end_matches(&format!(".{}", MDNS_SERVICE_TYPE))
                    .to_string();
                tracing::info!(
                    target: "lan_sync_mdns",
                    %instance,
                    port = info.get_port(),
                    ?addresses,
                    sid = %txt.sid.as_str(),
                    "mdns ServiceResolved"
                );
                eprintln!(
                    "[lan-sync] mDNS resolved instance={} port={} addrs={:?} sid={}",
                    instance,
                    info.get_port(),
                    addresses,
                    txt.sid.as_str()
                );
                by_name.insert(
                    instance.clone(),
                    ServerCandidate {
                        instance_name: instance,
                        addresses,
                        port: info.get_port(),
                        txt,
                    },
                );
            }
            Ok(other) => {
                event_count += 1;
                tracing::debug!(target: "lan_sync_mdns", event = ?other, "mdns browse event");
            }
            // 超时只表示本轮 200ms 无事件，必须 continue 直到总 deadline，
            // 不能 break（否则几乎永远发现不到慢一点的应答）。
            Err(_) => continue,
        }
    }

    let _ = daemon.shutdown();
    let list: Vec<ServerCandidate> = by_name.into_values().collect();
    tracing::info!(
        target: "lan_sync_mdns",
        events = event_count,
        resolved = resolved_count,
        candidates = list.len(),
        "mdns browse_servers done"
    );
    eprintln!(
        "[lan-sync] mDNS browse done events={event_count} resolved={resolved_count} candidates={}",
        list.len()
    );
    Ok(list)
}

fn sanitize_instance_name(name: &str) -> String {
    let trimmed = name.trim();
    let base = if trimmed.is_empty() {
        "MusicPlayer"
    } else {
        trimmed
    };
    let s: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if s.is_empty() {
        "MusicPlayer".into()
    } else {
        s
    }
}

#[cfg(not(target_os = "macos"))]
fn hostname_best_effort() -> String {
    // mdns-sd 要求 hostname 以 ".local." 结尾。
    let raw = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            lan_ipv4s()
                .into_iter()
                .next()
                .map(|ip| ip.to_string())
        })
        .unwrap_or_else(|| "musicplayer".into());

    let mut base = raw.trim().trim_end_matches('.').to_string();
    if let Some(stripped) = base.strip_suffix(".local") {
        base = stripped.to_string();
    }
    if base.is_empty() {
        base = "musicplayer".into();
    }
    // DNS label：字母数字、'-'、'.'；其余替换为 '-'。
    let sanitized: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("{sanitized}.local.")
}

#[cfg(test)]
mod hostname_tests {
    use super::*;

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn hostname_ends_with_local() {
        let h = hostname_best_effort();
        assert!(h.ends_with(".local."), "got {h}");
    }

    #[test]
    fn register_server_smoke() {
        use crate::discovery::MdnsTxt;
        use crate::ids::ServerId;
        let sid = ServerId::parse("aabbccddeeff00112233445566778899").unwrap();
        let txt = MdnsTxt::for_server(&sid, "MusicPlayer", "a".repeat(64), "b".repeat(64), &["sync.snapshot"]);
        let r = register_server("MusicPlayer-Test", 18444, &txt, &[]);
        assert!(r.is_ok(), "{}", r.err().unwrap());
        drop(r.unwrap());
    }

    #[test]
    fn register_and_browse_roundtrip() {
        use crate::discovery::MdnsTxt;
        use crate::ids::ServerId;
        use std::thread;
        let sid = ServerId::parse("ccddeeff00112233445566778899aabb").unwrap();
        let txt = MdnsTxt::for_server(&sid, "MusicPlayer", "c".repeat(64), "d".repeat(64), &[
            "sync.snapshot","sync.incremental","sync.bidirectional","file.upload","file.download"
        ]);
        let reg = register_server("MusicPlayer-Roundtrip", 18445, &txt, &[]).expect("register");
        // Give mDNS a moment to announce
        thread::sleep(Duration::from_millis(500));
        let found = browse_servers(Duration::from_secs(3)).expect("browse");
        drop(reg);
        let hit = found.iter().any(|c| c.instance_name.contains("MusicPlayer-Roundtrip") || c.txt.sid.as_str() == sid.as_str());
        assert!(hit, "expected to discover registered server, got {} candidates: {:?}", found.len(), found.iter().map(|c| &c.instance_name).collect::<Vec<_>>());
    }

}
