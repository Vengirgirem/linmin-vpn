//! TCP and UDP port probe for reaching a friend's game or service over the VPN.

use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::process::Command;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

use crate::{setup, tr};

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
const VPN_DEVICE: &str = "radminvpn0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortState {
    /// TCP handshake succeeded or UDP returned a datagram.
    Open,
    /// The peer actively refused the connection (TCP RST or ICMP unreachable).
    Closed,
    /// TCP timed out without a reply (firewall drop or unreachable peer).
    Filtered,
    /// UDP sent with no reply; the port may still be open if the service ignores empty probes.
    OpenOrFiltered,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub udp: bool,
    pub state: PortState,
    pub error: Option<String>,
}

impl CheckResult {
    pub fn proto(&self) -> &'static str {
        if self.udp { "UDP" } else { "TCP" }
    }

    pub fn endpoint(&self) -> String {
        format!("{}:{}", self.ip, self.port)
    }

    pub fn message(&self) -> String {
        let port = self.port;
        let proto = self.proto();
        if let Some(err) = &self.error {
            return tr!(
                "Could not test {port}/{proto}: {err}",
                "Não foi possível testar {port}/{proto}: {err}",
                "No se pudo probar {port}/{proto}: {err}",
                "Не удалось проверить {port}/{proto}: {err}",
                "Impossible de tester {port}/{proto} : {err}",
                "{port}/{proto} konnte nicht getestet werden: {err}"
            );
        }
        match self.state {
            PortState::Open if self.udp => tr!(
                "{port}/UDP replied (open)",
                "{port}/UDP respondeu (aberta)",
                "{port}/UDP respondió (abierto)",
                "{port}/UDP ответил (открыт)",
                "{port}/UDP a répondu (ouvert)",
                "{port}/UDP hat geantwortet (offen)"
            ),
            PortState::Open => tr!(
                "{port}/TCP is open",
                "{port}/TCP está aberta",
                "{port}/TCP está abierto",
                "{port}/TCP открыт",
                "{port}/TCP est ouvert",
                "{port}/TCP ist offen"
            ),
            PortState::Closed => tr!(
                "{port}/{proto} refused the connection (nothing listening or blocked)",
                "{port}/{proto} recusou a conexão (nada escutando ou bloqueado)",
                "{port}/{proto} rechazó la conexión (nada escuchando o bloqueado)",
                "{port}/{proto} отклонил подключение (порт не слушается или заблокирован)",
                "{port}/{proto} a refusé la connexion (aucun service ou bloqué)",
                "{port}/{proto} hat die Verbindung abgelehnt (kein Dienst oder blockiert)"
            ),
            PortState::Filtered => tr!(
                "{port}/TCP gave no reply (firewall or unreachable)",
                "{port}/TCP não respondeu (firewall ou inacessível)",
                "{port}/TCP no respondió (cortafuegos o inaccesible)",
                "{port}/TCP не ответил (брандмауэр или недоступен)",
                "{port}/TCP n'a pas répondu (pare-feu ou inaccessible)",
                "{port}/TCP hat nicht geantwortet (Firewall oder nicht erreichbar)"
            ),
            PortState::OpenOrFiltered => tr!(
                "{port}/UDP gave no reply (may still be open)",
                "{port}/UDP não respondeu (ainda pode estar aberta)",
                "{port}/UDP no respondió (aún puede estar abierto)",
                "{port}/UDP не ответил (порт всё ещё может быть открыт)",
                "{port}/UDP n'a pas répondu (peut tout de même être ouvert)",
                "{port}/UDP hat nicht geantwortet (könnte trotzdem offen sein)"
            ),
        }
    }
}

pub fn parse_port(text: &str) -> Result<u16, String> {
    let trimmed = text.trim();
    let port: u16 = trimmed.parse().map_err(|_| {
        tr!(
            "enter a port between 1 and 65535",
            "informe uma porta entre 1 e 65535",
            "introduce un puerto entre 1 y 65535",
            "укажите порт от 1 до 65535",
            "indiquez un port entre 1 et 65535",
            "einen Port zwischen 1 und 65535 eingeben"
        )
    })?;
    if port == 0 {
        return Err(tr!(
            "enter a port between 1 and 65535",
            "informe uma porta entre 1 e 65535",
            "introduce un puerto entre 1 y 65535",
            "укажите порт от 1 до 65535",
            "indiquez un port entre 1 et 65535",
            "einen Port zwischen 1 und 65535 eingeben"
        ));
    }
    Ok(port)
}

pub fn check(ip: Ipv4Addr, port: u16, udp: bool, timeout: Duration) -> CheckResult {
    let socket = require_vpn_route(ip, port, udp).and_then(|()| {
        probe_socket(udp, VPN_DEVICE).map_err(|err| format!("{VPN_DEVICE}: {err}"))
    });
    match socket {
        Ok(socket) if udp => check_udp(socket.into(), ip, port, timeout),
        Ok(socket) => check_tcp(socket, ip, port, timeout),
        Err(error) => CheckResult {
            ip,
            port,
            udp,
            state: if udp { PortState::OpenOrFiltered } else { PortState::Filtered },
            error: Some(error),
        },
    }
}

fn require_vpn_route(ip: Ipv4Addr, port: u16, udp: bool) -> Result<(), String> {
    let protocol = if udp { "udp" } else { "tcp" };
    let output = match Command::new("ip")
        .args(["-j", "-4", "route", "get", &ip.to_string(), "ipproto", protocol, "dport", &port.to_string()])
        .output()
    {
        Ok(output) => output,
        // The sandbox shares the host's network but may have no iproute2.
        // Even here the socket must bind to the VPN device before it sends.
        Err(err) if err.kind() == ErrorKind::NotFound && setup::in_flatpak() => return Ok(()),
        Err(err) => return Err(format!("ip route get: {err}")),
    };
    if output.status.success() && routes_through_vpn(&output.stdout) {
        return Ok(());
    }
    Err(tr!(
        "No route to {ip} through {VPN_DEVICE}. Check that the VPN is connected.",
        "Não há rota para {ip} por {VPN_DEVICE}. Verifique se a VPN está conectada.",
        "No hay ruta a {ip} por {VPN_DEVICE}. Comprueba que la VPN esté conectada.",
        "Нет маршрута к {ip} через {VPN_DEVICE}. Проверьте подключение к VPN.",
        "Aucune route vers {ip} via {VPN_DEVICE}. Vérifiez la connexion au VPN.",
        "Keine Route zu {ip} über {VPN_DEVICE}. Prüfe, ob das VPN verbunden ist."
    ))
}

fn routes_through_vpn(output: &[u8]) -> bool {
    serde_json::from_slice::<Vec<serde_json::Value>>(output).is_ok_and(|routes| {
        matches!(&routes[..], [route] if route["dev"].as_str() == Some(VPN_DEVICE))
    })
}

fn probe_socket(udp: bool, device: &str) -> io::Result<Socket> {
    let (kind, protocol) = if udp { (Type::DGRAM, Protocol::UDP) } else { (Type::STREAM, Protocol::TCP) };
    let socket = Socket::new(Domain::IPV4, kind, Some(protocol))?;
    // Keep the probe on this interface if the route changes after the lookup.
    socket.bind_device(Some(device.as_bytes()))?;
    Ok(socket)
}

fn check_tcp(socket: Socket, ip: Ipv4Addr, port: u16, timeout: Duration) -> CheckResult {
    let addr = SocketAddrV4::new(ip, port).into();
    match socket.connect_timeout(&addr, timeout) {
        Ok(_) => CheckResult { ip, port, udp: false, state: PortState::Open, error: None },
        Err(err) if err.kind() == ErrorKind::ConnectionRefused => {
            CheckResult { ip, port, udp: false, state: PortState::Closed, error: None }
        }
        Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
            CheckResult { ip, port, udp: false, state: PortState::Filtered, error: None }
        }
        Err(err) => CheckResult {
            ip,
            port,
            udp: false,
            state: PortState::Filtered,
            error: Some(err.to_string()),
        },
    }
}

fn check_udp(socket: UdpSocket, ip: Ipv4Addr, port: u16, timeout: Duration) -> CheckResult {
    let addr = SocketAddrV4::new(ip, port);
    if let Err(err) = socket.connect(addr) {
        return CheckResult {
            ip,
            port,
            udp: true,
            state: PortState::OpenOrFiltered,
            error: Some(err.to_string()),
        };
    }
    let _ = socket.set_read_timeout(Some(timeout));
    // Sending a zero-length datagram avoids corrupting application state while
    // still eliciting ICMP Port Unreachable when the peer rejects the port.
    if let Err(err) = socket.send(&[]) {
        let state = if err.kind() == ErrorKind::ConnectionRefused {
            PortState::Closed
        } else {
            PortState::OpenOrFiltered
        };
        return CheckResult {
            ip,
            port,
            udp: true,
            state,
            error: (state != PortState::Closed).then(|| err.to_string()),
        };
    }
    let mut buf = [0u8; 64];
    match socket.recv(&mut buf) {
        Ok(_) => CheckResult { ip, port, udp: true, state: PortState::Open, error: None },
        Err(err) if err.kind() == ErrorKind::ConnectionRefused => {
            CheckResult { ip, port, udp: true, state: PortState::Closed, error: None }
        }
        Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
            CheckResult { ip, port, udp: true, state: PortState::OpenOrFiltered, error: None }
        }
        Err(err) => CheckResult {
            ip,
            port,
            udp: true,
            state: PortState::OpenOrFiltered,
            error: Some(err.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn route_lookup_requires_a_single_vpn_device() {
        assert!(routes_through_vpn(br#"[{"dev":"radminvpn0"}]"#));
        for invalid in [
            &br#"[{"dev":"eth0"}]"#[..],
            br#"[{"dev":"radminvpn01"}]"#,
            br#"[{"dev":"radminvpn0"},{"dev":"eth0"}]"#,
            br#"[{"dst":"26.0.0.2"}]"#,
            b"[]",
            b"invalid JSON",
        ] {
            assert!(!routes_through_vpn(invalid));
        }
    }

    #[test]
    fn tcp_detects_open_and_closed_ports() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let open_port = listener.local_addr().unwrap().port();
        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let open = check_tcp(probe_socket(false, "lo").unwrap(), Ipv4Addr::LOCALHOST, open_port, Duration::from_millis(500));
        assert_eq!(open.state, PortState::Open);
        assert!(open.error.is_none());

        let closed = check_tcp(probe_socket(false, "lo").unwrap(), Ipv4Addr::LOCALHOST, closed_port, Duration::from_millis(500));
        assert_eq!(closed.state, PortState::Closed);
        assert!(closed.error.is_none());
    }

    #[test]
    fn udp_detects_closed_port_and_reply() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let open_port = server.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 16];
            if let Ok((_, from)) = server.recv_from(&mut buf) {
                let _ = server.send_to(b"ok", from);
            }
        });
        let open = check_udp(probe_socket(true, "lo").unwrap().into(), Ipv4Addr::LOCALHOST, open_port, Duration::from_millis(500));
        handle.join().unwrap();
        assert_eq!(open.state, PortState::Open);

        let unused = UdpSocket::bind("127.0.0.1:0").unwrap();
        let closed_port = unused.local_addr().unwrap().port();
        drop(unused);
        let closed = check_udp(probe_socket(true, "lo").unwrap().into(), Ipv4Addr::LOCALHOST, closed_port, Duration::from_millis(500));
        assert!(matches!(closed.state, PortState::Closed | PortState::OpenOrFiltered));
    }

    #[test]
    fn validates_port_range() {
        assert!(parse_port("0").is_err());
        assert!(parse_port("70000").is_err());
        assert!(parse_port("abc").is_err());
        assert_eq!(parse_port(" 25565 ").unwrap(), 25565);
    }
}
