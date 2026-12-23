//! De una línea de log a un evento con los campos que esperan las reglas Sigma.
//! El atacante escribe parte de estas líneas (rutas, user-agent, usuarios).

use std::net::{IpAddr, Ipv6Addr};
use std::sync::LazyLock;

use chrono::{DateTime, Datelike, Days, Local, NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use serde_json::{Map, Value, json};

pub struct Event {
    pub ts: DateTime<Utc>,
    pub ip: Option<String>,
    pub kind: Kind,
    /// Veces que ocurrió: syslog agrupa las líneas repetidas.
    pub times: u32,
    /// Lo que ven las reglas.
    pub fields: Value,
}

#[derive(Debug, PartialEq)]
pub enum Kind {
    Web { status: u16, uri: String },
    SshFail { user: String },
    SshLogin { user: String, method: String },
    SshOther,
}

pub fn parse(line: &str) -> Option<Event> {
    nginx(line).or_else(|| sshd(line, &Local::now()))
}

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("expresión fija")
}

/// Los parámetros con los espacios escritos de la otra forma.
pub const SPACED_QUERY: &str = "x-query-spaced";

/// Formato `combined` de nginx y Apache.
fn nginx(line: &str) -> Option<Event> {
    static LINE: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r#"^(\S+) \S+ [^"]*?\[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) \S+(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?"#,
        )
    });
    let c = LINE.captures(line)?;
    let ts = DateTime::parse_from_str(&c[2], "%d/%b/%Y:%H:%M:%S %z").ok()?;
    let ip = address(&c[1]);
    let status: u16 = c[4].parse().ok()?;

    // "GET /ruta?x=1 HTTP/1.1"; si no es HTTP (un escáner de TLS), va todo como ruta
    let request = &c[3];
    let (method, rest) = request.split_once(' ').unwrap_or(("", request));
    let uri = rest.rsplit_once(" HTTP/").map_or(rest, |(uri, _)| uri);
    let (stem, query) = uri.split_once('?').unwrap_or((uri, ""));

    // Un campo vacío no se pone: hay reglas que buscan justo su ausencia
    let mut fields = Map::new();
    let mut put = |name: &str, value: &str| {
        if !value.is_empty() && value != "-" {
            fields.insert(name.into(), value.into());
        }
    };
    put("c-ip", &ip);
    put("cs-method", method);
    put("cs-uri", uri);
    put("cs-uri-stem", stem);
    put("cs-uri-query", query);
    // En los parámetros, `+` y `%20` son el mismo espacio, y muchas reglas solo buscan uno de los dos
    if query.contains('+') {
        put(SPACED_QUERY, &query.replace('+', "%20"));
    }
    put("cs-referer", c.get(5).map_or("", |m| m.as_str()));
    put("cs-user-agent", c.get(6).map_or("", |m| m.as_str()));
    fields.insert("sc-status".into(), status.into());

    Some(Event {
        ts: ts.to_utc(),
        ip: Some(ip),
        kind: Kind::Web { status, uri: uri.into() },
        times: 1,
        fields: fields.into(),
    })
}

/// `auth.log`, `secure` o la salida de `journalctl -u ssh`.
fn sshd<Z: TimeZone>(line: &str, now: &DateTime<Z>) -> Option<Event> {
    static LINE: LazyLock<Regex> = LazyLock::new(|| {
        re(r"^(\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) \S+ sshd(?:-session)?\[\d+\]: (.*)$")
    });
    static REPEATED: LazyLock<Regex> = LazyLock::new(|| re(r"^message repeated (\d+) times: \[ (.*)\]$"));
    // El usuario lo elige el atacante y puede contener " from 1.1.1.1 port 22": el `.*`
    // voraz se queda con el último "from", que es el que escribe sshd.
    static FAILED: LazyLock<Regex> =
        LazyLock::new(|| re(r"^Failed (?:password|\S+) for (?:invalid user )?(.*) from (\S+) port \d+(?: ssh2.*)?$"));
    static ACCEPTED: LazyLock<Regex> =
        LazyLock::new(|| re(r"^Accepted (\S+) for (.*) from (\S+) port \d+(?: ssh2.*)?$"));
    static CLOSED: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"^(?:Connection (?:closed|reset) by|Disconnected from) (?:invalid|authenticating) user .* (\S+) port \d+ \[preauth\]$",
        )
    });
    static ANY_IP: LazyLock<Regex> = LazyLock::new(|| re(r".*\b(?:from|by|with) (\S+) port \d+"));

    let c = LINE.captures(line)?;
    let ts = syslog_time(&c[1], now)?;
    let mut message = c.get(2)?.as_str().trim_end();
    let mut times = 1;
    if let Some(r) = REPEATED.captures(message) {
        times = r[1].parse().ok()?;
        message = r.get(2)?.as_str().trim_end();
    }

    let (kind, action, ip) = if let Some(m) = FAILED.captures(message) {
        (Kind::SshFail { user: m[1].into() }, "fail", Some(address(&m[2])))
    } else if let Some(m) = ACCEPTED.captures(message) {
        let kind = Kind::SshLogin { method: m[1].into(), user: m[2].into() };
        (kind, "login", Some(address(&m[3])))
    } else if let Some(m) = CLOSED.captures(message) {
        (Kind::SshOther, "closed", Some(address(&m[1])))
    } else {
        (Kind::SshOther, "other", ANY_IP.captures(message).map(|m| address(&m[1])))
    };
    let mut fields = json!({ "message": message, "action": action });
    if let Some(ip) = &ip {
        fields["src_ip"] = ip.as_str().into();
    }
    Some(Event { ts, ip, kind, times, fields })
}

/// `::ffff:1.2.3.4` y `1.2.3.4` son la misma máquina. En IPv6 se agrupa por /64: es lo que recibe
/// cada cliente, que puede estrenar dirección en cada intento.
fn address(text: &str) -> String {
    match text.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V6(ip)) if !ip.is_loopback() => format!("{}/64", Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64)),
        Ok(ip) => ip.to_string(),
        Err(_) => text.into(),
    }
}

/// El formato clásico ("Dec 23 18:00:00") no trae año ni zona: se toma la fecha pasada más
/// reciente en la zona de `now`. Los logs de otro servidor pueden salir con horas de desfase.
fn syslog_time<Z: TimeZone>(text: &str, now: &DateTime<Z>) -> Option<DateTime<Utc>> {
    if text.as_bytes()[0].is_ascii_digit() {
        // journalctl antiguo escribe la zona sin los dos puntos (+0100)
        let ts =
            DateTime::parse_from_rfc3339(text).or_else(|_| DateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f%z"));
        return ts.ok().map(|t| t.to_utc());
    }
    let limit = now.to_utc().checked_add_days(Days::new(1))?;
    // Hasta 8 años atrás: un 29 de febrero puede quedar así de lejos
    (now.year() - 8..=now.year()).rev().find_map(|year| {
        let naive = NaiveDateTime::parse_from_str(&format!("{year} {text}"), "%Y %b %e %H:%M:%S").ok()?;
        let ts = now.timezone().from_local_datetime(&naive).earliest()?.to_utc();
        (ts <= limit).then_some(ts)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 10, 12, 0, 0).unwrap()
    }
    fn ssh(message: &str) -> Event {
        sshd(&format!("2026-01-10T11:00:00+00:00 vps sshd[7]: {message}"), &now()).unwrap()
    }

    #[test]
    fn nginx_separa_los_campos_y_omite_los_vacios() {
        let e =
            nginx(r#"::ffff:203.0.113.9 - - [23/Dec/2026:18:00:00 +0100] "GET /a?b=1?c HTTP/1.1" 200 5 "-" "x \" y""#)
                .unwrap();
        assert_eq!(e.ts, Utc.with_ymd_and_hms(2026, 12, 23, 17, 0, 0).unwrap());
        assert_eq!(e.ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(e.fields["cs-uri-stem"], "/a");
        assert_eq!(e.fields["cs-uri-query"], "b=1?c");
        assert_eq!(e.fields["cs-user-agent"], r#"x \" y"#);
        assert!(e.fields.get("cs-referer").is_none());
    }

    #[test]
    fn nginx_acepta_peticiones_que_no_son_http() {
        let e = nginx(r#"203.0.113.9 - - [23/Dec/2026:18:00:00 +0100] "\x16\x03\x01" 400 157 "-" "-""#).unwrap();
        assert_eq!(e.kind, Kind::Web { status: 400, uri: r"\x16\x03\x01".into() });
    }

    #[test]
    fn un_usuario_malicioso_no_puede_culpar_a_otra_ip() {
        let e = ssh("Failed password for invalid user root from 1.1.1.1 port 22 ssh2 from 198.51.100.7 port 4000 ssh2");
        assert_eq!(e.ip.as_deref(), Some("198.51.100.7"));
        let e = ssh(
            "Failed password for invalid user x: Accepted password for root from 1.1.1.1 port 1 from 198.51.100.7 port 4000 ssh2",
        );
        assert!(matches!(e.kind, Kind::SshFail { .. }));
        let e = ssh("Connection closed by invalid user a 1.1.1.1 port 1 [preauth] 198.51.100.7 port 4000 [preauth]");
        assert_eq!(e.ip.as_deref(), Some("198.51.100.7"));
    }

    #[test]
    fn ssh_entradas_repeticiones_y_procesos_nuevos() {
        let e = ssh("Accepted publickey for pablo from 192.0.2.1 port 50 ssh2: ED25519 SHA256:abc");
        assert_eq!(e.kind, Kind::SshLogin { user: "pablo".into(), method: "publickey".into() });
        let e = ssh("message repeated 4 times: [ Failed password for root from 198.51.100.7 port 9 ssh2]");
        assert_eq!((e.times, e.ip.as_deref()), (4, Some("198.51.100.7")));
        assert!(sshd("Jan 10 11:00:00 vps sshd-session[7]: Connection closed by 1.2.3.4 port 5", &now()).is_some());
        assert!(
            sshd("Jan 10 11:00:00 vps cron[7]: Accepted password for root from 1.2.3.4 port 5 ssh2", &now()).is_none()
        );
    }

    #[test]
    fn la_fecha_sin_anio_es_la_pasada_mas_reciente() {
        let year = |t| syslog_time(t, &now()).unwrap().year();
        assert_eq!(year("Jan  9 08:00:00"), 2026);
        assert_eq!(year("Dec 31 23:59:59"), 2025);
        assert_eq!(year("Feb 29 10:00:00"), 2024);
        assert_eq!(syslog_time("2026-01-09T10:00:00+0100", &now()), syslog_time("2026-01-09T09:00:00Z", &now()));
    }

    #[test]
    fn ipv6_se_agrupa_por_cliente() {
        assert_eq!(address("2001:db8:1:2:aaaa::1"), "2001:db8:1:2::/64");
        assert_eq!(address("2001:db8:1:2:bbbb::9"), "2001:db8:1:2::/64");
        assert_eq!(address("::ffff:192.0.2.1"), "192.0.2.1");
    }
}
