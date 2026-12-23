//! El informe de la terminal.

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::fmt::Write;

use chrono::{DateTime, Local, Utc};

use crate::detect::{Detector, Host, Verdict};

const SHORT_LIST: usize = 15;

pub fn render(detector: &Detector, all: bool, color: bool) -> String {
    let paint = |code, text| paint(color, code, text);
    let mut hosts: Vec<(Verdict, &String, &Host)> =
        detector.hosts.iter().filter_map(|(ip, h)| Some((h.verdict()?, ip, h))).collect();
    hosts.sort_by_key(|(verdict, ip, h)| (Reverse(*verdict), Reverse(volume(h)), *ip));
    let total = |v| hosts.iter().filter(|h| h.0 == v).count();
    let (access, review, attempts) = (total(Verdict::Access), total(Verdict::Review), total(Verdict::Attempt));

    let mut out = String::new();
    let answer = if access > 0 {
        paint("1;31", "Sí: alguien que atacaba SSH consiguió entrar.")
    } else if review > 0 {
        paint("1;33", "No consta que hayan entrado, pero hay cosas que mirar.")
    } else {
        paint("1;32", "No consta en estos logs.")
    };
    let _ = writeln!(out, "\n¿Me han entrado? {answer}");
    let _ = writeln!(out, "{access} con acceso · {review} por revisar · {attempts} solo intentos");

    // Los accesos conseguidos salen siempre; el resto se recorta
    let detailed = if all { access + review } else { access + review.min(SHORT_LIST) };
    for (verdict, ip, host) in hosts.iter().take(detailed) {
        out += &incident(*verdict, ip, host, color);
    }
    if access + review > detailed {
        let hidden = access + review - detailed;
        let _ = writeln!(out, "\n… y {hidden} más por revisar (--all para verlos)");
    }

    if attempts > 0 {
        let _ = writeln!(out, "\n{}", paint("1", "SOLO INTENTOS"));
        let shown = if all { attempts } else { SHORT_LIST };
        for (_, ip, host) in hosts.iter().filter(|h| h.0 == Verdict::Attempt).take(shown) {
            let titles: Vec<_> = host.alerts.keys().map(String::as_str).collect();
            let _ = writeln!(out, "  {:<16} {}", clean(ip, 45), titles.join(", "));
        }
        if attempts > shown {
            let _ = writeln!(out, "  … y {} más (--all para verlos)", attempts - shown);
        }
    }

    // Quien robó una clave o la adivinó desde otra IP solo se ve aquí
    let mut logins: Vec<_> = detector
        .hosts
        .iter()
        .filter(|(_, h)| h.entered.is_none())
        .flat_map(|(ip, h)| h.logins.iter().map(move |l| (l.first, ip, l)))
        .collect();
    logins.sort_by_key(|(first, ip, _)| (*first, *ip));
    if !logins.is_empty() {
        let _ = writeln!(out, "\n{}", paint("1", "OTROS ACCESOS SSH (comprueba que los reconoces)"));
        for (_, ip, l) in logins {
            let _ =
                writeln!(out, "  {:<16} {} ({}) ×{}", clean(ip, 45), clean(&l.user, 32), clean(&l.method, 32), l.count);
        }
    }

    out + &credits(detector, hosts.iter().map(|h| h.2))
}

/// Los autores de las reglas de SigmaHQ que han saltado: su licencia pide citarlos en cada aviso.
pub fn credits<'a>(detector: &Detector, hosts: impl Iterator<Item = &'a Host>) -> String {
    let authors: BTreeSet<_> = hosts
        .flat_map(|h| h.alerts.keys())
        .filter_map(|title| Some((title, detector.authors.get(title)?)))
        .filter(|(_, author)| *author != "Pablo Climent")
        .collect();
    let mut out = String::new();
    if !authors.is_empty() {
        let _ = writeln!(out, "\nReglas de SigmaHQ (github.com/SigmaHQ/sigma, licencia DRL 1.1):");
        for (title, author) in authors {
            let _ = writeln!(out, "  {title} — {author}");
        }
    }
    out
}

pub fn label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Access => "ACCESO CONSEGUIDO",
        Verdict::Review => "POR REVISAR",
        Verdict::Attempt => "SOLO INTENTOS",
    }
}

/// Un incidente con su cronología.
pub fn incident(verdict: Verdict, ip: &str, host: &Host, color: bool) -> String {
    let code = if verdict == Verdict::Access { "1;31" } else { "1;33" };
    let mut out = format!("\n{}  {}\n", paint(color, code, label(verdict)), clean(ip, 45));
    for (_, line) in timeline(host) {
        let _ = writeln!(out, "  {line}");
    }
    out
}

fn paint(color: bool, code: &str, text: &str) -> String {
    if color { format!("\x1b[{code}m{text}\x1b[0m") } else { text.into() }
}

fn volume(host: &Host) -> u64 {
    host.failures + host.alerts.values().map(|a| a.count).sum::<u64>()
}

fn timeline(host: &Host) -> Vec<(DateTime<Utc>, String)> {
    let mut lines = Vec::new();
    for (title, alert) in &host.alerts {
        let mut line = format!("{}  {title}", time(alert.first));
        if let Some(technique) = &alert.technique {
            let _ = write!(line, " [{technique}]");
        }
        if alert.count > 1 {
            let _ = write!(line, " ×{}", alert.count);
        }
        let detail = match &alert.answered {
            Some((status, uri)) => format!("respondió {status} a {}", clean(uri, 100)),
            None => clean(&alert.sample, 100),
        };
        if !detail.is_empty() {
            let _ = write!(line, "\n                  {detail}");
        }
        lines.push((alert.first, line));
    }
    if let Some((ts, user, method)) = &host.entered {
        lines.push((*ts, format!("{}  ENTRÓ por SSH como «{}» ({})", time(*ts), clean(user, 32), clean(method, 32))));
    }
    lines.sort_by_key(|(ts, _)| *ts);
    if host.failures > 0 {
        let users: Vec<_> = host.users.iter().map(|u| clean(u, 32)).collect();
        let more = if host.more_users { "…" } else { "" };
        let last = lines.last().map_or_else(Utc::now, |l| l.0);
        lines.push((last, format!("{} contraseñas falladas; usuarios: {}{more}", host.failures, users.join(", "))));
    }
    lines
}

fn time(ts: DateTime<Utc>) -> String {
    ts.with_timezone(&Local).format("%d/%m %H:%M:%S").to_string()
}

/// Lo que viene del log lo escribe el atacante: sin caracteres de control (podrían borrar o
/// falsear la pantalla), sin los que invierten el texto y con un largo máximo.
fn clean(text: &str, max: usize) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    let mut out: String = text.chars().take(max).map(|c| if hidden(c) { '�' } else { c }).collect();
    if text.chars().nth(max).is_some() {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::clean;

    #[test]
    fn el_atacante_no_controla_la_pantalla() {
        assert_eq!(clean("a\x1b[2Jb\rc\u{202e}d", 50), "a�[2Jb�c�d");
        assert_eq!(clean("ñandú", 3), "ñan…");
    }
}
