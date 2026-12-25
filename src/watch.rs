//! `vigia watch`: sigue los logs, guarda los incidentes y avisa de los que importan.

use std::collections::HashSet;
use std::thread::sleep;
use std::time::{Duration, Instant};

use chrono::{Days, Utc};
use serde_json::json;

use crate::detect::{Detector, Verdict};
use crate::lang::Lang;
use crate::report;
use crate::source::{Source, cannot_read, drain};
use crate::store::{OPEN_DAYS, Store};
use crate::web;

const POLL: Duration = Duration::from_secs(1);
/// Entre avisos, salvo que alguien haya entrado.
const QUIET: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const MAX_HOSTS: usize = 50_000;
/// Discord admite 2000 caracteres por mensaje.
const MAX_MESSAGE: usize = 1900;

pub fn run(
    paths: &[&String],
    db: &str,
    web_port: Option<u16>,
    webhook: Option<&str>,
    lang: Lang,
) -> Result<(), String> {
    let db_error = |e: rusqlite::Error| format!("{} {db}: {e}", lang.t("base de datos", "database"));
    let mut store = Store::open(db).map_err(db_error)?;
    let mut detector = Detector::new();
    detector.hosts = store.open_hosts().map_err(db_error)?;
    let mut sources = Vec::new();
    for path in paths {
        let source = match store.position(path).map_err(db_error)? {
            Some((id, pos)) => Source::resume(path, id, pos),
            None => Source::open(path, true),
        };
        sources.push(source.map_err(|e| cannot_read(lang, path, &e))?);
    }
    let (files, discord) = (sources.len(), webhook.is_some());
    match lang {
        Lang::Es => println!(
            "Vigilando {files} archivos. Avisos a Discord: {}.",
            if discord { "sí" } else { "no (falta VIGIA_DISCORD_WEBHOOK)" }
        ),
        Lang::En => println!(
            "Watching {files} files. Discord alerts: {}.",
            if discord { "on" } else { "off (VIGIA_DISCORD_WEBHOOK is not set)" }
        ),
    }

    if let Some(port) = web_port {
        let logs = paths.iter().map(|p| p.to_string()).collect();
        let address = web::start(port, db, detector.authors.clone(), logs, lang)?;
        println!("{}: http://{address}", lang.t("Panel", "Dashboard"));
    }

    let mut notifier = Notifier { webhook, last_try: None, failed: false, lang };
    let mut cleaned: Option<Instant> = None;
    let mut warned = HashSet::new();
    loop {
        let mut changed = HashSet::new();
        drain(&mut sources, lang, |event| changed.extend(detector.process(event)))?;
        store.save(detector.hosts.iter_mut().filter(|(ip, _)| changed.contains(*ip)), &sources).map_err(db_error)?;

        // Vigilar un log que no se entiende es peor que no vigilar nada
        for s in sources.iter().filter(|s| s.lines > 0 && s.lines == s.skipped) {
            if warned.insert(s.path.clone()) {
                match lang {
                    Lang::Es => {
                        eprintln!("vigia: aviso: en {} no hay ninguna línea de nginx ni de sshd que reconozca", s.path)
                    }
                    Lang::En => eprintln!("vigia: warning: {} has no nginx or sshd lines that I recognise", s.path),
                }
            }
        }

        let told = notifier.run(&mut detector);
        if !told.is_empty() {
            store.save(detector.hosts.iter_mut().filter(|(ip, _)| told.contains(*ip)), &sources).map_err(db_error)?;
        }

        if cleaned.is_none_or(|t| t.elapsed() > HOUR) || detector.hosts.len() > MAX_HOSTS {
            forget(&mut detector);
            store.purge().map_err(db_error)?;
            cleaned = Some(Instant::now());
        }
        for s in &mut sources {
            s.check_rotation().map_err(|e| cannot_read(lang, &s.path, &e))?;
        }
        sleep(POLL);
    }
}

/// Saca de la memoria lo antiguo; en la base de datos sigue estando.
fn forget(detector: &mut Detector) {
    let limit = Utc::now() - Days::new(OPEN_DAYS);
    detector.hosts.retain(|_, h| h.last >= limit);
    if detector.hosts.len() > MAX_HOSTS {
        let mut times: Vec<_> = detector.hosts.values().map(|h| h.last).collect();
        times.sort_unstable();
        // Deja sitio de sobra para no repetir esto a cada vuelta
        let cut = times[times.len() - MAX_HOSTS / 2];
        detector.hosts.retain(|_, h| h.last > cut);
    }
}

struct Notifier<'a> {
    webhook: Option<&'a str>,
    last_try: Option<Instant>,
    failed: bool,
    lang: Lang,
}

impl Notifier<'_> {
    /// Avisa de los incidentes que han empeorado y devuelve sus IP. Si falla, lo intenta más tarde.
    fn run(&mut self, detector: &mut Detector) -> HashSet<String> {
        let mut pending: Vec<_> = detector
            .hosts
            .iter()
            .filter_map(|(ip, h)| Some((h.verdict()?, ip.clone())))
            .filter(|(v, ip)| *v >= Verdict::Review && Some(*v) > detector.hosts[ip].told)
            .collect();
        pending.sort_by(|a, b| b.cmp(a));
        let Some((worst, _)) = pending.first() else { return HashSet::new() };
        let urgent = *worst == Verdict::Access && !self.failed;
        if !urgent && self.last_try.is_some_and(|t| t.elapsed() < QUIET) {
            return HashSet::new();
        }

        let message = message(detector, &pending, self.lang);
        self.last_try = Some(Instant::now());
        if !self.failed {
            println!("{message}");
        }
        if let Some(url) = self.webhook
            && let Err(error) = send(url, &message)
        {
            // El error no puede llevar la URL: quien la tenga puede escribir en el canal
            let problem = self.lang.t("no he podido avisar a Discord", "could not alert Discord");
            eprintln!("vigia: {problem}: {}", error.replace(url, "<webhook>"));
            self.failed = true;
            return HashSet::new();
        }
        self.failed = false;
        for (verdict, ip) in &pending {
            if let Some(host) = detector.hosts.get_mut(ip) {
                host.told = Some(*verdict);
            }
        }
        pending.into_iter().map(|(_, ip)| ip).collect()
    }
}

/// Con pocos incidentes, los cuenta enteros; con muchos (la primera vez, por ejemplo), los resume.
fn message(detector: &Detector, pending: &[(Verdict, String)], lang: Lang) -> String {
    let mut out = String::new();
    if pending.len() > 3 {
        let access = pending.iter().filter(|p| p.0 == Verdict::Access).count();
        let review = pending.len() - access;
        out = match lang {
            Lang::Es => format!("{access} con acceso · {review} por revisar\n"),
            Lang::En => format!("{access} got in · {review} to review\n"),
        };
        for (verdict, ip) in pending.iter().take(20) {
            out += &format!("{}  {}\n", report::label(*verdict, lang), lang.ip(ip));
        }
        if pending.len() > 20 {
            out += &format!("… {} {} {}\n", lang.t("y", "and"), pending.len() - 20, lang.t("más", "more"));
        }
    } else {
        for (verdict, ip) in pending {
            out += &report::incident(*verdict, ip, &detector.hosts[ip], false, lang);
        }
    }
    // Los resúmenes no nombran ninguna regla; el resto cita a sus autores, y eso no se recorta
    let shown = pending.iter().filter(|_| pending.len() <= 3).map(|(_, ip)| &detector.hosts[ip]);
    let credits = report::credits(detector, shown, lang);
    // En UTF-16 un emoji cuenta doble: por si Discord cuenta así, que un atacante no pueda
    // provocar que rechace el aviso
    let mut room = MAX_MESSAGE.saturating_sub(credits.encode_utf16().count());
    let fits = |c: &char| {
        let left = room.checked_sub(c.len_utf16());
        room = left.unwrap_or(0);
        left.is_some()
    };
    let cut: String = out.chars().take_while(fits).collect();
    if cut.len() < out.len() {
        out = cut + "…\n";
    }
    out += &credits;
    out.trim().to_string()
}

fn send(url: &str, message: &str) -> Result<(), String> {
    // Dentro de un bloque de código Discord no interpreta enlaces ni formato; sin acentos
    // graves, el texto del atacante no puede cerrarlo. Tampoco puede mencionar a nadie.
    let body = json!({
        "content": format!("```\n{}\n```", message.replace('`', "'")),
        "allowed_mentions": { "parse": [] },
    });
    ureq::post(url)
        .config()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .header("Content-Type", "application/json")
        .send(body.to_string())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::parse;

    #[test]
    fn si_discord_falla_no_lo_da_por_avisado() {
        let mut detector = Detector::new();
        let line = r#"203.0.113.40 - - [23/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 200 5 "-" "-""#;
        detector.process(&parse(line).unwrap());

        // En el puerto 1 no escucha nadie
        let mut notifier =
            Notifier { webhook: Some("http://127.0.0.1:1/x"), last_try: None, failed: false, lang: Lang::Es };
        assert!(notifier.run(&mut detector).is_empty());
        assert_eq!(detector.hosts["203.0.113.40"].told, None);

        let mut notifier = Notifier { webhook: None, last_try: None, failed: true, lang: Lang::Es };
        assert_eq!(notifier.run(&mut detector).len(), 1);
        assert_eq!(detector.hosts["203.0.113.40"].told, Some(Verdict::Review));
        notifier.last_try = None;
        assert!(notifier.run(&mut detector).is_empty());
    }

    #[test]
    fn muchos_incidentes_se_resumen_en_un_mensaje() {
        let mut detector = Detector::new();
        for n in 0..200 {
            let line = format!(r#"203.0.113.{n} - - [23/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 200 5 "-" "-""#);
            detector.process(&parse(&line).unwrap());
        }
        let pending: Vec<_> = detector.hosts.keys().map(|ip| (Verdict::Review, ip.clone())).collect();
        let text = message(&detector, &pending, Lang::Es);
        assert!(text.starts_with("0 con acceso · 200 por revisar"), "{text}");
        assert!(text.ends_with("… y 180 más"), "{text}");
        assert!(text.chars().count() < 2000);
        let text = message(&detector, &pending, Lang::En);
        assert!(text.starts_with("0 got in · 200 to review") && text.ends_with("… and 180 more"), "{text}");
    }

    #[test]
    fn el_atacante_no_puede_alargar_el_mensaje_ni_tapar_a_los_autores() {
        let mut detector = Detector::new();
        for n in 0..3 {
            for attack in ["id=1 UNION SELECT ", "q=<script>", "f=../../../../etc/passwd", "x=${jndi:ldap://"] {
                let uri = format!("/?{attack}{}", "😀".repeat(200)).replace(' ', "%20");
                let line =
                    format!(r#"203.0.113.{n} - - [23/Dec/2026:10:00:00 +0000] "GET {uri} HTTP/1.1" 200 5 "-" "-""#);
                detector.process(&parse(&line).unwrap());
            }
        }
        let pending: Vec<_> = detector.hosts.keys().map(|ip| (Verdict::Review, ip.clone())).collect();
        let text = message(&detector, &pending, Lang::Es);
        assert!(text.encode_utf16().count() < 1980, "{}", text.encode_utf16().count());
        assert!(text.contains("SigmaHQ") && text.contains("Saw Win Naung"), "{text}");
    }
}
