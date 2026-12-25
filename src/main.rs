mod detect;
mod lang;
mod logs;
mod report;
mod source;
mod store;
mod watch;
mod web;

use std::io::{self, IsTerminal};
use std::process::ExitCode;

use detect::Detector;
use lang::Lang;
use source::{Source, cannot_read, drain};

const HELP_ES: &str = "\
Vigía lee los logs de nginx y SSH y dice quién te ha atacado y si ha entrado.

Uso:
  vigia scan [--all] <archivo>...        informe de lo que ya ha pasado
  vigia watch [--db <base>] [--web <puerto>] <archivo>...
                                         vigila, guarda los incidentes y avisa

  vigia scan /var/log/nginx/access.log /var/log/auth.log

  --all    enseña todas las IP, sin recortar las listas
  --db     dónde guardar los incidentes (por defecto, vigia.db)
  --web    abre un panel en http://127.0.0.1:<puerto>, solo desde este equipo
  --lang   es o en (por defecto, el idioma del sistema)

Para recibir avisos en Discord, pon la URL del webhook en la variable
VIGIA_DISCORD_WEBHOOK. Reconoce solo el tipo de cada archivo.";

const HELP_EN: &str = "\
Vigía reads your nginx and SSH logs and tells you who attacked you and whether they got in.

Usage:
  vigia scan [--all] <file>...           report on what has already happened
  vigia watch [--db <database>] [--web <port>] <file>...
                                         keeps watch, stores incidents and alerts you

  vigia scan /var/log/nginx/access.log /var/log/auth.log

  --all    shows every IP, without trimming the lists
  --db     where to store the incidents (vigia.db by default)
  --web    opens a dashboard at http://127.0.0.1:<port>, only from this machine
  --lang   es or en (the system language by default)

To get alerts on Discord, put the webhook URL in the VIGIA_DISCORD_WEBHOOK
variable. The type of each file is detected automatically.";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let lang = match language(&mut args) {
        Ok(lang) => lang,
        Err(error) => {
            eprintln!("vigia: {error}");
            return ExitCode::from(2);
        }
    };
    let help = lang.t(HELP_ES, HELP_EN);
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{help}");
        return ExitCode::SUCCESS;
    }
    let result = match args.split_first() {
        Some((command, rest)) if command == "scan" => scan(rest, lang),
        Some((command, rest)) if command == "watch" => watch(rest, lang),
        _ => Err(help.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vigia: {error}");
            ExitCode::from(2)
        }
    }
}

/// Saca `--lang` de los argumentos, esté donde esté.
fn language(args: &mut Vec<String>) -> Result<Lang, String> {
    let Some(at) = args.iter().position(|a| a == "--lang") else { return Ok(Lang::from_env()) };
    let lang = match args.get(at + 1).map(String::as_str) {
        Some("es") => Lang::Es,
        Some("en") => Lang::En,
        _ => return Err(Lang::from_env().t("--lang admite es o en", "--lang takes es or en").into()),
    };
    args.drain(at..at + 2);
    Ok(lang)
}

/// Los archivos, sin opciones por medio: un `--al` mal escrito no se toma por un log.
fn paths<'a>(args: impl Iterator<Item = &'a String>, lang: Lang) -> Result<Vec<&'a String>, String> {
    let help = lang.t(HELP_ES, HELP_EN);
    let paths: Vec<_> = args.collect();
    match paths.iter().find(|p| p.starts_with('-')) {
        Some(option) => Err(format!("{} {option}\n\n{help}", lang.t("no conozco la opción", "unknown option"))),
        None if paths.is_empty() => {
            Err(format!("{}\n\n{help}", lang.t("falta decir qué logs leer", "tell me which logs to read")))
        }
        None => Ok(paths),
    }
}

fn scan(args: &[String], lang: Lang) -> Result<(), String> {
    let paths = paths(args.iter().filter(|a| *a != "--all"), lang)?;
    let mut sources = Vec::new();
    for path in paths {
        sources.push(Source::open(path, false).map_err(|e| cannot_read(lang, path, &e))?);
    }
    let mut detector = Detector::new();
    drain(&mut sources, lang, |event| {
        detector.process(event);
    })?;

    // Mejor parar que dar un «no te han entrado» sin haber entendido el log
    if let Some(s) = sources.iter().find(|s| s.lines > 0 && s.lines == s.skipped) {
        let problem = lang.t(
            "no tiene ninguna línea de nginx ni de sshd que reconozca",
            "has no nginx or sshd lines that I recognise",
        );
        return Err(format!("{} {problem}", s.path));
    }
    for s in &sources {
        println!(
            "{}: {} {}, {} {}",
            s.path,
            s.lines,
            lang.t("líneas", "lines"),
            s.skipped,
            lang.t("sin usar", "unused")
        );
    }
    let color = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    print!("{}", report::render(&detector, args.iter().any(|a| a == "--all"), color, lang));
    Ok(())
}

fn watch(args: &[String], lang: Lang) -> Result<(), String> {
    let (mut db, mut port, mut rest) = ("vigia.db", None, args);
    while let [option, value, others @ ..] = rest {
        match option.as_str() {
            "--db" => db = value,
            "--web" => {
                port =
                    Some(value.parse().map_err(|_| format!("{value} {}", lang.t("no es un puerto", "is not a port")))?)
            }
            _ => break,
        }
        rest = others;
    }
    let webhook = std::env::var("VIGIA_DISCORD_WEBHOOK").ok().filter(|url| !url.is_empty());
    if webhook.as_ref().is_some_and(|u| !u.starts_with("https://") && !u.starts_with("http://127.0.0.1:")) {
        return Err(lang
            .t("VIGIA_DISCORD_WEBHOOK tiene que empezar por https://", "VIGIA_DISCORD_WEBHOOK must start with https://")
            .into());
    }
    watch::run(&paths(rest.iter(), lang)?, db, port, webhook.as_deref(), lang)
}
