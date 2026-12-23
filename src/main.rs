mod detect;
mod logs;
mod report;
mod source;
mod store;
mod watch;

use std::io::{self, IsTerminal};
use std::process::ExitCode;

use detect::Detector;
use source::{Source, drain};

const HELP: &str = "\
Vigía lee los logs de nginx y SSH y dice quién te ha atacado y si ha entrado.

Uso:
  vigia scan [--all] <archivo>...        informe de lo que ya ha pasado
  vigia watch [--db <base>] <archivo>... vigila, guarda los incidentes y avisa

  vigia scan /var/log/nginx/access.log /var/log/auth.log

  --all    enseña todas las IP, sin recortar las listas
  --db     dónde guardar los incidentes (por defecto, vigia.db)

Para recibir avisos en Discord, pon la URL del webhook en la variable
VIGIA_DISCORD_WEBHOOK. Reconoce solo el tipo de cada archivo.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let result = match args.split_first() {
        Some((command, rest)) if command == "scan" => scan(rest),
        Some((command, rest)) if command == "watch" => watch(rest),
        _ => Err(HELP.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vigia: {error}");
            ExitCode::from(2)
        }
    }
}

/// Los archivos, sin opciones por medio: un `--al` mal escrito no se toma por un log.
fn paths<'a>(args: impl Iterator<Item = &'a String>) -> Result<Vec<&'a String>, String> {
    let paths: Vec<_> = args.collect();
    match paths.iter().find(|p| p.starts_with('-')) {
        Some(option) => Err(format!("no conozco la opción {option}\n\n{HELP}")),
        None if paths.is_empty() => Err(format!("falta decir qué logs leer\n\n{HELP}")),
        None => Ok(paths),
    }
}

fn scan(args: &[String]) -> Result<(), String> {
    let paths = paths(args.iter().filter(|a| *a != "--all"))?;
    let mut sources = Vec::new();
    for path in paths {
        sources.push(Source::open(path, false).map_err(|e| format!("no puedo leer {path}: {e}"))?);
    }
    let mut detector = Detector::new();
    drain(&mut sources, |event| {
        detector.process(event);
    })?;

    // Mejor parar que dar un «no te han entrado» sin haber entendido el log
    if let Some(s) = sources.iter().find(|s| s.lines > 0 && s.lines == s.skipped) {
        return Err(format!("{} no tiene ninguna línea de nginx ni de sshd que reconozca", s.path));
    }
    for s in &sources {
        println!("{}: {} líneas, {} sin usar", s.path, s.lines, s.skipped);
    }
    let color = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    print!("{}", report::render(&detector, args.iter().any(|a| a == "--all"), color));
    Ok(())
}

fn watch(args: &[String]) -> Result<(), String> {
    let (db, rest) = match args {
        [option, db, rest @ ..] if option == "--db" => (db.as_str(), rest),
        _ => ("vigia.db", args),
    };
    let webhook = std::env::var("VIGIA_DISCORD_WEBHOOK").ok().filter(|url| !url.is_empty());
    if webhook.as_ref().is_some_and(|u| !u.starts_with("https://") && !u.starts_with("http://127.0.0.1:")) {
        return Err("VIGIA_DISCORD_WEBHOOK tiene que empezar por https://".into());
    }
    watch::run(&paths(rest.iter())?, db, webhook.as_deref())
}
