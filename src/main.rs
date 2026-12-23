mod detect;
mod logs;
mod report;

use std::fs::File;
use std::io::{self, BufRead, BufReader, IsTerminal};
use std::process::ExitCode;

use detect::Detector;
use logs::Event;

const HELP: &str = "\
Vigía lee los logs de nginx y SSH y dice quién te ha atacado y si ha entrado.

Uso: vigia scan [--all] <archivo>...

  vigia scan /var/log/nginx/access.log /var/log/auth.log
  --all    enseña todas las IP, sin recortar las listas

Reconoce solo el tipo de cada archivo. Con systemd: journalctl -u ssh > ssh.log";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let all = args.iter().any(|a| a == "--all");
    let paths: Vec<&String> = args.iter().skip(1).filter(|a| *a != "--all").collect();
    if args.first().is_none_or(|a| a != "scan") || paths.is_empty() || paths.iter().any(|p| p.starts_with('-')) {
        let asked = args.iter().any(|a| a == "--help" || a == "-h");
        if asked {
            println!("{HELP}")
        } else {
            eprintln!("{HELP}")
        }
        return if asked { ExitCode::SUCCESS } else { ExitCode::from(2) };
    }

    // Mejor parar que dar un «no te han entrado» sin haber leído todo
    match scan(&paths) {
        Ok(detector) => {
            let color = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
            print!("{}", report::render(&detector, all, color));
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("vigia: {error}");
            ExitCode::from(2)
        }
    }
}

struct Source<'a> {
    path: &'a str,
    reader: BufReader<File>,
    next: Option<Event>,
    lines: u64,
    skipped: u64,
}

impl Source<'_> {
    fn advance(&mut self) -> io::Result<()> {
        let mut raw = Vec::new();
        loop {
            raw.clear();
            if self.reader.read_until(b'\n', &mut raw)? == 0 {
                self.next = None;
                return Ok(());
            }
            self.lines += 1;
            self.next = logs::parse(String::from_utf8_lossy(&raw).trim_end_matches(['\r', '\n']));
            if self.next.is_some() {
                return Ok(());
            }
            self.skipped += 1;
        }
    }
}

/// Mezcla los archivos por hora sin cargarlos en memoria.
// ponytail: da por hecho que cada archivo ya está en orden, como los escriben nginx y syslog.
fn scan(paths: &[&String]) -> Result<Detector, String> {
    let mut sources = Vec::new();
    for path in paths {
        let fail = |e: io::Error| format!("no puedo leer {path}: {e}");
        let reader = BufReader::new(File::open(path).map_err(fail)?);
        let mut source = Source { path, reader, next: None, lines: 0, skipped: 0 };
        source.advance().map_err(fail)?;
        sources.push(source);
    }

    let mut detector = Detector::new();
    while let Some(source) =
        sources.iter_mut().filter(|s| s.next.is_some()).min_by_key(|s| s.next.as_ref().map(|e| e.ts))
    {
        if let Some(event) = source.next.take() {
            detector.process(&event);
        }
        source.advance().map_err(|e| format!("no puedo leer {}: {e}", source.path))?;
    }

    for s in &sources {
        if s.lines > 0 && s.lines == s.skipped {
            return Err(format!("{} no tiene ninguna línea de nginx ni de sshd que reconozca", s.path));
        }
        println!("{}: {} líneas, {} sin usar", s.path, s.lines, s.skipped);
    }
    Ok(detector)
}
