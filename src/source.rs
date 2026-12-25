//! Un archivo de log: se lee de una vez (`scan`) o se sigue mientras crece (`watch`).

use std::fs::{self, File, Metadata};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom};

use crate::lang::Lang;
use crate::logs::{self, Event};

pub struct Source {
    pub path: String,
    pub next: Option<Event>,
    pub lines: u64,
    pub skipped: u64,
    /// Bytes ya procesados: siempre al final de una línea completa.
    pub pos: u64,
    /// Número de inodo: cambia cuando logrotate estrena archivo.
    pub id: u64,
    reader: BufReader<File>,
    line: Vec<u8>,
    follow: bool,
    replaced: bool,
}

impl Source {
    pub fn open(path: &str, follow: bool) -> io::Result<Self> {
        Self::open_at(path, path, 0, follow)
    }

    /// Sigue donde lo dejó otra ejecución, aunque el log haya rotado entre medias.
    pub fn resume(path: &str, id: u64, pos: u64) -> io::Result<Self> {
        let continues = |p: &str| fs::metadata(p).is_ok_and(|m| file_id(&m) == id && m.len() >= pos);
        let rotated = format!("{path}.1");
        if continues(path) {
            Self::open_at(path, path, pos, true)
        } else if cfg!(unix) && continues(&rotated) {
            // Acaba el archivo viejo; `check_rotation` pasará después al nuevo
            Self::open_at(path, &rotated, pos, true)
        } else {
            Self::open(path, true)
        }
    }

    fn open_at(path: &str, real: &str, pos: u64, follow: bool) -> io::Result<Self> {
        let mut file = File::open(real)?;
        let id = file_id(&file.metadata()?);
        file.seek(SeekFrom::Start(pos))?;
        Ok(Source {
            path: path.into(),
            next: None,
            lines: 0,
            skipped: 0,
            pos,
            id,
            reader: BufReader::new(file),
            line: Vec::new(),
            follow,
            replaced: false,
        })
    }

    /// Deja en `next` el siguiente evento, o `None` si no hay más por ahora.
    pub fn advance(&mut self) -> io::Result<()> {
        self.next = None;
        while self.next.is_none() {
            self.reader.read_until(b'\n', &mut self.line)?;
            let complete = self.line.ends_with(b"\n");
            // Siguiendo un log, una línea a medio escribir espera a la próxima vuelta
            if self.line.is_empty() || (!complete && self.follow) {
                return Ok(());
            }
            self.pos += self.line.len() as u64;
            self.lines += 1;
            self.next = logs::parse(String::from_utf8_lossy(&self.line).trim_end_matches(['\r', '\n']));
            self.skipped += u64::from(self.next.is_none());
            self.line.clear();
        }
        Ok(())
    }

    /// Se llama al llegar al final: detecta si logrotate ha cambiado o vaciado el archivo.
    pub fn check_rotation(&mut self) -> io::Result<()> {
        // Entre que se renombra y se crea el nuevo, puede no existir
        let Ok(meta) = fs::metadata(&self.path) else { return Ok(()) };
        if file_id(&meta) != self.id {
            // nginx sigue un momento en el archivo viejo: se le da una vuelta más
            if self.replaced {
                *self = Self::open(&self.path, true)?;
            } else {
                self.replaced = true;
            }
        } else if meta.len() < self.pos {
            *self = Self::open(&self.path, true)?;
        }
        Ok(())
    }
}

#[cfg(unix)]
fn file_id(meta: &Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::ino(meta)
}

// ponytail: en Windows solo se detecta el vaciado. Es para probar; los servidores son Linux.
#[cfg(not(unix))]
fn file_id(_: &Metadata) -> u64 {
    0
}

pub fn cannot_read(lang: Lang, path: &str, error: &io::Error) -> String {
    format!("{} {path}: {error}", lang.t("no puedo leer", "cannot read"))
}

/// Entrega a `each` los eventos disponibles de todos los archivos, mezclados por hora.
// ponytail: da por hecho que cada archivo ya está en orden, como los escriben nginx y syslog.
pub fn drain(sources: &mut [Source], lang: Lang, mut each: impl FnMut(&Event)) -> Result<(), String> {
    let fail = |s: &Source, e: io::Error| cannot_read(lang, &s.path, &e);
    for s in sources.iter_mut() {
        s.advance().map_err(|e| fail(s, e))?;
    }
    while let Some(s) = sources.iter_mut().filter(|s| s.next.is_some()).min_by_key(|s| s.next.as_ref().map(|e| e.ts)) {
        if let Some(event) = s.next.take() {
            each(&event);
        }
        s.advance().map_err(|e| fail(s, e))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;

    fn log(name: &str) -> (PathBuf, String) {
        let path = std::env::temp_dir().join(format!("vigia-{}-{name}", std::process::id()));
        let _ = fs::remove_file(&path);
        (path.clone(), path.to_str().unwrap().into())
    }
    fn hit(n: u32) -> String {
        format!("192.0.2.{n} - - [23/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"-\"\n")
    }
    fn append(path: &PathBuf, text: &str) {
        File::options().append(true).create(true).open(path).unwrap().write_all(text.as_bytes()).unwrap();
    }
    fn read(source: &mut Source) -> Vec<String> {
        let mut ips = Vec::new();
        drain(std::slice::from_mut(source), Lang::Es, |e| ips.push(e.ip.clone().unwrap())).unwrap();
        source.check_rotation().unwrap();
        ips
    }

    #[test]
    fn espera_a_que_la_linea_este_entera_y_sigue_donde_estaba() {
        let (path, name) = log("parcial");
        let (start, end) = (&hit(2)[..30], &hit(2)[30..]);
        append(&path, &(hit(1) + start));
        let mut s = Source::open(&name, true).unwrap();
        assert_eq!(read(&mut s), ["192.0.2.1"]);
        assert_eq!(s.pos, hit(1).len() as u64);

        append(&path, end);
        // Otra ejecución que retoma la posición guardada ve la línea completa, y solo esa
        assert_eq!(read(&mut Source::resume(&name, s.id, s.pos).unwrap()), ["192.0.2.2"]);
        assert_eq!(read(&mut s), ["192.0.2.2"]);
        assert!(read(&mut s).is_empty());
        // `scan` sí lee una última línea sin salto final
        fs::write(&path, hit(3).trim_end()).unwrap();
        assert_eq!(read(&mut Source::open(&name, false).unwrap()), ["192.0.2.3"]);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn log_vaciado() {
        let (path, name) = log("vaciado");
        append(&path, &(hit(1) + &hit(2)));
        let mut s = Source::open(&name, true).unwrap();
        assert_eq!(read(&mut s).len(), 2);
        fs::write(&path, hit(3)).unwrap();
        read(&mut s);
        assert_eq!(read(&mut s), ["192.0.2.3"]);
        fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn log_rotado() {
        let (path, name) = log("rotado");
        let old = PathBuf::from(format!("{name}.1"));
        append(&path, &hit(1));
        let mut s = Source::open(&name, true).unwrap();
        assert_eq!(read(&mut s), ["192.0.2.1"]);
        let (id, pos) = (s.id, s.pos);

        // nginx escribe una línea más en el viejo antes de pasar al nuevo
        fs::rename(&path, &old).unwrap();
        append(&path, &hit(3));
        append(&old, &hit(2));
        let follow = |s: &mut Source| (0..4).flat_map(|_| read(s)).collect::<Vec<_>>();
        assert_eq!(follow(&mut s), ["192.0.2.2", "192.0.2.3"]);
        // Lo mismo si rotó mientras Vigía estaba parado
        assert_eq!(follow(&mut Source::resume(&name, id, pos).unwrap()), ["192.0.2.2", "192.0.2.3"]);
        fs::remove_file(path).unwrap();
        fs::remove_file(old).unwrap();
    }
}
