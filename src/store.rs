//! Lo que `watch` recuerda entre reinicios: los incidentes y por dónde iba en cada log.

use std::collections::HashMap;

use chrono::{DateTime, Days, Utc};
use rusqlite::{Connection, OptionalExtension, Result, params};

use crate::detect::Host;
use crate::source::Source;

/// Una IP sin actividad sospechosa en este tiempo empieza un incidente nuevo si vuelve.
pub const OPEN_DAYS: u64 = 7;
/// Las IP son datos personales: no se guardan más de lo necesario.
const KEEP_DAYS: u64 = 90;

pub struct Store(Connection);

impl Store {
    pub fn open(path: &str) -> Result<Self> {
        // Solo el dueño puede leerla; si ya existe, no la toca
        #[cfg(unix)]
        let _ = std::os::unix::fs::OpenOptionsExt::mode(std::fs::File::options().write(true).create_new(true), 0o600)
            .open(path);
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS incidents (
                 id INTEGER PRIMARY KEY,
                 ip TEXT NOT NULL,
                 first TEXT NOT NULL,
                 last TEXT NOT NULL,
                 verdict INTEGER NOT NULL, -- 0 nada, 1 intento, 2 por revisar, 3 acceso
                 data TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS incidents_last ON incidents (last);
             CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, id INTEGER NOT NULL, pos INTEGER NOT NULL);",
        )?;
        Ok(Store(db))
    }

    pub fn position(&self, path: &str) -> Result<Option<(u64, u64)>> {
        self.0
            .query_row("SELECT id, pos FROM files WHERE path = ?1", [path], |r| {
                Ok((r.get::<_, i64>(0)?.cast_unsigned(), r.get::<_, i64>(1)?.cast_unsigned()))
            })
            .optional()
    }

    pub fn open_hosts(&self) -> Result<HashMap<String, Host>> {
        let mut query = self.0.prepare("SELECT id, ip, data FROM incidents WHERE last >= ?1 ORDER BY id")?;
        let rows = query.query_map([days_ago(OPEN_DAYS)], |r| {
            let data: String = r.get(2)?;
            let mut host: Host = serde_json::from_str(&data)
                .map_err(|e| rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, e.into()))?;
            host.id = Some(r.get(0)?);
            Ok((r.get(1)?, host))
        })?;
        rows.collect()
    }

    /// Todo o nada: si se corta a medias, al volver se releen esas líneas y no se cuentan dos veces.
    pub fn save<'a>(
        &mut self,
        hosts: impl Iterator<Item = (&'a String, &'a mut Host)>,
        files: &[Source],
    ) -> Result<()> {
        let tx = self.0.transaction()?;
        {
            let mut insert = tx
                .prepare_cached("INSERT INTO incidents (ip, first, last, verdict, data) VALUES (?1, ?2, ?3, ?4, ?5)")?;
            let mut update =
                tx.prepare_cached("UPDATE incidents SET last = ?2, verdict = ?3, data = ?4 WHERE id = ?1")?;
            for (ip, host) in hosts {
                let data =
                    serde_json::to_string(host).map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
                let verdict = host.verdict().map_or(0, |v| v as i64);
                match host.id {
                    Some(id) => {
                        update.execute(params![id, text(host.last), verdict, data])?;
                    }
                    None => {
                        host.id = Some(insert.insert(params![ip, text(host.first), text(host.last), verdict, data])?)
                    }
                }
            }
            let mut file = tx.prepare_cached("INSERT OR REPLACE INTO files (path, id, pos) VALUES (?1, ?2, ?3)")?;
            for f in files {
                file.execute(params![f.path, f.id.cast_signed(), f.pos.cast_signed()])?;
            }
        }
        tx.commit()
    }

    pub fn purge(&self) -> Result<()> {
        self.0.execute("DELETE FROM incidents WHERE last < ?1", [days_ago(KEEP_DAYS)]).map(|_| ())
    }
}

/// Siempre en UTC y con el mismo largo, para que el orden del texto sea el del tiempo.
fn text(ts: DateTime<Utc>) -> String {
    ts.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn days_ago(days: u64) -> String {
    text(Utc::now() - Days::new(days))
}
