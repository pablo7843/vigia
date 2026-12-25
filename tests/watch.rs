use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::Duration;

/// Un Discord de mentira: contesta 204 y pasa el cuerpo de cada aviso.
fn discord() -> (String, Receiver<serde_json::Value>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    let (tx, rx) = channel();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut reader = BufReader::new(stream.unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(value) = line.to_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line.trim().is_empty() {
                    break;
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            reader.get_mut().write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").unwrap();
            if tx.send(serde_json::from_slice(&body).unwrap()).is_err() {
                return;
            }
        }
    });
    (url, rx)
}

struct Vigia(Child);
impl Vigia {
    fn start(dir: &Path, webhook: &str) -> Self {
        Vigia(
            Command::new(env!("CARGO_BIN_EXE_vigia"))
                .args(["watch", "--db", "v.db", "access.log", "auth.log"])
                .current_dir(dir)
                .env("VIGIA_DISCORD_WEBHOOK", webhook)
                .env("LC_ALL", "es_ES.UTF-8")
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }
}
impl Drop for Vigia {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn append(path: PathBuf, text: &str) {
    File::options().append(true).open(path).unwrap().write_all(text.as_bytes()).unwrap();
}

fn ssh(message: &str) -> String {
    format!("{} vps sshd[1]: {message}\n", chrono::Utc::now().to_rfc3339())
}

#[test]
fn avisa_una_vez_y_recuerda_entre_reinicios() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("watch");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("access.log"), "").unwrap();
    fs::write(dir.join("auth.log"), "").unwrap();
    let (url, messages) = discord();
    let next = || messages.recv_timeout(Duration::from_secs(20)).expect("no ha llegado el aviso");

    let running = Vigia::start(&dir, &url);
    let mut attack = String::new();
    for _ in 0..6 {
        attack += &ssh("Failed password for invalid user ```@everyone from 198.51.100.7 port 9 ssh2");
    }
    attack += &ssh("Accepted password for root from 198.51.100.7 port 9 ssh2");
    append(dir.join("auth.log"), &attack);
    let body = next();
    let text = body["content"].as_str().unwrap();
    assert!(text.contains("ACCESO CONSEGUIDO  198.51.100.7"), "{text}");
    assert!(text.contains("ENTRÓ por SSH como «root»"), "{text}");
    // El usuario lo escribe el atacante: ni cierra el bloque de código ni menciona a nadie
    assert_eq!(text.matches("```").count(), 2, "{text}");
    assert_eq!(body["allowed_mentions"]["parse"], serde_json::json!([]));
    // Da tiempo a que apunte que ya ha avisado
    thread::sleep(Duration::from_millis(500));
    drop(running);

    // Ataque con Vigía parado: al volver lo ve, y no repite el anterior
    let now = chrono::Utc::now().format("%d/%b/%Y:%H:%M:%S %z");
    let sqli = format!("203.0.113.40 - - [{now}] \"GET /p?id=1%20UNION%20SELECT%20x HTTP/1.1\" 200 5 \"-\" \"-\"\n");
    append(dir.join("access.log"), &sqli);
    let running = Vigia::start(&dir, &url);
    let body = next();
    let text = body["content"].as_str().unwrap();
    assert!(text.contains("POR REVISAR  203.0.113.40"), "{text}");
    assert!(!text.contains("198.51.100.7"), "{text}");
    assert!(text.contains("Saw Win Naung"), "falta citar al autor de la regla: {text}");
    thread::sleep(Duration::from_millis(500));
    drop(running);

    // Sin nada nuevo, silencio
    let _running = Vigia::start(&dir, &url);
    assert!(messages.recv_timeout(Duration::from_secs(3)).is_err());
}
