use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Vigia(Child);
impl Drop for Vigia {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Petición a mano, para poder mandar cabeceras que un cliente normal no dejaría.
fn request(address: &str, method: &str, path: &str, host: &str) -> String {
    let mut stream = TcpStream::connect(address).unwrap();
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[test]
fn panel() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("web");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let now = chrono::Utc::now();
    let ssh = |text: &str| format!("{} vps sshd[1]: {text}\n", now.to_rfc3339());
    let mut auth = ssh("Failed password for <script>alert(1)</script> from 198.51.100.7 port 9 ssh2").repeat(6);
    auth += &ssh("Accepted password for root from 198.51.100.7 port 9 ssh2");
    auth += &ssh("Accepted publickey for pablo from 192.0.2.10 port 9 ssh2");
    fs::write(dir.join("auth.log"), auth).unwrap();
    let web = |uri: &str| {
        let ts = now.format("%d/%b/%Y:%H:%M:%S %z");
        format!("203.0.113.40 - - [{ts}] \"GET {uri} HTTP/1.1\" 200 5 \"-\" \"-\"\n")
    };
    fs::write(dir.join("access.log"), web("/?q=<script>alert(2)</script><img/src=x/onerror=alert(1)>") + &web("/.env"))
        .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_vigia"))
        .args(["watch", "--web", "0", "--db", "v.db", "access.log", "auth.log"])
        .current_dir(&dir)
        .env_remove("VIGIA_DISCORD_WEBHOOK")
        .env("LC_ALL", "es_ES.UTF-8")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines().map(Result::unwrap);
    let _running = Vigia(child);
    let address = out.find_map(|l| l.strip_prefix("Panel: http://").map(String::from)).unwrap();
    std::thread::spawn(move || out.for_each(drop));
    let get = |path: &str| request(&address, "GET", path, "localhost:8080");

    let start = Instant::now();
    let mut home = get("/");
    while !home.contains("Sí, han entrado.") {
        assert!(start.elapsed() < Duration::from_secs(20), "{home}");
        std::thread::sleep(Duration::from_millis(100));
        home = get("/");
    }
    assert!(home.starts_with("HTTP/1.1 200"));
    assert!(home.contains("entró como «root»") && home.contains("203.0.113.40"), "{home}");
    assert!(home.contains("<b>pablo</b> desde"), "{home}");
    assert!(home.to_lowercase().contains("content-security-policy: default-src 'none'"));

    // Lo que escribe el atacante sale como texto, nunca como HTML
    let mut pages = home.clone();
    for id in 1..=3 {
        pages += &get(&format!("/incidente/{id}"));
    }
    assert!(pages.contains("&lt;script&gt;alert(1)&lt;/script&gt;") && pages.contains("&lt;img/src=x"), "{pages}");
    assert!(!pages.contains("<script>") && !pages.contains("<img"), "{pages}");
    // La licencia de SigmaHQ pide citar a los autores
    assert!(pages.contains("Saw Win Naung"), "{pages}");

    assert!(get("/?ver=acceso").contains("198.51.100.7"));
    let review = get("/?ver=revisar");
    assert!(review.contains("/incidente/") && !review.contains("Ha entrado"), "{review}");
    assert!(get("/?pag=4294967295").contains("No hay ninguno."));

    // En inglés, sin restos en español ni en la portada ni en las fichas
    let english = get("/?lang=en");
    assert!(english.contains("<html lang=\"en\">") && english.contains("Yes, they got in."), "{english}");
    assert!(english.to_lowercase().contains("set-cookie: vigia_lang=en;"), "{english}");
    let mut pages = english;
    for id in 1..=3 {
        pages += &get(&format!("/incidente/{id}?lang=en"));
    }
    let pages = pages.replace("Vigía", "").replace("Español", "");
    assert!(!pages.contains(['á', 'é', 'í', 'ó', 'ú', 'ñ', '¿', '«']), "{pages}");

    assert!(get("/incidente/999").starts_with("HTTP/1.1 404"));
    assert!(get("/otra").starts_with("HTTP/1.1 404"));
    assert!(request(&address, "POST", "/", "localhost").starts_with("HTTP/1.1 405"));
    let foreign = request(&address, "GET", "/", "malo.example");
    assert!(foreign.starts_with("HTTP/1.1 403") && !foreign.contains("198.51.100.7"), "{foreign}");
}
