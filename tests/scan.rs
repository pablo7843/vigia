use std::process::{Command, Output};

fn vigia(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vigia"))
        .args(args)
        .env("LC_ALL", "es_ES.UTF-8")
        .current_dir("tests/data")
        .output()
        .unwrap()
}
fn text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}
/// El bloque del informe que empieza con esa IP.
fn block<'a>(report: &'a str, ip: &str) -> &'a str {
    let start = report.find(&format!("  {ip}\n")).unwrap_or_else(|| panic!("falta {ip} en:\n{report}"));
    let line = report[..start].rfind('\n').unwrap() + 1;
    report[line..].split("\n\n").next().unwrap()
}

#[test]
fn ataque_completo() {
    let report = text(&vigia(&["scan", "access.log", "auth.log"]));
    assert!(report.contains("¿Me han entrado? Sí"), "{report}");
    assert!(report.contains("1 con acceso · 2 por revisar · 6 solo intentos"), "{report}");

    let entered = block(&report, "198.51.100.7");
    assert!(entered.starts_with("ACCESO CONSEGUIDO"), "{entered}");
    assert!(entered.contains("Fuerza bruta SSH [T1110]"), "{entered}");
    assert!(entered.contains("ENTRÓ por SSH como «root» (password)"), "{entered}");
    assert!(entered.contains("6 contraseñas falladas; usuarios: root, admin, test"), "{entered}");

    // Atacó la web, el .env contestó 200 y luego hubo un acceso
    let review = block(&report, "203.0.113.9");
    assert!(review.starts_with("POR REVISAR"), "{review}");
    assert!(review.contains("respondió 200 a /.env"), "{review}");
    assert!(review.contains("ENTRÓ por SSH como «deploy»"), "{review}");
    assert!(review.contains("Path Traversal Exploitation Attempts [T1190]"), "{review}");

    // Las reglas por palabras clave también saben si el ataque recibió un 200
    let sqli = block(&report, "203.0.113.40");
    assert!(sqli.starts_with("POR REVISAR"), "{sqli}");
    assert!(sqli.contains("respondió 200 a /p?id=1%20UNION%20SELECT%20pass"), "{sqli}");

    // La licencia de SigmaHQ pide citar al autor
    assert!(report.contains("Path Traversal Exploitation Attempts — Subhash Popuri"), "{report}");
}

#[test]
fn en_ingles() {
    let report = text(&vigia(&["scan", "--lang", "en", "--all", "access.log", "auth.log"]));
    for part in [
        "Has anyone got in? Yes",
        "1 got in · 2 to review · 6 attempts only",
        "GOT IN  198.51.100.7",
        "SSH brute force [T1110]",
        "GOT IN over SSH as “root” (password)",
        "answered 200 to /.env",
        "Path Traversal Exploitation Attempts — Subhash Popuri",
    ] {
        assert!(report.contains(part), "falta «{part}» en:\n{report}");
    }
    // Lo único con tildes o eñes serían restos en español
    assert!(!report.contains(['á', 'é', 'í', 'ó', 'ú', 'ñ', '¿', '«']), "{report}");
    assert_eq!(vigia(&["scan", "--lang", "fr", "normal.log"]).status.code(), Some(2));
}

#[test]
fn los_intentos_no_se_mezclan_con_lo_grave() {
    let report = text(&vigia(&["scan", "access.log", "auth.log"]));
    let attempts = report.split("SOLO INTENTOS").nth(1).unwrap().split("\n\n").next().unwrap();
    for (ip, title) in [
        ("198.51.100.8", "Fuerza bruta SSH"),
        ("198.51.100.9", "Fuerza bruta SSH"),
        ("203.0.113.20", "Escaneo de rutas"),
        ("203.0.113.30", "Suspicious User-Agents"),
        ("203.0.113.31", "Log4Shell"),
        ("203.0.113.41", "Cross Site Scripting"),
    ] {
        let line = attempts.lines().find(|l| l.contains(ip)).unwrap_or_else(|| panic!("falta {ip}:\n{report}"));
        assert!(line.contains(title), "{line}");
    }
    // Pablo entró antes y otro intentó culpar a su IP: solo sale en la lista de accesos
    assert!(!attempts.contains("192.0.2.10"), "{report}");
    let logins = report.split("OTROS ACCESOS SSH").nth(1).unwrap();
    assert!(logins.contains("192.0.2.10"), "{report}");
}

#[test]
fn un_dia_normal_no_salta() {
    let output = vigia(&["scan", "normal.log"]);
    assert!(output.status.success());
    let report = text(&output);
    assert!(report.contains("No consta en estos logs"), "{report}");
    assert!(report.contains("0 con acceso · 0 por revisar · 0 solo intentos"), "{report}");
}

#[test]
fn si_no_puede_leer_no_dice_que_todo_va_bien() {
    for args in [&["scan", "normal.log", "no-existe.log"][..], &["scan", "../scan.rs"], &["scan"], &[]] {
        let output = vigia(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(!text(&output).contains("No consta"), "{args:?}");
        assert!(!output.stderr.is_empty(), "{args:?}");
    }
}
