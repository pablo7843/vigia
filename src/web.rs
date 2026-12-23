//! El panel: enseña en el navegador lo que `watch` va guardando. Solo lee.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{self, IntoResponse, Response};
use axum::routing::get;
use chrono::{DateTime, Local, Utc};
use maud::{DOCTYPE, Html, html};
use serde::Deserialize;

use crate::detect::{Host, Verdict};
use crate::report::{self, clean};
use crate::store::{Incident, PAGE, Store};

/// Técnicas de ATT&CK que saben ver las reglas, en el orden en que avanza un ataque, con su icono.
const WAYS: &[(&str, &str, &str)] = &[
    ("T1595.003", "pasos", "Probar rutas"),
    ("T1190", "fallo", "Explotar un fallo"),
    ("T1189", "gente", "Engañar a visitantes"),
    (VALID_ACCOUNT, "llave", "Usar una cuenta"),
    ("T1505.003", "trasera", "Abrir una puerta trasera"),
    ("T1221", "plantilla", "Colarse en plantillas"),
    ("T1110", "candado", "Adivinar contraseñas"),
    ("T1552.001", "secreto", "Buscar claves"),
    ("T1083", "carpeta", "Curiosear archivos"),
];
/// Lo que cuenta cada regla, dicho para quien no sabe de ataques.
const DEEDS: &[(&str, &str)] = &[
    ("Escaneo de rutas", "probó rutas al azar"),
    ("Búsqueda de archivos con secretos", "buscó archivos con claves"),
    ("Source Code Enumeration Detection by Keyword", "buscó el código fuente"),
    ("Suspicious User-Agents Related To Recon Tools", "usó un programa de ataque"),
    ("Salto de directorios en la ruta", "intentó salirse de la carpeta de la web"),
    ("Path Traversal Exploitation Attempts", "intentó leer archivos del sistema"),
    ("SQL Injection Strings In URI", "atacó la base de datos"),
    ("Cross Site Scripting Strings", "intentó colar código a tus visitantes"),
    ("Server Side Template Injection Strings", "intentó colar código en las plantillas"),
    ("Log4Shell (JNDI)", "probó el fallo Log4Shell"),
    ("JNDIExploit Pattern", "usó la herramienta JNDIExploit"),
    ("Java Payload Strings", "intentó ejecutar código Java"),
    ("Suspicious Windows Strings In URI", "buscó archivos de Windows"),
    ("Windows Webshell Strings", "buscó una puerta trasera"),
    ("Webshell ReGeorg Detection Via Web Logs", "buscó la puerta trasera ReGeorg"),
    ("Suspicious OpenSSH Daemon Error", "provocó errores raros en SSH"),
    ("Sondeo de usuarios SSH", "probó nombres de usuario"),
    ("Fuerza bruta SSH", "probó muchas contraseñas"),
    ("Fuerza bruta SSH lenta", "probó contraseñas poco a poco"),
];
// XSS-SAFETY: es un dibujo nuestro, no lleva nada de los logs
const TOWER: Html = Html::from_already_escaped_const(include_str!("../assets/torre.svg"));
/// No sale de ninguna regla: es haber entrado por SSH después de atacar.
const VALID_ACCOUNT: &str = "T1078";

struct Panel {
    // ponytail: una consulta a la vez, y bloquea el hilo del panel. Sobra para unas pocas personas.
    store: Mutex<Store>,
    authors: HashMap<String, String>,
    logs: Vec<String>,
}

/// Arranca el panel en su propio hilo. Solo escucha en este equipo: enseña IP y usuarios, y no
/// pide contraseña.
pub fn start(port: u16, db: &str, authors: HashMap<String, String>, logs: Vec<String>) -> Result<SocketAddr, String> {
    let fail = |e: std::io::Error| format!("no puedo abrir el panel en el puerto {port}: {e}");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map_err(fail)?;
    listener.set_nonblocking(true).map_err(fail)?;
    let address = listener.local_addr().map_err(fail)?;
    let store = Store::read_only(db).map_err(|e| format!("base de datos {db}: {e}"))?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_io().build().map_err(fail)?;

    let app = Router::new()
        .route("/", get(list))
        .route("/incidente/{id}", get(incident))
        .route("/panel.css", get(|| async { file("text/css; charset=utf-8", include_str!("../assets/panel.css")) }))
        .route("/icono.svg", get(|| async { file("image/svg+xml", include_str!("../assets/icono.svg")) }))
        .route("/dela.woff2", get(|| async { file("font/woff2", include_bytes!("../assets/dela.woff2")) }))
        .route("/dela-kanji.woff2", get(|| async { file("font/woff2", include_bytes!("../assets/dela-kanji.woff2")) }))
        .route(
            "/panel.js",
            get(|| async { file("text/javascript; charset=utf-8", include_str!("../assets/panel.js")) }),
        )
        .fallback(|| async { problem(StatusCode::NOT_FOUND, "Esta página no existe.") })
        .layer(middleware::from_fn(protect))
        .with_state(Arc::new(Panel { store: Mutex::new(store), authors, logs }));
    std::thread::spawn(move || {
        let served = runtime.block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener)?;
            axum::serve(listener, app).await
        });
        if let Err(e) = served {
            eprintln!("vigia: el panel se ha parado: {e}");
        }
    });
    Ok(address)
}

/// Cabeceras de seguridad y comprobación del `Host`: sin ella, una web cualquiera abierta en el
/// mismo navegador podría apuntar su dominio a 127.0.0.1 y leer el panel.
async fn protect(request: Request, next: Next) -> Response {
    let host = request.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or_default();
    let name = host.rsplit_once(':').map_or(host, |(name, _)| name);
    let mut response = if name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost") {
        next.run(request).await
    } else {
        problem(StatusCode::FORBIDDEN, "Abre el panel como localhost o 127.0.0.1.")
    };
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self'; font-src 'self'; \
             base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
    ] {
        response.headers_mut().insert(name, HeaderValue::from_static(value));
    }
    response
}

fn file<T: IntoResponse>(kind: &'static str, content: T) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, kind)], content)
}

#[derive(Deserialize)]
struct Filter {
    ver: Option<String>,
    pag: Option<u32>,
}

async fn list(State(panel): State<Arc<Panel>>, Query(filter): Query<Filter>) -> Response {
    let only = match filter.ver.as_deref() {
        Some("acceso") => Some(Verdict::Access),
        Some("revisar") => Some(Verdict::Review),
        Some("intentos") => Some(Verdict::Attempt),
        _ => None,
    };
    read(&panel, |store| list_page(&panel, store, only, filter.pag.unwrap_or(1).max(1)).map(Some))
}

async fn incident(State(panel): State<Arc<Panel>>, Path(id): Path<i64>) -> Response {
    read(&panel, |store| Ok(store.incident(id)?.map(|i| incident_page(&panel, &i))))
}

fn read(panel: &Panel, page: impl FnOnce(&Store) -> rusqlite::Result<Option<Html>>) -> Response {
    let store = panel.store.lock().unwrap_or_else(|e| e.into_inner());
    match page(&store) {
        Ok(Some(page)) => response::Html(page.into_string()).into_response(),
        Ok(None) => problem(StatusCode::NOT_FOUND, "Este incidente no existe o ya se ha borrado."),
        Err(e) => {
            eprintln!("vigia: el panel no puede leer la base de datos: {e}");
            problem(StatusCode::INTERNAL_SERVER_ERROR, "No puedo leer la base de datos.")
        }
    }
}

fn problem(status: StatusCode, text: &str) -> Response {
    let headline = html! { h1 { span .respuesta { (text) } } p { a href="/" { "Volver al panel" } } };
    let page = layout(text, None, headline, html! {});
    (status, response::Html(page.into_string())).into_response()
}

/// La torre vigila la ciudad: noche en calma, un hilo de humo o un incendio, según lo peor que haya.
fn layout(title: &str, worst: Option<Verdict>, headline: Html, content: Html) -> Html {
    html! {
        (DOCTYPE)
        html lang="es" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="color-scheme" content="light dark";
                title { (title) " · Vigía" }
                link rel="icon" href="/icono.svg";
                link rel="stylesheet" href="/panel.css";
                script src="/panel.js" defer {}
            }
            body {
                p #aviso role="status" {}
                p #cambio .oculto role="status" {}
                div #panel {
                    header class=(sky(worst)) {
                        (TOWER)
                        div .titular {
                            a .marca href="/" {
                                span .cartela lang="ja" aria-hidden="true" { "見張り" }
                                span .nombre { "Vigía" }
                            }
                            p .lema { "Lee los logs de tu servidor, reconoce los ataques y te dice si alguien ha entrado." }
                            (headline)
                        }
                    }
                    main { (content) }
                }
            }
        }
    }
}

/// El cielo de cada veredicto. Lo usan la cabecera, las estampas y la lista.
fn sky(verdict: Option<Verdict>) -> &'static str {
    match verdict {
        Some(Verdict::Access) => "fuego",
        Some(Verdict::Review) => "humo",
        _ => "calma",
    }
}

fn list_page(panel: &Panel, store: &Store, only: Option<Verdict>, page: u32) -> rusqlite::Result<Html> {
    let [_, attempts, review, access] = store.totals()?;
    let worst = [(access, Verdict::Access), (review, Verdict::Review), (attempts, Verdict::Attempt)]
        .into_iter()
        .find_map(|(total, verdict)| (total > 0).then_some(verdict));
    let incidents = store.incidents(only, page)?;
    let shown = match only {
        None => access + review + attempts,
        Some(Verdict::Access) => access,
        Some(Verdict::Review) => review,
        Some(Verdict::Attempt) => attempts,
    };
    let pages = shown.div_ceil(PAGE).max(1);
    let seen = store.techniques()?;
    let logins = store.other_logins()?;

    let (title, answer) = match worst {
        Some(Verdict::Access) => ("Han entrado", "Sí, han entrado."),
        Some(Verdict::Review) => ("Hay que mirar", "No hay señales."),
        _ => ("En calma", "No hay señales."),
    };
    let last_access = match access {
        0 => None,
        _ => store.incidents(Some(Verdict::Access), 1)?.into_iter().next(),
    };
    let headline = html! {
        h1 { span .pregunta { "¿Me han entrado?" } " " span .respuesta { (answer) } }
        @if let Some(i) = &last_access {
            @if let Some((ts, user, _)) = &i.host.entered {
                p { (clean(&i.ip, 45)) " atacó SSH y entró como «" (clean(user, 32)) "» el " (time(*ts, "%d/%m a las %H:%M")) "." }
            }
        } @else if review > 0 {
            p { "Pero " @if review == 1 { "hay un ataque que conviene" } @else { "hay " (review) " ataques que conviene" } " mirar." }
        } @else if attempts > 0 {
            p { "Lo han intentado, pero no consta en los logs que lo consiguieran." }
        } @else {
            p { "Todavía no he visto ningún ataque." }
        }
    };

    let print = |verdict: Verdict, total: u64| {
        let (key, seal, name, meaning) = match verdict {
            Verdict::Access => ("acceso", "侵入", "Han entrado", "Atacaron SSH y consiguieron acceso."),
            Verdict::Review => {
                ("revisar", "不審", "Por revisar", "El ataque tuvo respuesta. Puede no ser nada, pero míralo.")
            }
            Verdict::Attempt => ("intentos", "未遂", "Solo intentos", "Atacaron y no hay señales de que funcionara."),
        };
        html! {
            a .estampa .sin[total == 0] href={ "/?ver=" (key) "#incidentes" } aria-current=[(only == Some(verdict)).then_some("page")] {
                span class={ "lamina " (sky(Some(verdict))) } {
                    (drawing("casa"))
                    span .total { (total) }
                    span .cartela lang="ja" aria-hidden="true" { (seal) }
                }
                span .texto { b { (name) } span { (meaning) } }
            }
        }
    };
    let (key, chosen) = match only {
        None => ("", "Todos los ataques"),
        Some(Verdict::Access) => ("ver=acceso&", "Los que han entrado"),
        Some(Verdict::Review) => ("ver=revisar&", "Los que hay que revisar"),
        Some(Verdict::Attempt) => ("ver=intentos&", "Los que solo lo intentaron"),
    };
    let content = html! {
        section .como aria-labelledby="como" {
            div .ancho {
                h2 #como { "Cómo funciona" }
                ol {
                    li {
                        (drawing("apunta"))
                        div { h3 { "Tu servidor lo apunta todo" } p { "Cada visita a la web y cada intento de entrar por SSH queda escrito en sus logs." } }
                    }
                    li {
                        (drawing("lee"))
                        div { h3 { "Vigía lo lee al momento" } p { "Compara cada línea con " (DEEDS.len()) " reglas que describen ataques conocidos." } }
                    }
                    li {
                        (drawing("avisa"))
                        div { h3 { "Y toca la campana" } p { "Te dice quién ha sido, qué ha hecho y si ha entrado. Solo mira y avisa: no bloquea a nadie." } }
                    }
                }
            }
        }
        section .ancho aria-labelledby="incidentes" {
            h2 #incidentes { "Qué ha pasado en tu servidor" }
            nav .estampas aria-label="Filtrar los ataques" {
                (print(Verdict::Access, access))
                (print(Verdict::Review, review))
                (print(Verdict::Attempt, attempts))
            }
            div .elegido {
                h3 { (chosen) }
                @if only.is_some() { a href="/#incidentes" { "Ver todos" } }
            }
            @if incidents.is_empty() {
                p .vacio { "No hay ninguno." }
            } @else {
                ol .incidentes {
                    @for i in &incidents {
                        li {
                            span class={ "lamina " (sky(Some(i.verdict))) } { (drawing("casa")) }
                            div {
                                a .ip href={ "/incidente/" (i.id) } { b { (summary(&i.host)) } span .mono { (clean(&i.ip, 45)) } }
                                @if let Some((status, uri)) = answered(&i.host) {
                                    p { "El servidor respondió " (status) " a " span .mono { (clean(uri, 80)) } }
                                }
                            }
                            span .cuando { (verdict_name(i.verdict)) (time(i.host.last, "%d/%m %H:%M")) }
                        }
                    }
                }
            }
            @if pages > 1 {
                nav .paginas aria-label="Páginas" {
                    @if page > 1 { a rel="prev" href={ "/?" (key) "pag=" (page - 1) "#incidentes" } { "Más recientes" } }
                    span { "Página " (page) " de " (pages) }
                    @if u64::from(page) < pages { a rel="next" href={ "/?" (key) "pag=" (page + 1) "#incidentes" } { "Más antiguos" } }
                }
            }
        }
        section .noche aria-labelledby="tecnicas" {
            div .ancho {
                h2 #tecnicas { "Qué han intentado" }
                p { "Cada farolillo es una forma de atacar. Se enciende cuando alguien la usa contra tu servidor." }
                ol .farolillos {
                    @for (id, icon, name) in WAYS {
                        @let total = seen.get(*id).copied().unwrap_or(0);
                        li .encendido[total > 0] {
                            span .farol { (drawing("farol")) (drawing(icon)) }
                            b { (name) }
                            span { @match total { 0 => "Nadie", 1 => "1 ataque", _ => { (total) " ataques" } } }
                            (technique(id))
                        }
                    }
                }
            }
        }
        section .ancho aria-labelledby="accesos" {
            h2 #accesos { "¿Conoces a esta gente?" }
            @if logins.is_empty() {
                p .nota { "Nadie más ha entrado por SSH." }
            } @else {
                p .nota { "Han entrado por SSH sin atacar antes. Si no reconoces a alguien, puede que tenga una contraseña o una clave tuya." }
                ul .tablillas {
                    @for (ip, host) in &logins {
                        @for l in &host.logins {
                            li {
                                p { b { (clean(&l.user, 32)) } " desde " span .mono { (clean(ip, 45)) } }
                                p { (clean(&l.method, 32)) ", " @if l.count == 1 { "1 vez" } @else { (l.count) " veces" } }
                            }
                        }
                    }
                }
            }
        }
        (footer(panel, incidents.iter().map(|i| &i.host)))
    };
    Ok(layout(title, worst, headline, content))
}

fn incident_page(panel: &Panel, incident: &Incident) -> Html {
    let Incident { ip, verdict, host, .. } = incident;
    let ip = clean(ip, 45);
    let answer = match verdict {
        Verdict::Access => "Ha entrado.",
        Verdict::Review => "Conviene mirarlo.",
        Verdict::Attempt => "Solo lo intentó.",
    };
    let headline = html! {
        h1 { span .pregunta .mono { (ip) } " " span .respuesta { (answer) } }
        p { (summary(host)) ", " (when(host)) "." }
    };
    let content = html! {
        section .ancho aria-labelledby="cronologia" {
            p { a href="/#incidentes" { "Ver todos los ataques" } }
            h2 #cronologia { "Qué hizo, paso a paso" }
            ol .cronologia {
                @for step in report::timeline(host) {
                    @let id = if step.entered { Some(VALID_ACCOUNT) } else { step.technique };
                    li .entro[step.entered] .contesto[step.answered] {
                        span .disco { (drawing(WAYS.iter().find(|w| Some(w.0) == id).map_or("fallo", |w| w.1))) }
                        div {
                            (time(step.ts, "%d/%m, %H:%M:%S"))
                            @if let Some(deed) = deed(&step.title) {
                                h3 { (capital(deed)) @if step.count > 1 { " " span .veces { (step.count) " veces" } } }
                                p { (step.title) " " @if let Some(id) = id { (technique(id)) } }
                            } @else {
                                h3 { (step.title.replacen("ENTRÓ", "Entró", 1)) @if step.count > 1 { " " span .veces { (step.count) " veces" } } }
                                @if let Some(id) = id { p { "Con una cuenta que existe " (technique(id)) } }
                            }
                            @if !step.detail.is_empty() { p .papel .mono { (step.detail) } }
                        }
                    }
                }
            }
            @if let Some(failures) = report::failures(host) { p { "En total: " (failures) "." } }
        }
        (footer(panel, std::iter::once(host)))
    };
    layout(&ip, Some(*verdict), headline, content)
}

fn footer<'a>(panel: &'a Panel, hosts: impl Iterator<Item = &'a Host>) -> Html {
    let rules = report::sigma_rules(&panel.authors, hosts);
    html! {
        footer .ancho {
            @if !rules.is_empty() {
                h2 { "Reglas de SigmaHQ" }
                p { "De " a href="https://github.com/SigmaHQ/sigma" { "SigmaHQ" } ", con licencia DRL 1.1. Autores:" }
                ul { @for (title, author) in rules { li { span lang="en" { (title) } ": " (author) } } }
            }
            p { "Vigilando " (panel.logs.join(", ")) ". Horas en la zona del servidor (UTC" (Local::now().format("%:z")) ")." }
        }
    }
}

/// Una pieza de `torre.svg`.
fn drawing(id: &str) -> Html {
    html! { svg class=(id) aria-hidden="true" focusable="false" { use href={ "#" (id) } {} } }
}

fn verdict_name(verdict: Verdict) -> Html {
    match verdict {
        Verdict::Access => html! { b .acceso { "Ha entrado" } },
        Verdict::Review => html! { b .revisar { "Por revisar" } },
        Verdict::Attempt => html! { b { "Solo intento" } },
    }
}

fn deed(title: &str) -> Option<&'static str> {
    DEEDS.iter().find(|d| d.0 == title).map(|d| d.1)
}

fn capital(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or(String::new(), |c| c.to_uppercase().chain(chars).collect())
}

fn answered(host: &Host) -> Option<&(u16, String)> {
    host.alerts.values().find_map(|a| a.answered.as_ref())
}

/// Lo que hizo, en una frase.
fn summary(host: &Host) -> String {
    if let Some((_, user, method)) = &host.entered {
        let user = clean(user, 32);
        return match method.as_str() {
            "password" if host.verdict() == Some(Verdict::Access) => {
                format!("Probó contraseñas y entró por SSH como «{user}»")
            }
            _ => format!("Atacó y después entró por SSH como «{user}» ({})", clean(method, 32)),
        };
    }
    let deeds: Vec<_> = DEEDS.iter().filter(|d| host.alerts.contains_key(d.0)).map(|d| d.1).collect();
    capital(&match deeds[..] {
        [] => host.alerts.keys().cloned().collect::<Vec<_>>().join(", "),
        [one] => one.into(),
        [a, b] => format!("{a} y {b}"),
        [a, b, c] => format!("{a}, {b} y {c}"),
        [a, b, ..] => format!("{a}, {b} y {} cosas más", deeds.len() - 2),
    })
}

/// Desde cuándo hasta cuándo, sin repetir el día ni la hora si son los mismos.
fn when(host: &Host) -> Html {
    let same = |format: &str| {
        let show = |ts: DateTime<Utc>| ts.with_timezone(&Local).format(format).to_string();
        show(host.first) == show(host.last)
    };
    let (day, hour, full) = ("%d/%m/%Y", "%H:%M", "%d/%m/%Y a las %H:%M");
    if same(full) {
        html! { "el " (time(host.first, full)) }
    } else if same(day) {
        html! { "el " (time(host.first, day)) ", de " (time(host.first, hour)) " a " (time(host.last, hour)) }
    } else {
        html! { "del " (time(host.first, full)) " al " (time(host.last, full)) }
    }
}

fn technique(id: &str) -> Html {
    let href = format!("https://attack.mitre.org/techniques/{}/", id.replace('.', "/"));
    html! { a .tecnica href=(href) { (id) } }
}

fn time(ts: DateTime<Utc>, format: &str) -> Html {
    html! { time datetime=(ts.to_rfc3339()) { (ts.with_timezone(&Local).format(format)) } }
}

#[cfg(test)]
mod tests {
    use super::{DEEDS, WAYS, deed};

    #[test]
    fn el_panel_sabe_contar_todas_las_reglas() {
        let tag = regex::Regex::new(r"attack\.(t[\d.]+)").unwrap();
        let mut found = 0;
        for dir in ["rules", "rules/sigmahq"] {
            for file in std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path()) {
                let Ok(text) = std::fs::read_to_string(&file) else { continue };
                for rule in text.split("\n---") {
                    // Las que no llevan técnica solo sirven de base a otras y no avisan
                    let Some(technique) = tag.captures(rule) else { continue };
                    let title = rule.lines().find_map(|l| l.strip_prefix("title: ")).unwrap().trim();
                    assert!(deed(title).is_some(), "falta la frase de «{title}»");
                    assert!(
                        WAYS.iter().any(|w| w.0.eq_ignore_ascii_case(&technique[1])),
                        "{} en {title}",
                        &technique[1]
                    );
                    found += 1;
                }
            }
        }
        assert_eq!(found, DEEDS.len());
    }
}
