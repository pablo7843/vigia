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

/// Técnicas de ATT&CK que saben ver las reglas, en el orden en que avanza un ataque.
const TACTICS: &[(&str, &[(&str, &str)])] = &[
    ("Reconocimiento", &[("T1595.003", "Escaneo de rutas con diccionario")]),
    (
        "Acceso inicial",
        &[
            ("T1190", "Ataque a la aplicación web"),
            ("T1189", "Ataque a los visitantes"),
            (VALID_ACCOUNT, "Entrada con una cuenta válida"),
        ],
    ),
    ("Persistencia", &[("T1505.003", "Web shell")]),
    ("Sigilo", &[("T1221", "Inyección de plantillas")]),
    ("Acceso a credenciales", &[("T1110", "Fuerza bruta"), ("T1552.001", "Credenciales en archivos")]),
    ("Descubrimiento", &[("T1083", "Búsqueda de archivos")]),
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
            "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self'; \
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

fn file(kind: &'static str, content: &'static str) -> impl IntoResponse {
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
    let page = layout(text, None, html! { h1 { (text) } }, html! { p { a href="/" { "Ver todos los incidentes" } } });
    (status, response::Html(page.into_string())).into_response()
}

/// La torre vigila la ciudad: noche en calma, un hilo de humo o un incendio, según lo peor que haya.
fn layout(title: &str, worst: Option<Verdict>, headline: Html, content: Html) -> Html {
    let sky = match worst {
        Some(Verdict::Access) => "fuego",
        Some(Verdict::Review) => "humo",
        _ => "calma",
    };
    html! {
        (DOCTYPE)
        html lang="es" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="color-scheme" content="light dark";
                title { (title) " · Vigía" }
                link rel="stylesheet" href="/panel.css";
                script src="/panel.js" defer {}
            }
            body {
                p #aviso role="status" {}
                p #cambio .oculto role="status" {}
                div #panel {
                    header class=(sky) {
                        (TOWER)
                        div .titular {
                            a .marca href="/" {
                                span .cartela lang="ja" aria-hidden="true" { "見張り" }
                                "Vigía"
                            }
                            (headline)
                        }
                    }
                    main { (content) }
                }
            }
        }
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
        Some(Verdict::Review) => ("Hay que mirar", "No consta en los logs."),
        _ => ("En calma", "No consta en los logs."),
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
            p { "Pero " @if review == 1 { "un incidente necesita" } @else { (review) " incidentes necesitan" } " revisión." }
        } @else if worst.is_none() {
            p { "Todavía no he visto ningún ataque." }
        }
    };

    let filter = |name: &str, key: Option<&str>, verdict: Option<Verdict>, total: u64| {
        let href = key.map_or("/".into(), |k| format!("/?ver={k}"));
        html! {
            a href=(href) aria-current=[(only == verdict).then_some("page")] { (name) " " span .total { (total) } }
        }
    };
    let key = only.map_or("", |v| match v {
        Verdict::Access => "ver=acceso&",
        Verdict::Review => "ver=revisar&",
        Verdict::Attempt => "ver=intentos&",
    });
    let content = html! {
        div .columnas {
            section aria-labelledby="incidentes" {
                h2 #incidentes { "Incidentes" }
                nav .filtros aria-label="Filtrar incidentes" {
                    (filter("Todos", None, None, access + review + attempts))
                    (filter("Con acceso", Some("acceso"), Some(Verdict::Access), access))
                    (filter("Por revisar", Some("revisar"), Some(Verdict::Review), review))
                    (filter("Solo intentos", Some("intentos"), Some(Verdict::Attempt), attempts))
                }
                @if incidents.is_empty() {
                    p .vacio { "No hay incidentes aquí." }
                } @else {
                    ol .incidentes {
                        @for i in &incidents {
                            li {
                                (stamp(i.verdict))
                                div {
                                    a .ip href={ "/incidente/" (i.id) } { (clean(&i.ip, 45)) }
                                    p { (summary(&i.host)) }
                                }
                                span .hora { (time(i.host.last, "%d/%m %H:%M")) }
                            }
                        }
                    }
                }
                @if pages > 1 {
                    nav .paginas aria-label="Páginas" {
                        @if page > 1 { a rel="prev" href={ "/?" (key) "pag=" (page - 1) } { "Más recientes" } }
                        span { "Página " (page) " de " (pages) }
                        @if u64::from(page) < pages { a rel="next" href={ "/?" (key) "pag=" (page + 1) } { "Más antiguos" } }
                    }
                }
            }
            div .lateral {
                section aria-labelledby="tecnicas" {
                    h2 #tecnicas { "Técnicas de ataque" }
                    p .nota { "Según MITRE ATT&CK, con el número de incidentes." }
                    @for (tactic, techniques) in TACTICS {
                        h3 { (tactic) }
                        ul .tecnicas {
                            @for (id, name) in *techniques {
                                @let total = seen.get(*id).copied().unwrap_or(0);
                                li .sin[total == 0] { span { (name) " " (technique(id)) } span .total { (total) } }
                            }
                        }
                    }
                }
                section aria-labelledby="accesos" {
                    h2 #accesos { "Otros accesos SSH" }
                    @if logins.is_empty() {
                        p .nota { "Ninguno." }
                    } @else {
                        p .nota { "Los más recientes. Comprueba que los reconoces." }
                        ul .accesos {
                            @for (ip, host) in &logins {
                                @for l in &host.logins {
                                    li {
                                        span { b { (clean(&l.user, 32)) } " desde " span .mono { (clean(ip, 45)) } }
                                        span .hora { (clean(&l.method, 32)) " ×" (l.count) }
                                    }
                                }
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
    let headline = html! {
        h1 { span .pregunta { (report::label(*verdict)) } " " span .respuesta .mono { (ip) } }
        p { "Del " (time(host.first, "%d/%m/%Y, %H:%M")) " al " (time(host.last, "%d/%m/%Y, %H:%M")) "." }
    };
    let content = html! {
        p { a href="/" { "Ver todos los incidentes" } }
        section .incidente aria-labelledby="cronologia" {
            (stamp(*verdict))
            div {
                h2 #cronologia { "Qué hizo" }
                ol .cronologia {
                    @for step in report::timeline(host) {
                        li .entro[step.entered] .contesto[step.answered] {
                            (time(step.ts, "%d/%m %H:%M:%S"))
                            div {
                                p .paso {
                                    b { (step.title) }
                                    @if step.count > 1 { " ×" (step.count) }
                                    @if step.entered { " " (technique(VALID_ACCOUNT)) }
                                    @else if let Some(id) = step.technique { " " (technique(id)) }
                                }
                                @if !step.detail.is_empty() { p .mono { (step.detail) } }
                            }
                        }
                    }
                }
                @if let Some(failures) = report::failures(host) { p { (failures) "." } }
            }
        }
        (footer(panel, std::iter::once(host)))
    };
    layout(&ip, Some(*verdict), headline, content)
}

fn footer<'a>(panel: &'a Panel, hosts: impl Iterator<Item = &'a Host>) -> Html {
    let rules = report::sigma_rules(&panel.authors, hosts);
    html! {
        footer {
            @if !rules.is_empty() {
                h2 { "Reglas de SigmaHQ" }
                p { "De " a href="https://github.com/SigmaHQ/sigma" { "SigmaHQ" } ", con licencia DRL 1.1. Autores:" }
                ul { @for (title, author) in rules { li { span lang="en" { (title) } ": " (author) } } }
            }
            p { "Vigilando " (panel.logs.join(", ")) ". Horas en la zona del servidor (UTC" (Local::now().format("%:z")) ")." }
        }
    }
}

/// Un sello de tinta por veredicto. Es un adorno: el significado va siempre escrito debajo.
fn stamp(verdict: Verdict) -> Html {
    let (class, seal, text) = match verdict {
        Verdict::Access => ("acceso", "侵入", "Acceso"),
        Verdict::Review => ("revisar", "不審", "Por revisar"),
        Verdict::Attempt => ("intento", "未遂", "Intento"),
    };
    html! {
        span class={ "sello " (class) } { span .tinta lang="ja" aria-hidden="true" { (seal) } span { (text) } }
    }
}

/// Lo más grave que hizo, en una línea.
fn summary(host: &Host) -> Html {
    if let Some((_, user, method)) = &host.entered {
        return html! { "Entró por SSH como «" (clean(user, 32)) "» (" (clean(method, 32)) ")" };
    }
    if let Some((status, uri)) = host.alerts.values().find_map(|a| a.answered.as_ref()) {
        return html! { "Respondió " (status) " a " span .mono { (clean(uri, 80)) } };
    }
    let titles: Vec<_> = host.alerts.keys().map(String::as_str).collect();
    html! { (titles.join(", ")) }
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
    use super::TACTICS;

    #[test]
    fn el_panel_conoce_todas_las_tecnicas_de_las_reglas() {
        let known: Vec<_> = TACTICS.iter().flat_map(|t| t.1).map(|t| t.0.to_lowercase()).collect();
        let tag = regex::Regex::new(r"attack\.(t[\d.]+)").unwrap();
        let mut found = 0;
        for dir in ["rules", "rules/sigmahq"] {
            for file in std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path()) {
                let Ok(text) = std::fs::read_to_string(&file) else { continue };
                for technique in tag.captures_iter(&text) {
                    assert!(known.contains(&technique[1].to_string()), "{} en {}", &technique[1], file.display());
                    found += 1;
                }
            }
        }
        assert!(found > 15);
    }
}
