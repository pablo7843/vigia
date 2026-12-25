//! El panel: enseña en el navegador lo que `watch` va guardando. Solo lee.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{self, IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Router};
use chrono::{DateTime, Local, Utc};
use maud::{DOCTYPE, Html, html};
use serde::Deserialize;

use crate::detect::{Host, Verdict};
use crate::lang::Lang;
use crate::report::{self, clean};
use crate::store::{Incident, PAGE, Store};

/// Técnicas de ATT&CK que saben ver las reglas, en el orden en que avanza un ataque, con su icono.
const WAYS: &[(&str, &str, &str, &str)] = &[
    ("T1595.003", "pasos", "Probar rutas", "Trying paths"),
    ("T1190", "fallo", "Explotar un fallo", "Exploiting a flaw"),
    ("T1189", "gente", "Engañar a visitantes", "Tricking visitors"),
    (VALID_ACCOUNT, "llave", "Usar una cuenta", "Using an account"),
    ("T1505.003", "trasera", "Abrir una puerta trasera", "Opening a back door"),
    ("T1221", "plantilla", "Colarse en plantillas", "Slipping into templates"),
    ("T1110", "candado", "Adivinar contraseñas", "Guessing passwords"),
    ("T1552.001", "secreto", "Buscar claves", "Looking for keys"),
    ("T1083", "carpeta", "Curiosear archivos", "Snooping on files"),
];
/// Lo que cuenta cada regla, dicho para quien no sabe de ataques.
const DEEDS: &[(&str, &str, &str)] = &[
    ("Escaneo de rutas", "probó rutas al azar", "tried random paths"),
    ("Búsqueda de archivos con secretos", "buscó archivos con claves", "looked for files with keys"),
    ("Source Code Enumeration Detection by Keyword", "buscó el código fuente", "looked for the source code"),
    ("Suspicious User-Agents Related To Recon Tools", "usó un programa de ataque", "used an attack tool"),
    (
        "Salto de directorios en la ruta",
        "intentó salirse de la carpeta de la web",
        "tried to escape the website folder",
    ),
    ("Path Traversal Exploitation Attempts", "intentó leer archivos del sistema", "tried to read system files"),
    ("SQL Injection Strings In URI", "atacó la base de datos", "attacked the database"),
    ("Cross Site Scripting Strings", "intentó colar código a tus visitantes", "tried to slip code to your visitors"),
    (
        "Server Side Template Injection Strings",
        "intentó colar código en las plantillas",
        "tried to slip code into the templates",
    ),
    ("Log4Shell (JNDI)", "probó el fallo Log4Shell", "tried the Log4Shell flaw"),
    ("JNDIExploit Pattern", "usó la herramienta JNDIExploit", "used the JNDIExploit tool"),
    ("Java Payload Strings", "intentó ejecutar código Java", "tried to run Java code"),
    ("Suspicious Windows Strings In URI", "buscó archivos de Windows", "looked for Windows files"),
    ("Windows Webshell Strings", "buscó una puerta trasera", "looked for a back door"),
    ("Webshell ReGeorg Detection Via Web Logs", "buscó la puerta trasera ReGeorg", "looked for the ReGeorg back door"),
    ("Suspicious OpenSSH Daemon Error", "provocó errores raros en SSH", "caused odd SSH errors"),
    ("Sondeo de usuarios SSH", "probó nombres de usuario", "tried usernames"),
    ("Fuerza bruta SSH", "probó muchas contraseñas", "tried many passwords"),
    ("Fuerza bruta SSH lenta", "probó contraseñas poco a poco", "tried passwords slowly"),
];
// XSS-SAFETY: es un dibujo nuestro, no lleva nada de los logs
const TOWER: Html = Html::from_already_escaped_const(include_str!("../assets/torre.svg"));
/// No sale de ninguna regla: es haber entrado por SSH después de atacar.
const VALID_ACCOUNT: &str = "T1078";
const COOKIE: &str = "vigia_lang";

struct Panel {
    // ponytail: una consulta a la vez, y bloquea el hilo del panel. Sobra para unas pocas personas.
    store: Mutex<Store>,
    authors: HashMap<String, String>,
    logs: Vec<String>,
}

/// Arranca el panel en su propio hilo. Solo escucha en este equipo: enseña IP y usuarios, y no
/// pide contraseña.
pub fn start(
    port: u16,
    db: &str,
    authors: HashMap<String, String>,
    logs: Vec<String>,
    lang: Lang,
) -> Result<SocketAddr, String> {
    let fail = |e: std::io::Error| {
        format!("{} {port}: {e}", lang.t("no puedo abrir el panel en el puerto", "cannot open the dashboard on port"))
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map_err(fail)?;
    listener.set_nonblocking(true).map_err(fail)?;
    let address = listener.local_addr().map_err(fail)?;
    let store = Store::read_only(db).map_err(|e| format!("{} {db}: {e}", lang.t("base de datos", "database")))?;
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
        .fallback(|Extension(lang): Extension<Lang>| async move {
            problem(lang, StatusCode::NOT_FOUND, lang.t("Esta página no existe.", "This page does not exist."))
        })
        .layer(middleware::from_fn(protect))
        .with_state(Arc::new(Panel { store: Mutex::new(store), authors, logs }));
    std::thread::spawn(move || {
        let served = runtime.block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener)?;
            axum::serve(listener, app).await
        });
        if let Err(e) = served {
            eprintln!("vigia: {}: {e}", lang.t("el panel se ha parado", "the dashboard has stopped"));
        }
    });
    Ok(address)
}

/// El idioma pedido con el enlace de la cabecera.
fn asked_lang(query: &str) -> Option<Lang> {
    query.split('&').find_map(|pair| match pair.strip_prefix("lang=")? {
        "es" => Some(Lang::Es),
        "en" => Some(Lang::En),
        _ => None,
    })
}

/// El último que se eligió o, si no, el del navegador.
fn browser_lang(headers: &HeaderMap) -> Lang {
    let text = |name| headers.get(name).and_then(|h: &HeaderValue| h.to_str().ok()).unwrap_or_default();
    let chosen = text(header::COOKIE).split(';').find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='));
    chosen.and_then(Lang::parse).or_else(|| Lang::from_header(text(header::ACCEPT_LANGUAGE))).unwrap_or(Lang::Es)
}

/// Cabeceras de seguridad y comprobación del `Host`: sin ella, una web cualquiera abierta en el
/// mismo navegador podría apuntar su dominio a 127.0.0.1 y leer el panel.
async fn protect(mut request: Request, next: Next) -> Response {
    let asked = asked_lang(request.uri().query().unwrap_or_default());
    let lang = asked.unwrap_or_else(|| browser_lang(request.headers()));
    request.extensions_mut().insert(lang);
    let host = request.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or_default();
    let name = host.rsplit_once(':').map_or(host, |(name, _)| name);
    let mut response = if name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost") {
        next.run(request).await
    } else {
        problem(
            lang,
            StatusCode::FORBIDDEN,
            lang.t("Abre el panel como localhost o 127.0.0.1.", "Open the dashboard as localhost or 127.0.0.1."),
        )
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
    if let Some(lang) = asked {
        let cookie = format!("{COOKIE}={}; Path=/; Max-Age=31536000; SameSite=Strict; HttpOnly", lang.code());
        response.headers_mut().extend(HeaderValue::from_str(&cookie).ok().map(|c| (header::SET_COOKIE, c)));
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

async fn list(
    State(panel): State<Arc<Panel>>,
    Extension(lang): Extension<Lang>,
    Query(filter): Query<Filter>,
) -> Response {
    let only = match filter.ver.as_deref() {
        Some("acceso") => Some(Verdict::Access),
        Some("revisar") => Some(Verdict::Review),
        Some("intentos") => Some(Verdict::Attempt),
        _ => None,
    };
    read(&panel, lang, |store| list_page(&panel, lang, store, only, filter.pag.unwrap_or(1).max(1)).map(Some))
}

async fn incident(State(panel): State<Arc<Panel>>, Extension(lang): Extension<Lang>, Path(id): Path<i64>) -> Response {
    read(&panel, lang, |store| Ok(store.incident(id)?.map(|i| incident_page(&panel, lang, &i))))
}

fn read(panel: &Panel, lang: Lang, page: impl FnOnce(&Store) -> rusqlite::Result<Option<Html>>) -> Response {
    let store = panel.store.lock().unwrap_or_else(|e| e.into_inner());
    match page(&store) {
        Ok(Some(page)) => response::Html(page.into_string()).into_response(),
        Ok(None) => {
            let text = lang
                .t("Este incidente no existe o ya se ha borrado.", "This incident does not exist or has been deleted.");
            problem(lang, StatusCode::NOT_FOUND, text)
        }
        Err(e) => {
            let text = lang.t("No puedo leer la base de datos.", "I cannot read the database.");
            eprintln!("vigia: {text} {e}");
            problem(lang, StatusCode::INTERNAL_SERVER_ERROR, text)
        }
    }
}

fn problem(lang: Lang, status: StatusCode, text: &str) -> Response {
    let headline = html! { h1 { span .respuesta { (text) } } p { a href="/" { (lang.t("Volver al panel", "Back to the dashboard")) } } };
    let page = layout(lang, text, None, headline, html! {});
    (status, response::Html(page.into_string())).into_response()
}

/// La torre vigila la ciudad: noche en calma, un hilo de humo o un incendio, según lo peor que haya.
fn layout(lang: Lang, title: &str, worst: Option<Verdict>, headline: Html, content: Html) -> Html {
    html! {
        (DOCTYPE)
        html lang=(lang.code()) {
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
                            @let other = lang.t(Lang::En, Lang::Es);
                            a .idioma href={ "?lang=" (other.code()) } lang=(other.code()) hreflang=(other.code()) {
                                (other.t("Español", "English"))
                            }
                            p .lema {
                                (lang.t(
                                    "Lee los logs de tu servidor, reconoce los ataques y te dice si alguien ha entrado.",
                                    "Reads your server logs, recognises attacks and tells you if anyone got in.",
                                ))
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

/// El cielo de cada veredicto. Lo usan la cabecera, las estampas y la lista.
fn sky(verdict: Option<Verdict>) -> &'static str {
    match verdict {
        Some(Verdict::Access) => "fuego",
        Some(Verdict::Review) => "humo",
        _ => "calma",
    }
}

fn list_page(panel: &Panel, lang: Lang, store: &Store, only: Option<Verdict>, page: u32) -> rusqlite::Result<Html> {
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
        Some(Verdict::Access) => {
            (lang.t("Han entrado", "Someone got in"), lang.t("Sí, han entrado.", "Yes, they got in."))
        }
        Some(Verdict::Review) => (lang.t("Hay que mirar", "Needs a look"), lang.t("No hay señales.", "No sign of it.")),
        _ => (lang.t("En calma", "All calm"), lang.t("No hay señales.", "No sign of it.")),
    };
    let last_access = match access {
        0 => None,
        _ => store.incidents(Some(Verdict::Access), 1)?.into_iter().next(),
    };
    let headline = html! {
        h1 { span .pregunta { (lang.t("¿Me han entrado?", "Has anyone got in?")) } " " span .respuesta { (answer) } }
        @if let Some(i) = &last_access {
            @if let Some((ts, user, _)) = &i.host.entered {
                p {
                    (clean(lang.ip(&i.ip), 45))
                    (lang.t(" atacó SSH y entró como «", " attacked SSH and got in as “")) (clean(user, 32)) (lang.t("» el ", "” on "))
                    (time(*ts, lang.t("%d/%m a las %H:%M", "%d %b at %H:%M"))) "."
                }
            }
        } @else if review > 0 {
            p {
                @match (lang, review) {
                    (Lang::Es, 1) => "Pero hay un ataque que conviene mirar.",
                    (Lang::Es, _) => { "Pero hay " (review) " ataques que conviene mirar." }
                    (Lang::En, 1) => "But there is one attack worth a look.",
                    (Lang::En, _) => { "But there are " (review) " attacks worth a look." }
                }
            }
        } @else if attempts > 0 {
            p { (lang.t("Lo han intentado, pero no consta en los logs que lo consiguieran.", "They tried, but the logs show no sign that it worked.")) }
        } @else {
            p { (lang.t("Todavía no he visto ningún ataque.", "I have not seen any attacks yet.")) }
        }
    };

    let print = |verdict: Verdict, total: u64| {
        let (key, seal, name, meaning) = match verdict {
            Verdict::Access => (
                "acceso",
                "侵入",
                lang.t("Han entrado", "Got in"),
                lang.t("Atacaron SSH y consiguieron acceso.", "They attacked SSH and gained access."),
            ),
            Verdict::Review => (
                "revisar",
                "不審",
                lang.t("Por revisar", "To review"),
                lang.t(
                    "El ataque tuvo respuesta. Puede no ser nada, pero míralo.",
                    "The attack got an answer. It may be nothing, but take a look.",
                ),
            ),
            Verdict::Attempt => (
                "intentos",
                "未遂",
                lang.t("Solo intentos", "Attempts only"),
                lang.t("Atacaron y no hay señales de que funcionara.", "They attacked, with no sign that it worked."),
            ),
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
        None => ("", lang.t("Todos los ataques", "All attacks")),
        Some(Verdict::Access) => ("ver=acceso&", lang.t("Los que han entrado", "The ones that got in")),
        Some(Verdict::Review) => ("ver=revisar&", lang.t("Los que hay que revisar", "The ones to review")),
        Some(Verdict::Attempt) => ("ver=intentos&", lang.t("Los que solo lo intentaron", "The ones that only tried")),
    };
    let content = html! {
        section .como aria-labelledby="como" {
            div .ancho {
                h2 #como { (lang.t("Cómo funciona", "How it works")) }
                ol {
                    li {
                        (drawing("apunta"))
                        div {
                            h3 { (lang.t("Tu servidor lo apunta todo", "Your server writes it all down")) }
                            p {
                                (lang.t(
                                    "Cada visita a la web y cada intento de entrar por SSH queda escrito en sus logs.",
                                    "Every visit to the website and every attempt to log in over SSH ends up in its logs.",
                                ))
                            }
                        }
                    }
                    li {
                        (drawing("lee"))
                        div {
                            h3 { (lang.t("Vigía lo lee al momento", "Vigía reads it right away")) }
                            p {
                                (lang.t("Compara cada línea con ", "It checks every line against ")) (DEEDS.len())
                                (lang.t(" reglas que describen ataques conocidos.", " rules that describe known attacks."))
                            }
                        }
                    }
                    li {
                        (drawing("avisa"))
                        div {
                            h3 { (lang.t("Y toca la campana", "And rings the bell")) }
                            p {
                                (lang.t(
                                    "Te dice quién ha sido, qué ha hecho y si ha entrado. Solo mira y avisa: no bloquea a nadie.",
                                    "It tells you who it was, what they did and whether they got in. It only watches and warns: it blocks nobody.",
                                ))
                            }
                        }
                    }
                }
            }
        }
        section .ancho aria-labelledby="incidentes" {
            h2 #incidentes { (lang.t("Qué ha pasado en tu servidor", "What has happened on your server")) }
            nav .estampas aria-label=(lang.t("Filtrar los ataques", "Filter the attacks")) {
                (print(Verdict::Access, access))
                (print(Verdict::Review, review))
                (print(Verdict::Attempt, attempts))
            }
            div .elegido {
                h3 { (chosen) }
                @if only.is_some() { a href="/#incidentes" { (lang.t("Ver todos", "See all")) } }
            }
            @if incidents.is_empty() {
                p .vacio { (lang.t("No hay ninguno.", "There are none.")) }
            } @else {
                ol .incidentes {
                    @for i in &incidents {
                        li {
                            span class={ "lamina " (sky(Some(i.verdict))) } { (drawing("casa")) }
                            div {
                                a .ip href={ "/incidente/" (i.id) } {
                                    b { (summary(lang, &i.host)) }
                                    span .mono { (clean(lang.ip(&i.ip), 45)) }
                                }
                                @if let Some((status, uri)) = answered(&i.host) {
                                    p {
                                        (lang.t("El servidor respondió ", "The server answered ")) (status) (lang.t(" a ", " to "))
                                        span .mono { (clean(uri, 80)) }
                                    }
                                }
                            }
                            span .cuando { (verdict_name(lang, i.verdict)) (time(i.host.last, lang.t("%d/%m %H:%M", "%d %b %H:%M"))) }
                        }
                    }
                }
            }
            @if pages > 1 {
                nav .paginas aria-label=(lang.t("Páginas", "Pages")) {
                    @if page > 1 { a rel="prev" href={ "/?" (key) "pag=" (page - 1) "#incidentes" } { (lang.t("Más recientes", "Newer")) } }
                    span { (lang.t("Página ", "Page ")) (page) (lang.t(" de ", " of ")) (pages) }
                    @if u64::from(page) < pages { a rel="next" href={ "/?" (key) "pag=" (page + 1) "#incidentes" } { (lang.t("Más antiguos", "Older")) } }
                }
            }
        }
        section .noche aria-labelledby="tecnicas" {
            div .ancho {
                h2 #tecnicas { (lang.t("Qué han intentado", "What they have tried")) }
                p {
                    (lang.t(
                        "Cada farolillo es una forma de atacar. Se enciende cuando alguien la usa contra tu servidor.",
                        "Each lantern is a way to attack. It lights up when someone uses it against your server.",
                    ))
                }
                ol .farolillos {
                    @for (id, icon, es, en) in WAYS {
                        @let total = seen.get(*id).copied().unwrap_or(0);
                        li .encendido[total > 0] {
                            span .farol { (drawing("farol")) (drawing(icon)) }
                            b { (lang.t(es, en)) }
                            span {
                                @match total {
                                    0 => (lang.t("Nadie", "Nobody")),
                                    1 => (lang.t("1 ataque", "1 attack")),
                                    _ => { (total) (lang.t(" ataques", " attacks")) }
                                }
                            }
                            (technique(id))
                        }
                    }
                }
            }
        }
        section .ancho aria-labelledby="accesos" {
            h2 #accesos { (lang.t("¿Conoces a esta gente?", "Do you know these people?")) }
            @if logins.is_empty() {
                p .nota { (lang.t("Nadie más ha entrado por SSH.", "Nobody else has logged in over SSH.")) }
            } @else {
                p .nota {
                    (lang.t(
                        "Han entrado por SSH sin atacar antes. Si no reconoces a alguien, puede que tenga una contraseña o una clave tuya.",
                        "They logged in over SSH without attacking first. If you do not recognise someone, they may have one of your passwords or keys.",
                    ))
                }
                ul .tablillas {
                    @for (ip, host) in &logins {
                        @for l in &host.logins {
                            li {
                                p { b { (clean(&l.user, 32)) } (lang.t(" desde ", " from ")) span .mono { (clean(lang.ip(ip), 45)) } }
                                p { (clean(&l.method, 32)) ", " (times(lang, l.count)) }
                            }
                        }
                    }
                }
            }
        }
        (footer(panel, lang, incidents.iter().map(|i| &i.host)))
    };
    Ok(layout(lang, title, worst, headline, content))
}

fn incident_page(panel: &Panel, lang: Lang, incident: &Incident) -> Html {
    let Incident { ip, verdict, host, .. } = incident;
    let ip = clean(lang.ip(ip), 45);
    let answer = match verdict {
        Verdict::Access => lang.t("Ha entrado.", "They got in."),
        Verdict::Review => lang.t("Conviene mirarlo.", "Worth a look."),
        Verdict::Attempt => lang.t("Solo lo intentó.", "They only tried."),
    };
    let headline = html! {
        h1 { span .pregunta .mono { (ip) } " " span .respuesta { (answer) } }
        p { (summary(lang, host)) ", " (when(lang, host)) "." }
    };
    let content = html! {
        section .ancho aria-labelledby="cronologia" {
            p { a href="/#incidentes" { (lang.t("Ver todos los ataques", "See all attacks")) } }
            h2 #cronologia { (lang.t("Qué hizo, paso a paso", "What they did, step by step")) }
            ol .cronologia {
                @for step in report::timeline(host, lang) {
                    @let id = if step.entered { Some(VALID_ACCOUNT) } else { step.technique };
                    li .entro[step.entered] .contesto[step.answered] {
                        span .disco { (drawing(WAYS.iter().find(|w| Some(w.0) == id).map_or("fallo", |w| w.1))) }
                        div {
                            (time(step.ts, lang.t("%d/%m, %H:%M:%S", "%d %b, %H:%M:%S")))
                            @if let Some(deed) = deed(lang, &step.title) {
                                h3 { (capital(deed)) @if step.count > 1 { " " span .veces { (times(lang, step.count)) } } }
                                p { (step.title) " " @if let Some(id) = id { (technique(id)) } }
                            } @else {
                                h3 { (step.title.replacen("ENTRÓ", "Entró", 1).replacen("GOT IN", "Got in", 1)) @if step.count > 1 { " " span .veces { (times(lang, step.count)) } } }
                                @if let Some(id) = id { p { (lang.t("Con una cuenta que existe ", "With an existing account ")) (technique(id)) } }
                            }
                            @if !step.detail.is_empty() { p .papel .mono { (step.detail) } }
                        }
                    }
                }
            }
            @if let Some(failures) = report::failures(host, lang) { p { (lang.t("En total: ", "In total: ")) (failures) "." } }
        }
        (footer(panel, lang, std::iter::once(host)))
    };
    layout(lang, &ip, Some(*verdict), headline, content)
}

fn footer<'a>(panel: &'a Panel, lang: Lang, hosts: impl Iterator<Item = &'a Host>) -> Html {
    let rules = report::sigma_rules(&panel.authors, hosts);
    html! {
        footer .ancho {
            @if !rules.is_empty() {
                h2 { (lang.t("Reglas de SigmaHQ", "SigmaHQ rules")) }
                p {
                    (lang.t("De ", "From ")) a href="https://github.com/SigmaHQ/sigma" { "SigmaHQ" }
                    (lang.t(", con licencia DRL 1.1. Autores:", ", under the DRL 1.1 licence. Authors:"))
                }
                ul { @for (title, author) in rules { li { span lang="en" { (title) } ": " (author) } } }
            }
            p {
                (lang.t("Vigilando ", "Watching ")) (panel.logs.join(", "))
                (lang.t(". Horas en la zona del servidor (UTC", ". Times are in the server time zone (UTC")) (Local::now().format("%:z")) ")." }
        }
    }
}

/// Una pieza de `torre.svg`.
fn drawing(id: &str) -> Html {
    html! { svg class=(id) aria-hidden="true" focusable="false" { use href={ "#" (id) } {} } }
}

fn verdict_name(lang: Lang, verdict: Verdict) -> Html {
    match verdict {
        Verdict::Access => html! { b .acceso { (lang.t("Ha entrado", "Got in")) } },
        Verdict::Review => html! { b .revisar { (lang.t("Por revisar", "To review")) } },
        Verdict::Attempt => html! { b { (lang.t("Solo intento", "Attempt only")) } },
    }
}

/// La frase de una regla, por su título en cualquiera de los dos idiomas.
fn deed(lang: Lang, title: &str) -> Option<&'static str> {
    DEEDS.iter().find(|d| lang.rule(d.0) == title).map(|d| lang.t(d.1, d.2))
}

fn times(lang: Lang, count: u64) -> String {
    match (lang, count) {
        (Lang::Es, 1) => "1 vez".into(),
        (Lang::Es, _) => format!("{count} veces"),
        (Lang::En, 1) => "once".into(),
        (Lang::En, _) => format!("{count} times"),
    }
}

fn capital(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or(String::new(), |c| c.to_uppercase().chain(chars).collect())
}

fn answered(host: &Host) -> Option<&(u16, String)> {
    host.alerts.values().find_map(|a| a.answered.as_ref())
}

/// Lo que hizo, en una frase.
fn summary(lang: Lang, host: &Host) -> String {
    if let Some((_, user, method)) = &host.entered {
        let user = clean(user, 32);
        let guessed = method == "password" && host.verdict() == Some(Verdict::Access);
        return match (lang, guessed) {
            (Lang::Es, true) => format!("Probó contraseñas y entró por SSH como «{user}»"),
            (Lang::Es, false) => format!("Atacó y después entró por SSH como «{user}» ({})", clean(method, 32)),
            (Lang::En, true) => format!("Tried passwords and got in over SSH as “{user}”"),
            (Lang::En, false) => format!("Attacked and then got in over SSH as “{user}” ({})", clean(method, 32)),
        };
    }
    let deeds: Vec<_> = DEEDS.iter().filter(|d| host.alerts.contains_key(d.0)).map(|d| lang.t(d.1, d.2)).collect();
    let and = lang.t("y", "and");
    capital(&match deeds[..] {
        [] => host.alerts.keys().map(|t| lang.rule(t)).collect::<Vec<_>>().join(", "),
        [one] => one.into(),
        [a, b] => format!("{a} {and} {b}"),
        [a, b, c] => format!("{a}, {b} {and} {c}"),
        [a, b, ..] => format!("{a}, {b} {and} {} {}", deeds.len() - 2, lang.t("cosas más", "more things")),
    })
}

/// Desde cuándo hasta cuándo, sin repetir el día ni la hora si son los mismos.
fn when(lang: Lang, host: &Host) -> Html {
    let same = |format: &str| {
        let show = |ts: DateTime<Utc>| ts.with_timezone(&Local).format(format).to_string();
        show(host.first) == show(host.last)
    };
    let (day, hour) = (lang.t("%d/%m/%Y", "%d %b %Y"), "%H:%M");
    let full = lang.t("%d/%m/%Y a las %H:%M", "%d %b %Y at %H:%M");
    if same(full) {
        html! { (lang.t("el ", "on ")) (time(host.first, full)) }
    } else if same(day) {
        html! {
            (lang.t("el ", "on ")) (time(host.first, day)) (lang.t(", de ", ", from ")) (time(host.first, hour))
            (lang.t(" a ", " to ")) (time(host.last, hour))
        }
    } else {
        html! { (lang.t("del ", "from ")) (time(host.first, full)) (lang.t(" al ", " to ")) (time(host.last, full)) }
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
    use super::{DEEDS, Lang, WAYS, asked_lang, browser_lang, deed};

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
                    for lang in [Lang::Es, Lang::En] {
                        assert!(deed(lang, lang.rule(title)).is_some(), "falta la frase de «{title}»");
                    }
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

    #[test]
    fn el_idioma_elegido_gana_al_del_navegador() {
        let lang = |cookie: &str, accept: &str| {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert("cookie", cookie.parse().unwrap());
            headers.insert("accept-language", accept.parse().unwrap());
            browser_lang(&headers)
        };
        assert_eq!(lang("", "en-GB,en;q=0.9,es;q=0.8"), Lang::En);
        assert_eq!(lang("otra=1; vigia_lang=es", "en-GB"), Lang::Es);
        assert_eq!(lang("vigia_lang=en", "es-ES"), Lang::En);
        assert_eq!(lang("", ""), Lang::Es);
        assert_eq!(asked_lang("ver=acceso&lang=en"), Some(Lang::En));
        assert_eq!(asked_lang("lang=<script>"), None);
    }
}
