//! Pasa los eventos por las reglas y junta lo que hizo cada IP.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Utc};
use rsigma_eval::event::JsonEvent;
use rsigma_eval::result::MatchDetailLevel;
use rsigma_eval::{CorrelationConfig, CorrelationEngine, EvaluationResult, ResultBody};
use rsigma_parser::parse_sigma_yaml;
use serde::{Deserialize, Serialize};

use crate::logs::{Event, Kind, SPACED_QUERY};

type Time = DateTime<Utc>;

// Van dentro del programa: se copia un solo archivo al servidor.
const WEB_RULES: &[&str] = &[
    include_str!("../rules/web.yml"),
    include_str!("../rules/sigmahq/web_java_payload_in_access_logs.yml"),
    include_str!("../rules/sigmahq/web_jndi_exploit.yml"),
    include_str!("../rules/sigmahq/web_path_traversal_exploitation_attempt.yml"),
    include_str!("../rules/sigmahq/web_source_code_enumeration.yml"),
    include_str!("../rules/sigmahq/web_sql_injection_in_access_logs.yml"),
    include_str!("../rules/sigmahq/web_ssti_in_access_logs.yml"),
    include_str!("../rules/sigmahq/web_susp_useragents.yml"),
    include_str!("../rules/sigmahq/web_susp_windows_path_uri.yml"),
    include_str!("../rules/sigmahq/web_webshell_regeorg.yml"),
    include_str!("../rules/sigmahq/web_win_webshells_in_access_logs.yml"),
    include_str!("../rules/sigmahq/web_xss_in_access_logs.yml"),
];
const SSH_RULES: &[&str] = &[include_str!("../rules/ssh.yml"), include_str!("../rules/sigmahq/lnx_sshd_susp_ssh.yml")];

/// Lo que se guarda cuando la línea no dice de dónde viene.
pub const NO_IP: &str = "sin IP";
const MAX_USERS: usize = 5;
/// Una dirección puede ocupar varios KB; con el principio basta.
const MAX_TEXT: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Verdict {
    /// Ha atacado y no hay señales de que funcionara.
    Attempt = 1,
    /// Algo respondió bien o hubo un acceso después: hay que mirarlo.
    Review,
    /// Entró por SSH después de atacar SSH.
    Access,
}

#[derive(Serialize, Deserialize)]
pub struct Alert {
    pub count: u64,
    pub first: Time,
    pub technique: Option<String>,
    pub sample: String,
    /// Primera petición sospechosa que el servidor contestó con un 2xx.
    pub answered: Option<(u16, String)>,
    ssh: bool,
}

#[derive(Serialize, Deserialize)]
pub struct Login {
    pub first: Time,
    pub user: String,
    pub method: String,
    pub count: u64,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Host {
    /// Fila en la base de datos.
    #[serde(skip)]
    pub id: Option<i64>,
    pub first: Time,
    pub last: Time,
    /// Lo peor de lo que ya se ha avisado.
    pub told: Option<Verdict>,
    pub alerts: BTreeMap<String, Alert>,
    pub failures: u64,
    pub users: Vec<String>,
    pub more_users: bool,
    pub logins: Vec<Login>,
    /// Primer acceso posterior a una alerta, y si esa alerta era de SSH.
    pub entered: Option<(Time, String, String)>,
    after_ssh_alert: bool,
}

impl Host {
    pub fn verdict(&self) -> Option<Verdict> {
        if self.alerts.is_empty() {
            None
        } else if self.after_ssh_alert {
            Some(Verdict::Access)
        } else if self.entered.is_some() || self.alerts.values().any(|a| a.answered.is_some()) {
            Some(Verdict::Review)
        } else {
            Some(Verdict::Attempt)
        }
    }
}

pub struct Detector {
    web: CorrelationEngine,
    ssh: CorrelationEngine,
    /// Autor de cada regla: la licencia de SigmaHQ pide citarlo en los avisos.
    pub authors: HashMap<String, String>,
    pub hosts: HashMap<String, Host>,
}

impl Detector {
    pub fn new() -> Self {
        let mut authors = HashMap::new();
        // Dos motores: así el texto de una petición web no dispara reglas de SSH
        let web = engine(WEB_RULES, &mut authors);
        let ssh = engine(SSH_RULES, &mut authors);
        Detector { web, ssh, authors, hosts: HashMap::new() }
    }

    /// Devuelve la IP cuyo incidente ha cambiado.
    pub fn process(&mut self, event: &Event) -> Option<String> {
        let is_ssh = !matches!(event.kind, Kind::Web { .. });
        let engine = if is_ssh { &mut self.ssh } else { &mut self.web };
        let json = JsonEvent::borrow(&event.fields);
        let mut results = Vec::new();
        // El tope evita que una línea con "repeated 4000000000 times" bloquee el programa
        for _ in 0..event.times.min(1000) {
            results.extend(engine.process_event_at(&json, event.ts.timestamp()));
        }
        if results.is_empty() && !matches!(event.kind, Kind::SshFail { .. } | Kind::SshLogin { .. }) {
            return None;
        }

        let ip = event.ip.clone().unwrap_or_else(|| NO_IP.into());
        let host = self.hosts.entry(ip.clone()).or_insert_with(|| Host { first: event.ts, ..Default::default() });
        host.last = host.last.max(event.ts);
        for result in &results {
            host.add_alert(event, result, is_ssh);
        }
        match &event.kind {
            Kind::SshFail { user } => {
                host.failures += u64::from(event.times);
                let user = short(user);
                if !host.users.contains(&user) {
                    if host.users.len() < MAX_USERS {
                        host.users.push(user);
                    } else {
                        host.more_users = true;
                    }
                }
            }
            Kind::SshLogin { user, method } => host.add_login(event.ts, user, method),
            _ => {}
        }
        Some(ip)
    }
}

impl Host {
    fn add_alert(&mut self, event: &Event, result: &EvaluationResult, ssh: bool) {
        let sample = match &event.kind {
            Kind::Web { uri, .. } => uri.as_str(),
            _ => event.fields["message"].as_str().unwrap_or_default(),
        };
        let alert = self.alerts.entry(result.header.rule_title.clone()).or_insert_with(|| Alert {
            count: 0,
            first: event.ts,
            technique: result.header.tags.iter().find_map(|t| technique(t)),
            sample: String::new(),
            answered: None,
            ssh,
        });
        alert.count += 1;
        let ResultBody::Detection(detection) = &result.body else {
            return;
        };

        // Lo sospechoso está en la dirección, no solo en el user-agent o el referer
        let spaced = event.fields[SPACED_QUERY].as_str().unwrap_or_default();
        let in_uri = detection.matched_fields.iter().find(|m| {
            m.field.starts_with("cs-uri")
                || m.field == "keyword" && m.value.as_str().is_some_and(|v| sample.contains(v) || spaced.contains(v))
        });
        if alert.sample.is_empty() {
            let elsewhere =
                detection.matched_fields.iter().filter(|m| m.field != "cs-method").find_map(|m| m.value.as_str());
            alert.sample = short(if in_uri.is_some() { sample } else { elsewhere.unwrap_or(sample) });
        }
        if let Kind::Web { status: status @ 200..=299, uri } = &event.kind
            && in_uri.is_some()
            && alert.answered.is_none()
        {
            alert.answered = Some((*status, short(uri)));
        }
    }

    fn add_login(&mut self, ts: Time, user: &str, method: &str) {
        match self.logins.iter_mut().find(|l| l.user == user && l.method == method) {
            Some(login) => login.count += 1,
            None => self.logins.push(Login { first: ts, user: user.into(), method: method.into(), count: 1 }),
        }
        let after_ssh_alert = self.alerts.values().any(|a| a.ssh);
        if !self.alerts.is_empty() && (self.entered.is_none() || after_ssh_alert && !self.after_ssh_alert) {
            self.entered = Some((ts, user.into(), method.into()));
            self.after_ssh_alert = after_ssh_alert;
        }
    }
}

fn engine(rules: &[&str], authors: &mut HashMap<String, String>) -> CorrelationEngine {
    // Sin esto, cada fallo a partir del quinto sería otra alerta
    let mut engine = CorrelationEngine::new(CorrelationConfig { suppress: Some(3600), ..Default::default() });
    // Por defecto calla las coincidencias por palabra clave (SQLi, XSS…)
    engine.set_match_detail(MatchDetailLevel::Summary);
    for text in rules {
        let collection = parse_sigma_yaml(text).expect("regla incluida válida");
        for rule in &collection.rules {
            if let Some(author) = &rule.author {
                authors.insert(rule.title.clone(), author.clone());
            }
        }
        engine.add_collection(&collection).expect("regla incluida válida");
    }
    engine
}

fn short(text: &str) -> String {
    text.chars().take(MAX_TEXT).collect()
}

/// `attack.t1110.001` → `T1110.001`
fn technique(tag: &str) -> Option<String> {
    let id = tag.strip_prefix("attack.t")?;
    id.starts_with(|c: char| c.is_ascii_digit()).then(|| format!("T{id}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::parse;

    /// Lo que manda un formulario del navegador: los espacios van como `+`. Unas reglas los buscan
    /// así y otras como `%20`.
    #[test]
    fn ataques_con_los_espacios_como_mas() {
        for uri in ["/buscar?q=1%27+UNION+SELECT+usuario%2cclave+FROM+clientes--", "/ver?x=new+java.lang.String"] {
            let mut detector = Detector::new();
            let line = format!(r#"203.0.113.40 - - [23/Dec/2026:10:00:00 +0000] "GET {uri} HTTP/1.1" 200 5 "-" "-""#);
            detector.process(&parse(&line).unwrap());
            let host = detector.hosts.get("203.0.113.40").unwrap_or_else(|| panic!("no salta con {uri}"));
            // Contestó un 200, y se enseña tal como está en el log
            assert_eq!(host.verdict(), Some(Verdict::Review), "{uri}");
            assert!(host.alerts.values().any(|a| a.answered.as_ref().is_some_and(|(_, u)| u == uri)));
        }
    }
}
