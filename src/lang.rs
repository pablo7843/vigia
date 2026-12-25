//! Español e inglés. En la terminal manda el sistema o `--lang`; en el panel, el navegador.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Es,
    En,
}

/// Los títulos de nuestras reglas. Se guardan en español en la base de datos y se traducen al
/// enseñarlos; los de SigmaHQ ya vienen en inglés.
const RULES: &[(&str, &str)] = &[
    ("Salto de directorios en la ruta", "Directory traversal in the path"),
    ("Búsqueda de archivos con secretos", "Search for files with secrets"),
    ("Log4Shell (JNDI)", "Log4Shell (JNDI)"),
    ("Escaneo de rutas", "Path scan"),
    ("Fuerza bruta SSH", "SSH brute force"),
    ("Fuerza bruta SSH lenta", "Slow SSH brute force"),
    ("Sondeo de usuarios SSH", "SSH user probing"),
];

impl Lang {
    pub fn t<T>(self, es: T, en: T) -> T {
        match self {
            Lang::Es => es,
            Lang::En => en,
        }
    }

    pub fn code(self) -> &'static str {
        self.t("es", "en")
    }

    /// `es`, `en-GB`, `en_US.UTF-8`… Los idiomas que no tenemos salen en inglés; `C` no dice nada.
    pub fn parse(tag: &str) -> Option<Lang> {
        let name = tag.split(['-', '_', '.', ';']).next().unwrap_or_default().trim().to_ascii_lowercase();
        match name.as_str() {
            "" | "c" | "posix" | "*" => None,
            "es" => Some(Lang::Es),
            _ => Some(Lang::En),
        }
    }

    /// La primera variable que tenga algo es la que cuenta, como en cualquier programa de Unix.
    pub fn from_env() -> Lang {
        ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .find_map(|name| std::env::var(name).ok().filter(|v| !v.is_empty()))
            .and_then(|v| Lang::parse(&v))
            .unwrap_or(Lang::Es)
    }

    /// El idioma preferido de `Accept-Language`: los navegadores lo ponen el primero.
    pub fn from_header(accept: &str) -> Option<Lang> {
        accept.split(',').find_map(Lang::parse)
    }

    pub fn rule(self, title: &str) -> &str {
        match RULES.iter().find(|r| r.0 == title) {
            Some((_, en)) if self == Lang::En => en,
            _ => title,
        }
    }

    /// La IP de un incidente, o que no la hay.
    pub fn ip(self, ip: &str) -> &str {
        if ip == crate::detect::NO_IP { self.t(ip, "no IP") } else { ip }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconoce_el_idioma() {
        for (tag, lang) in [
            ("es_ES.UTF-8", Some(Lang::Es)),
            ("es", Some(Lang::Es)),
            ("en_US.UTF-8", Some(Lang::En)),
            ("fr-FR", Some(Lang::En)),
            ("est", Some(Lang::En)),
            ("C.UTF-8", None),
            ("", None),
        ] {
            assert_eq!(Lang::parse(tag), lang, "{tag}");
        }
        assert_eq!(Lang::from_header("es-ES,es;q=0.9,en;q=0.8"), Some(Lang::Es));
        assert_eq!(Lang::from_header("de,es;q=0.5"), Some(Lang::En));
        assert_eq!(Lang::from_header("*"), None);
    }

    #[test]
    fn todas_nuestras_reglas_tienen_traduccion() {
        let mut found = 0;
        for text in [include_str!("../rules/web.yml"), include_str!("../rules/ssh.yml")] {
            // Las que no llevan autor solo sirven de base a otras y no se enseñan
            for rule in text.split("\n---").filter(|r| r.contains("\nauthor:")) {
                let title = rule.lines().find_map(|l| l.strip_prefix("title: ")).unwrap().trim();
                assert!(RULES.iter().any(|r| r.0 == title), "falta traducir «{title}»");
                found += 1;
            }
        }
        assert_eq!(found, RULES.len());
    }
}
