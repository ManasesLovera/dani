//! Endpoint discovery: same-origin crawl, robots.txt, sitemaps, OpenAPI
//! documents, JavaScript bundles and source maps.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::LazyLock;

use regex::Regex;
use reqwest::Url;
use serde_json::{Value, json};

use crate::net::{Net, NetArgs};
use crate::{Failure, Outcome};

const MAX_BODY: usize = 2 * 1024 * 1024;
/// Upper bound on listed endpoints so hostile pages cannot grow the report.
const MAX_ENDPOINTS: usize = 2000;
/// Links that are listed but never requested: a plain GET may change state.
const RISKY: [&str; 5] = ["logout", "signout", "sign-out", "delete", "remove"];
const SPEC_PATHS: [&str; 5] = [
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/api-docs",
    "/openapi.yaml",
];

static HTML_LINK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)')"#)
        .expect("link regex compiles")
});
/// Quoted absolute URLs and root-relative paths inside scripts.
static JS_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"["'`](https?://[^"'`\s<>]{3,300}|/[A-Za-z0-9_\-][A-Za-z0-9_\-./{}:?=&%]{0,300})["'`]"#,
    )
    .expect("script URL regex compiles")
});
static SOURCE_MAP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)//[#@]\s*sourceMappingURL=(\S+)\s*$").expect("source map regex compiles")
});
static LOC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<loc>\s*(.*?)\s*</loc>").expect("sitemap regex compiles"));

#[derive(Debug, clap::Parser)]
#[command(
    name = "dani-cyber-discover",
    about = "Discover endpoints of an in-scope web application (same origin only)"
)]
pub struct Args {
    /// Starting http(s) URL.
    pub url: String,
    /// Link depth to crawl from the starting page.
    #[arg(long, default_value_t = 2)]
    pub depth: u8,
    /// Most requests to send.
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u16).range(1..=500))]
    pub max_requests: u16,
    #[command(flatten)]
    pub net: NetArgs,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Page,
    Script,
    SourceMap,
    Robots,
    Sitemap,
    Spec,
}

#[derive(Default)]
struct Found {
    /// URL or `METHOD URL` to the places that mentioned it.
    endpoints: BTreeMap<String, BTreeSet<&'static str>>,
    external: BTreeSet<String>,
    source_maps: BTreeMap<String, Vec<String>>,
    specs: Vec<Value>,
    status: BTreeMap<String, u16>,
}

impl Found {
    fn add(&mut self, key: String, source: &'static str) {
        if self.endpoints.len() < MAX_ENDPOINTS || self.endpoints.contains_key(&key) {
            self.endpoints.entry(key).or_default().insert(source);
        }
    }
}

/// Resolves `raw` against `base`, dropping fragments and non-HTTP schemes.
fn resolve(base: &Url, raw: &str) -> Option<Url> {
    let raw = raw.trim().replace("&amp;", "&");
    if raw.is_empty() || raw.starts_with('#') {
        return None;
    }
    let mut url = base.join(&raw).ok()?;
    url.set_fragment(None);
    matches!(url.scheme(), "http" | "https").then_some(url)
}

fn html_links(body: &str) -> impl Iterator<Item = (bool, &str)> {
    HTML_LINK.captures_iter(body).filter_map(|found| {
        let value = found.get(2).or_else(|| found.get(3))?.as_str();
        Some((found[1].eq_ignore_ascii_case("src"), value))
    })
}

fn script_urls(body: &str) -> impl Iterator<Item = &str> {
    JS_URL
        .captures_iter(body)
        .filter_map(|found| found.get(1).map(|m| m.as_str()))
}

/// `robots.txt` paths and sitemap links.
fn robots_entries(body: &str) -> (Vec<&str>, Vec<&str>) {
    let mut paths = Vec::new();
    let mut sitemaps = Vec::new();
    for line in body.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.split('#').next().unwrap_or_default().trim();
        if value.is_empty() {
            continue;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "allow" | "disallow" if !value.contains('*') => paths.push(value),
            "sitemap" => sitemaps.push(value),
            _ => {}
        }
    }
    (paths, sitemaps)
}

/// `(METHOD, path)` pairs of an OpenAPI or Swagger JSON document.
fn openapi_operations(document: &Value) -> Vec<(String, String)> {
    if document.get("openapi").is_none() && document.get("swagger").is_none() {
        return Vec::new();
    }
    let prefix = document["basePath"]
        .as_str()
        .unwrap_or_default()
        .trim_end_matches('/');
    let mut operations = Vec::new();
    let Some(paths) = document["paths"].as_object() else {
        return operations;
    };
    for (path, item) in paths {
        let Some(item) = item.as_object() else {
            continue;
        };
        for method in item.keys() {
            if ["get", "put", "post", "delete", "patch", "head", "options"]
                .contains(&method.as_str())
            {
                operations.push((method.to_ascii_uppercase(), format!("{prefix}{path}")));
            }
        }
    }
    operations
}

struct Crawl<'a> {
    origin: Url,
    net: &'a Net,
    queue: VecDeque<(Url, Kind, u8)>,
    queued: BTreeSet<String>,
    found: Found,
}

impl Crawl<'_> {
    /// Queues a same-origin URL the scope allows. Anything else is only
    /// listed: requesting it would be a scope violation.
    fn push(&mut self, url: Url, kind: Kind, depth: u8) {
        if url.origin() != self.origin.origin() {
            if self.found.external.len() < MAX_ENDPOINTS {
                self.found.external.insert(url.to_string());
            }
            return;
        }
        let path = url.path().to_ascii_lowercase();
        if RISKY.iter().any(|word| path.contains(word)) || self.net.permits(&url, "GET").is_err() {
            return;
        }
        if self.queued.insert(url.to_string()) {
            self.queue.push_back((url, kind, depth));
        }
    }

    fn link(&mut self, base: &Url, raw: &str, source: &'static str, depth: u8, max_depth: u8) {
        let Some(url) = resolve(base, raw) else {
            return;
        };
        let path = url.path().to_ascii_lowercase();
        if path.ends_with(".js") || path.ends_with(".mjs") {
            self.found.add(url.to_string(), source);
            self.push(url, Kind::Script, depth);
            return;
        }
        if [
            ".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff", ".woff2", ".ico",
        ]
        .iter()
        .any(|ext| path.ends_with(ext))
        {
            return;
        }
        self.found.add(url.to_string(), source);
        if depth < max_depth {
            self.push(url, Kind::Page, depth + 1);
        }
    }

    fn visit(&mut self, url: &Url, kind: Kind, depth: u8, max_depth: u8, body: &str) {
        match kind {
            Kind::Page => {
                for (is_src, raw) in html_links(body) {
                    let source = if is_src { "html-src" } else { "html" };
                    self.link(url, raw, source, depth, max_depth);
                }
                // Inline scripts.
                for raw in script_urls(body) {
                    if let Some(found) = resolve(url, raw) {
                        self.found.add(found.to_string(), "inline-script");
                    }
                }
            }
            Kind::Script => {
                for raw in script_urls(body) {
                    if let Some(found) = resolve(url, raw) {
                        self.found.add(found.to_string(), "javascript");
                    }
                }
                if let Some(map) = SOURCE_MAP.captures(body)
                    && let Some(map) = resolve(url, &map[1])
                {
                    self.push(map, Kind::SourceMap, depth);
                }
            }
            Kind::SourceMap => {
                let Ok(map) = serde_json::from_str::<Value>(body) else {
                    return;
                };
                let strings = |key: &str| {
                    map[key]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                };
                let sources = strings("sources").take(200).map(str::to_string).collect();
                self.found.source_maps.insert(url.to_string(), sources);
                for content in strings("sourcesContent") {
                    for raw in script_urls(content) {
                        if let Some(found) = resolve(url, raw) {
                            self.found.add(found.to_string(), "source-map");
                        }
                    }
                }
            }
            Kind::Robots => {
                let (paths, sitemaps) = robots_entries(body);
                for path in paths {
                    if let Some(found) = resolve(url, path) {
                        self.found.add(found.to_string(), "robots");
                    }
                }
                for sitemap in sitemaps {
                    if let Some(found) = resolve(url, sitemap) {
                        self.push(found, Kind::Sitemap, depth);
                    }
                }
            }
            Kind::Sitemap => {
                for found in LOC.captures_iter(body) {
                    let Some(next) = resolve(url, &found[1]) else {
                        continue;
                    };
                    if next.path().ends_with(".xml") {
                        self.push(next, Kind::Sitemap, depth);
                    } else {
                        self.link(url, next.as_str(), "sitemap", depth, max_depth);
                    }
                }
            }
            Kind::Spec => match serde_json::from_str::<Value>(body) {
                Ok(document) => {
                    let operations = openapi_operations(&document);
                    if operations.is_empty() {
                        return;
                    }
                    for (method, path) in &operations {
                        if let Ok(found) = self.origin.join(path) {
                            self.found.add(format!("{method} {found}"), "openapi");
                        }
                    }
                    self.found
                        .specs
                        .push(json!({"url": url.as_str(), "operations": operations.len()}));
                }
                Err(_) if body.starts_with("openapi:") || body.starts_with("swagger:") => {
                    self.found
                        .specs
                        .push(json!({"url": url.as_str(), "note": "YAML document, not parsed"}));
                }
                Err(_) => {}
            },
        }
    }
}

pub fn run(args: &Args) -> Result<Outcome, Failure> {
    let net = Net::open(&args.net, None, None)?;
    let seed = Url::parse(&args.url)
        .map_err(|err| Failure::Refused(format!("invalid URL {:?}: {err}", args.url)))?;
    let mut crawl = Crawl {
        origin: seed.clone(),
        net: &net,
        queue: VecDeque::new(),
        queued: BTreeSet::from([seed.to_string()]),
        found: Found::default(),
    };
    // The seed is the user's own target: it goes through the gate as is, so
    // an out-of-scope seed is refused (and recorded) rather than skipped.
    crawl.queue.push_back((seed.clone(), Kind::Page, 0));
    let well_known = [
        ("/robots.txt", Kind::Robots),
        ("/sitemap.xml", Kind::Sitemap),
    ]
    .into_iter()
    .chain(SPEC_PATHS.into_iter().map(|path| (path, Kind::Spec)));
    for (path, kind) in well_known {
        if let Ok(url) = seed.join(path) {
            crawl.push(url, kind, 0);
        }
    }

    let mut sent = 0u16;
    let mut errors = Vec::new();
    let mut stopped = None;
    while let Some((url, kind, depth)) = crawl.queue.pop_front() {
        if sent >= args.max_requests {
            stopped = Some("request limit reached".to_string());
            break;
        }
        sent += 1;
        let reply = match net.send("GET", &url, &[], None, MAX_BODY) {
            Ok(reply) => reply,
            Err(Failure::Refused(reason)) if sent == 1 => return Err(Failure::Refused(reason)),
            // A budget or kill-switch refusal: keep what was already found.
            Err(Failure::Refused(reason)) => {
                stopped = Some(reason);
                break;
            }
            Err(failure) if sent == 1 => return Err(failure),
            Err(failure) => {
                errors.push(failure.message().to_string());
                continue;
            }
        };
        crawl.found.status.insert(url.to_string(), reply.status);
        if let Some(location) = reply.header("location")
            && (300..400).contains(&reply.status)
            && let Some(next) = resolve(&url, location)
        {
            crawl.found.add(next.to_string(), "redirect");
            crawl.push(next, kind, depth);
        } else if (200..300).contains(&reply.status) {
            crawl.visit(&url, kind, depth, args.depth, &reply.text());
        }
    }

    let found = crawl.found;
    let endpoints: Vec<Value> = found
        .endpoints
        .iter()
        .map(|(key, sources)| {
            let mut entry = json!({"url": key, "sources": sources});
            if let Some(status) = found.status.get(key) {
                entry["status"] = json!(status);
            }
            entry
        })
        .collect();
    Ok(Outcome::ok(json!({
        "target": seed.as_str(),
        "requests_sent": sent,
        "endpoints": endpoints,
        "external": found.external,
        "openapi": found.specs,
        "source_maps": found.source_maps,
        "errors": errors,
        "stopped": stopped,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_links_scripts_robots_and_openapi() {
        let html = r#"<a href="/a?x=1&amp;y=2">a</a><script src='app.js'></script>"#;
        let links: Vec<_> = html_links(html).collect();
        assert_eq!(links, [(false, "/a?x=1&amp;y=2"), (true, "app.js")]);
        let base = Url::parse("http://h/dir/page").unwrap();
        assert_eq!(
            resolve(&base, links[0].1).unwrap().as_str(),
            "http://h/a?x=1&y=2"
        );
        assert!(resolve(&base, "javascript:alert(1)").is_none());

        let js = r#"fetch("/api/users");const u='https://cdn.example/x';let a="text""#;
        let urls: Vec<_> = script_urls(js).collect();
        assert_eq!(urls, ["/api/users", "https://cdn.example/x"]);

        let (paths, maps) = robots_entries(
            "User-agent: *\nDisallow: /admin # x\nDisallow: /*.php\nSitemap: http://h/s.xml\n",
        );
        assert_eq!((paths, maps), (vec!["/admin"], vec!["http://h/s.xml"]));

        let spec = json!({"swagger": "2.0", "basePath": "/v1/",
            "paths": {"/u": {"get": {}, "post": {}, "parameters": []}}});
        assert_eq!(
            openapi_operations(&spec),
            [
                ("GET".to_string(), "/v1/u".to_string()),
                ("POST".to_string(), "/v1/u".to_string())
            ]
        );
        assert!(openapi_operations(&json!({"paths": {"/u": {"get": {}}}})).is_empty());
    }
}
