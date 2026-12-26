//! HTTP probe and fingerprint: status, headers, TLS certificate and
//! technology hints.

use std::sync::{Arc, Mutex};

use regex::Regex;
use reqwest::Url;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use serde_json::{Map, Value, json};
use x509_parser::prelude::*;

use crate::net::{Net, NetArgs, Reply};
use crate::{Failure, Outcome};

const MAX_BODY: usize = 512 * 1024;
const MAX_REDIRECTS: usize = 5;

#[derive(Debug, clap::Parser)]
#[command(
    name = "dani-cyber-http",
    about = "Probe an in-scope URL: headers, TLS certificate and technology hints"
)]
pub struct Args {
    /// Target http(s) URL.
    pub url: String,
    /// Do not follow redirects.
    #[arg(long)]
    pub no_redirect: bool,
    #[command(flatten)]
    pub net: NetArgs,
}

pub fn run(args: &Args) -> Result<Outcome, Failure> {
    let net = Net::open(&args.net, None, None)?;
    let mut url = Url::parse(&args.url)
        .map_err(|err| Failure::Refused(format!("invalid URL {:?}: {err}", args.url)))?;
    let mut redirects = Vec::new();
    let mut blocked = None;
    let reply = loop {
        let reply = match net.send("GET", &url, &[], None, MAX_BODY) {
            Ok(reply) => reply,
            // A rejected certificate is a result, not a dead end.
            Err(Failure::Failed(error)) if url.scheme() == "https" => {
                let tls = tls_info(&net, &url)?;
                return Ok(Outcome::ok(json!({
                    "url": url.as_str(),
                    "http_error": error,
                    "tls": tls,
                    "redirects": redirects,
                })));
            }
            Err(failure) => return Err(failure),
        };
        let next = reply
            .header("location")
            .filter(|_| (300..400).contains(&reply.status) && !args.no_redirect)
            .and_then(|location| url.join(location).ok());
        let Some(next) = next else { break reply };
        redirects.push(json!({"status": reply.status, "to": next.as_str()}));
        // A target-controlled redirect out of scope is reported, not followed.
        if let Err(reason) = net.permits(&next, "GET") {
            blocked = Some(reason);
            break reply;
        }
        if redirects.len() > MAX_REDIRECTS {
            blocked = Some(format!("more than {MAX_REDIRECTS} redirects"));
            break reply;
        }
        url = next;
    };

    let mut report = json!({
        "url": url.as_str(),
        "status": reply.status,
        "headers": headers_json(&reply),
        "title": title(&reply.text()),
        "technologies": technologies(&reply),
        "missing_security_headers": missing_security_headers(&reply, url.scheme() == "https"),
        "body_bytes": reply.body.len(),
        "body_truncated": reply.truncated,
        "redirects": redirects,
    });
    if let Some(reason) = blocked {
        report["redirect_not_followed"] = json!(reason);
    }
    if url.scheme() == "https" {
        report["tls"] =
            tls_info(&net, &url).unwrap_or_else(|failure| json!({"error": failure.message()}));
    }
    Ok(Outcome::ok(report))
}

/// Headers as an object; repeated names are joined. Cookie values are
/// dropped: only names and attributes matter for posture.
fn headers_json(reply: &Reply) -> Value {
    let mut map = Map::new();
    for (name, value) in &reply.headers {
        let value = if name == "set-cookie" {
            redact_cookie(value)
        } else {
            value.clone()
        };
        match map.get_mut(name) {
            Some(Value::String(existing)) => {
                existing.push_str(", ");
                existing.push_str(&value);
            }
            _ => {
                map.insert(name.clone(), Value::String(value));
            }
        }
    }
    Value::Object(map)
}

fn redact_cookie(value: &str) -> String {
    let (pair, attributes) = value.split_once(';').unwrap_or((value, ""));
    let name = pair.split_once('=').map_or(pair, |(name, _)| name);
    if attributes.is_empty() {
        format!("{name}=<redacted>")
    } else {
        format!("{name}=<redacted>;{attributes}")
    }
}

fn title(body: &str) -> Option<String> {
    let pattern = Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("title regex compiles");
    let text = pattern.captures(body)?.get(1)?.as_str();
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(text.chars().take(200).collect())
}

/// Hints only: headers and markup can lie.
fn technologies(reply: &Reply) -> Vec<String> {
    let mut found = Vec::new();
    for name in [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-generator",
        "via",
    ] {
        if let Some(value) = reply.header(name) {
            found.push(format!("{name}: {value}"));
        }
    }
    let cookies = [
        ("PHPSESSID", "PHP"),
        ("JSESSIONID", "Java servlet"),
        ("ASP.NET_SessionId", "ASP.NET"),
        ("csrftoken", "Django"),
        ("laravel_session", "Laravel"),
        ("_rails", "Rails"),
        ("connect.sid", "Express"),
    ];
    for (name, value) in &reply.headers {
        if name == "set-cookie" {
            let cookie = value.split('=').next().unwrap_or_default();
            for (marker, tech) in cookies {
                if cookie.contains(marker) {
                    found.push(format!("{tech} (cookie {cookie})"));
                }
            }
        }
    }
    let body = reply.text();
    for (marker, tech) in [
        ("/wp-content/", "WordPress"),
        ("__NEXT_DATA__", "Next.js"),
        ("ng-version=", "Angular"),
        ("data-reactroot", "React"),
        ("__NUXT__", "Nuxt"),
        ("swagger-ui", "Swagger UI"),
    ] {
        if body.contains(marker) {
            found.push(format!("{tech} (markup)"));
        }
    }
    let generator =
        Regex::new(r#"(?i)<meta\s+name=["']generator["']\s+content=["']([^"']{1,100})"#)
            .expect("generator regex compiles");
    if let Some(found_generator) = generator.captures(&body) {
        found.push(format!("generator: {}", &found_generator[1]));
    }
    found.dedup();
    found
}

fn missing_security_headers(reply: &Reply, https: bool) -> Vec<&'static str> {
    let csp = reply.header("content-security-policy").unwrap_or_default();
    [
        ("strict-transport-security", https),
        ("content-security-policy", true),
        ("x-content-type-options", true),
        ("x-frame-options", !csp.contains("frame-ancestors")),
        ("referrer-policy", true),
    ]
    .into_iter()
    .filter(|(name, wanted)| *wanted && reply.header(name).is_none())
    .map(|(name, _)| name)
    .collect()
}

/// Records the chain verification result instead of aborting, so invalid
/// certificates can still be inspected. Handshake signatures stay verified.
#[derive(Debug)]
struct Recording {
    inner: Arc<WebPkiServerVerifier>,
    error: Mutex<Option<String>>,
}

impl ServerCertVerifier for Recording {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Err(err) =
            self.inner
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
            && let Ok(mut error) = self.error.lock()
        {
            *error = Some(err.to_string());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn tls_info(net: &Net, url: &Url) -> Result<Value, Failure> {
    let failed = |err: &dyn std::fmt::Display| Failure::Failed(format!("TLS probe failed: {err}"));
    // ring, like reqwest: aws-lc would add a C toolchain for post-quantum
    // key exchange, which a certificate probe does not need.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|err| failed(&err))?;
    let verifier = Arc::new(Recording {
        inner,
        error: Mutex::new(None),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| failed(&err))?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
    let name = ServerName::try_from(host.to_string()).map_err(|err| failed(&err))?;
    let mut connection =
        ClientConnection::new(Arc::new(config), name).map_err(|err| failed(&err))?;
    let mut tunnel = net.connect_tls(url)?;
    while connection.is_handshaking() {
        connection
            .complete_io(&mut tunnel.stream)
            .map_err(|err| failed(&err))?;
    }
    let certificates = connection.peer_certificates().unwrap_or_default();
    let error = verifier.error.lock().ok().and_then(|error| error.clone());
    let mut info = json!({
        "version": connection.protocol_version().and_then(|version| version.as_str()),
        "cipher": connection
            .negotiated_cipher_suite()
            .and_then(|suite| suite.suite().as_str()),
        "chain_trusted": error.is_none(),
        "chain_error": error,
        "chain_length": certificates.len(),
    });
    if let Some(leaf) = certificates.first() {
        info["certificate"] = certificate(leaf.as_ref())?;
    }
    Ok(info)
}

fn certificate(der: &[u8]) -> Result<Value, Failure> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|err| Failure::Failed(format!("cannot parse the certificate: {err}")))?;
    let names: Vec<String> = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san| {
            san.value
                .general_names
                .iter()
                .map(|name| name.to_string())
                .collect()
        })
        .unwrap_or_default();
    Ok(json!({
        "subject": cert.subject().to_string(),
        "issuer": cert.issuer().to_string(),
        "subject_alt_names": names,
        "serial": cert.raw_serial_as_string(),
        "not_before": cert.validity().not_before.to_string(),
        "not_after": cert.validity().not_after.to_string(),
        "expired_or_not_yet_valid": !cert.validity().is_valid(),
        "signature_algorithm_oid": cert.signature_algorithm.algorithm.to_id_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(headers: &[(&str, &str)], body: &str) -> Reply {
        Reply {
            status: 200,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
            truncated: false,
            elapsed: Default::default(),
        }
    }

    #[test]
    fn fingerprints_headers_cookies_and_markup() {
        let reply = reply(
            &[
                ("server", "nginx/1.2"),
                ("set-cookie", "PHPSESSID=secret; HttpOnly"),
                ("content-security-policy", "frame-ancestors 'none'"),
            ],
            "<title>\n A  page </title><script id=__NEXT_DATA__></script>",
        );
        let tech = technologies(&reply);
        assert!(tech.contains(&"server: nginx/1.2".to_string()), "{tech:?}");
        assert!(tech.iter().any(|t| t.starts_with("PHP")), "{tech:?}");
        assert!(tech.iter().any(|t| t.starts_with("Next.js")), "{tech:?}");
        assert_eq!(title(&reply.text()).as_deref(), Some("A page"));
        let headers = headers_json(&reply);
        assert_eq!(headers["set-cookie"], "PHPSESSID=<redacted>; HttpOnly");
        assert_eq!(
            missing_security_headers(&reply, false),
            ["x-content-type-options", "referrer-policy"]
        );
    }
}
