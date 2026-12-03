//! Native Sign in with ChatGPT for eligible plan-authorized Responses requests.
//! OAuth credentials are separate from model configuration and never exposed
//! to the agent's tools. Only the official OpenAI endpoints are used.
//! Initial implementation supports a single saved account per RsClaw profile.

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::{digest, rand::{SecureRandom, SystemRandom}, signature};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::HashMap, fs, io::Write, path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH}};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream}};

const ISSUER: &str = "https://auth.openai.com";
const AUTHORIZE: &str = "https://auth.openai.com/api/accounts/authorize";
const TOKEN: &str = "https://auth.openai.com/api/accounts/oauth/token";
const DISCOVERY: &str = "https://auth.openai.com/.well-known/openid-configuration";
const RESOURCE: &str = "https://api.openai.com/v1";
const PLAN_SCOPE: &str = "chatgpt.tokens.use.direct";
const SCOPES: &str = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";
const CALLBACK: &str = "/auth/callback";

#[derive(Serialize, Deserialize)]
struct Session {
    access_token: String,
    refresh_token: String,
    id_token: String,
    expires_at: u64,
    scopes: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Registration {
    client_id: String,
    issuer: String,
    subject: String,
    email: Option<String>,
    session: Option<Session>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: u64,
    refresh_token: Option<String>,
    id_token: Option<String>,
    scope: Option<String>,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn random_string() -> Result<String> {
    let mut bytes = [0u8; 32];
    SystemRandom::new().fill(&mut bytes).map_err(|_| anyhow!("Random generation failed"))?;
    Ok(B64.encode(bytes))
}

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()?)
}

/// Each configured RsClaw instance gets its own protected registration.
/// Non-Unix platforms need a platform-specific credential-store implementation.
fn locked_dir() -> Result<(PathBuf, fs::File)> {
    #[cfg(not(unix))]
    {
        bail!("ChatGPT sign-in preview is supported on Unix only");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
        let dir = rsclaw_config::loader::base_dir().join("auth").join("chatgpt");
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        let meta = fs::symlink_metadata(&dir)?;
        ensure!(meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
            "ChatGPT credential directory must be a private, non-symlink directory");
        let lock_path = dir.join("session.lock");
        if let Ok(meta) = fs::symlink_metadata(&lock_path) {
            ensure!(meta.is_file() && meta.permissions().mode() & 0o077 == 0,
                "ChatGPT session lock must be a private regular file");
        }
        let lock = fs::OpenOptions::new().read(true).write(true).create(true)
            .truncate(false).mode(0o600).open(lock_path)?;
        fs2::FileExt::try_lock_exclusive(&lock)
            .context("ChatGPT account is busy; retry after the current login or refresh")?;
        Ok((dir, lock))
    }
}

fn read_private<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    ensure!(meta.is_file(), "ChatGPT credential record must be a regular file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(meta.permissions().mode() & 0o077 == 0, "ChatGPT credential record is not private");
    }
    let file = fs::File::open(path)?;
    // Do not include parsed credential contents in any error.
    serde_json::from_reader(file).map(Some).map_err(|_| anyhow!("Invalid ChatGPT credential record"))
}

fn write_private<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().context("Missing credential directory")?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file().set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    serde_json::to_writer(tmp.as_file_mut(), value).map_err(|_| anyhow!("Credential serialization failed"))?;
    tmp.as_file_mut().flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

fn host_id(dir: &Path) -> Result<String> {
    let path = dir.join("host.json");
    if let Some(id) = read_private::<String>(&path)? {
        return Ok(id);
    }
    let id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    write_private(&path, &id)?;
    Ok(id)
}

fn saved(dir: &Path) -> Result<Option<Registration>> {
    read_private(&dir.join("account.json"))
}

fn required_session(record: &Registration) -> Result<&Session> {
    let session = record.session.as_ref().context("Run rsclaw models auth chatgpt-login first")?;
    ensure!(session.scopes.iter().any(|s| s == PLAN_SCOPE),
        "ChatGPT plan use has not been authorized");
    Ok(session)
}

async fn discovery(http: &reqwest::Client) -> Result<Value> {
    let info: Value = http.get(DISCOVERY).send().await?.error_for_status()?.json().await?;
    ensure!(info["issuer"].as_str() == Some(ISSUER), "Unexpected OpenAI identity issuer");
    Ok(info)
}

fn trusted_auth_url(value: &Value) -> Result<url::Url> {
    let url = url::Url::parse(value.as_str().context("Missing OpenAI identity endpoint")?)?;
    ensure!(url.scheme() == "https" && url.host_str() == Some("auth.openai.com")
        && url.port_or_known_default() == Some(443) && url.username().is_empty()
        && url.password().is_none() && url.fragment().is_none(),
        "Untrusted OpenAI identity endpoint");
    Ok(url)
}

fn decode_json(part: &str) -> Result<Value> {
    serde_json::from_slice(&B64.decode(part).map_err(|_| anyhow!("Invalid identity token"))?)
        .map_err(|_| anyhow!("Invalid identity token"))
}

fn validate_claims(claims: &Value, issuer: &str, client_id: &str, nonce: &str, time: u64) -> Result<String> {
    ensure!(claims["iss"].as_str() == Some(issuer), "Identity issuer mismatch");
    let aud = &claims["aud"];
    let audience_ok = aud.as_str() == Some(client_id) ||
        aud.as_array().is_some_and(|a| a.iter().any(|v| v.as_str() == Some(client_id))
            && (a.len() == 1 || claims["azp"].as_str() == Some(client_id)));
    ensure!(audience_ok, "Identity audience mismatch");
    if let Some(azp) = claims["azp"].as_str() {
        ensure!(azp == client_id, "Identity authorized party mismatch");
    }
    ensure!(claims["exp"].as_u64().is_some_and(|exp| exp > time), "Identity token expired");
    if let Some(nbf) = claims["nbf"].as_u64() {
        ensure!(nbf <= time, "Identity token is not yet valid");
    }
    ensure!(claims["nonce"].as_str() == Some(nonce), "Identity nonce mismatch");
    let subject = claims["sub"].as_str().filter(|s| !s.is_empty()).context("Missing identity subject")?;
    Ok(subject.to_owned())
}

async fn validate_identity(http: &reqwest::Client, token: &str, client_id: &str, nonce: &str) -> Result<(String, Option<String>)> {
    let parts: Vec<_> = token.split('.').collect();
    ensure!(parts.len() == 3, "Invalid identity token");
    let header = decode_json(parts[0])?;
    ensure!(header["alg"].as_str() == Some("RS256"), "Unsupported identity signature algorithm");
    let kid = header["kid"].as_str().context("Missing identity key ID")?;
    let info = discovery(http).await?;
    let jwks = trusted_auth_url(&info["jwks_uri"])?;
    let keys: Value = http.get(jwks).send().await?.error_for_status()?.json().await?;
    let key = keys["keys"].as_array().context("Invalid OpenAI JWKS")?.iter()
        .find(|k| k["kid"].as_str() == Some(kid) && k["kty"] == "RSA"
            && k.get("use").is_none_or(|v| v.as_str() == Some("sig"))
            && k.get("alg").is_none_or(|v| v.as_str() == Some("RS256")))
        .context("OpenAI signing key not found")?;
    let n = B64.decode(key["n"].as_str().context("Missing RSA modulus")?)?;
    let e = B64.decode(key["e"].as_str().context("Missing RSA exponent")?)?;
    let sig = B64.decode(parts[2]).map_err(|_| anyhow!("Invalid identity signature"))?;
    let signed = format!("{}.{}", parts[0], parts[1]);
    signature::RsaPublicKeyComponents { n: n.as_slice(), e: e.as_slice() }
        .verify(&signature::RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &sig)
        .map_err(|_| anyhow!("Identity signature verification failed"))?;
    let claims = decode_json(parts[1])?;
    let subject = validate_claims(&claims, ISSUER, client_id, nonce, now()?)?;
    let email = claims["email"].as_str().map(str::to_owned);
    Ok((subject, email))
}

async fn respond(stream: &mut TcpStream, ok: bool) {
    let (status, text) = if ok {
        ("200 OK", "Authorization received. Return to RsClaw in your terminal.")
    } else {
        ("400 Bad Request", "Invalid authorization callback.")
    };
    let response = format!("HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{text}", text.len());
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn parse_callback(request: &str, state: &str) -> Result<HashMap<String, String>> {
    let mut fields = request.lines().next().context("Missing callback request")?.split_whitespace();
    ensure!(fields.next() == Some("GET"), "Invalid callback method");
    let target = fields.next().context("Missing callback target")?;
    ensure!(target.starts_with("/auth/callback?"), "Unexpected callback path");
    let url = url::Url::parse(&format!("http://127.0.0.1{target}"))?;
    ensure!(url.path() == CALLBACK, "Unexpected callback path");
    let mut params = HashMap::new();
    for (key, value) in url.query_pairs() {
        ensure!(params.insert(key.into_owned(), value.into_owned()).is_none(), "Duplicate callback parameter");
    }
    ensure!(params.get("state").is_some_and(|v| v == state), "OAuth state mismatch");
    Ok(params)
}

async fn callback(listener: TcpListener, state: &str) -> Result<HashMap<String, String>> {
    tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            let (mut stream, peer) = listener.accept().await?;
            if !peer.ip().is_loopback() { continue; }
            let result = tokio::time::timeout(Duration::from_secs(4), async {
                let mut buf = Vec::new();
                let mut part = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut part).await?;
                    ensure!(n > 0, "Incomplete callback");
                    buf.extend_from_slice(&part[..n]);
                    ensure!(buf.len() <= 8192, "Callback too large");
                }
                parse_callback(std::str::from_utf8(&buf)?, state)
            }).await;
            match result {
                Ok(Ok(params)) => {
                    respond(&mut stream, true).await;
                    return Ok(params);
                }
                _ => respond(&mut stream, false).await,
            }
        }
    }).await.context("ChatGPT sign-in timed out")?
}

async fn exchange(http: &reqwest::Client, fields: &[(&str, &str)]) -> Result<TokenResponse> {
    let response = http.post(TOKEN).form(fields).send().await?;
    // Never log the OAuth response body (it can contain credentials).
    ensure!(response.status().is_success(), "OpenAI OAuth request failed (HTTP {}); sign in again if required", response.status());
    let result: TokenResponse = response.json().await.map_err(|_| anyhow!("Invalid OpenAI token response"))?;
    ensure!(result.token_type.eq_ignore_ascii_case("bearer") && !result.access_token.is_empty()
        && result.expires_in > 0, "Invalid OAuth token metadata");
    Ok(result)
}

/// Start the official loopback authorization flow. The first account's
/// registration is retained; reauthorization must match the same subject.
pub async fn login() -> Result<()> {
    let (dir, _lock) = locked_dir()?;
    let prior = saved(&dir)?;
    let host = host_id(&dir)?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let redirect = format!("http://127.0.0.1:{}{CALLBACK}", listener.local_addr()?.port());
    let state = random_string()?;
    let nonce = random_string()?;
    let verifier = random_string()?;
    let challenge = B64.encode(digest::digest(&digest::SHA256, verifier.as_bytes()));
    let client_id = prior.as_ref().map(|p| p.client_id.as_str()).unwrap_or("dynamic_agent_client");
    let mut authorize = url::Url::parse(AUTHORIZE)?;
    {
        let mut q = authorize.query_pairs_mut();
        q.append_pair("client_id", client_id)
            .append_pair("ext_agent_host_id", &host)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", &redirect)
            .append_pair("scope", SCOPES)
            .append_pair("resource", RESOURCE)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge_method", "S256")
            .append_pair("code_challenge", &challenge);
        if prior.is_none() {
            q.append_pair("agent_name_hint", "RsClaw");
        }
    }
    println!("Continue with ChatGPT in your browser. Review plan usage permissions there.");
    println!("If your browser does not open, use this one-time URL:\n{authorize}");
    let opener = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
    let _ = std::process::Command::new(opener).arg(authorize.as_str())
        .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null()).spawn();

    let params = callback(listener, &state).await?;
    ensure!(!params.contains_key("error"), "ChatGPT authorization was declined or failed");
    let code = params.get("code").filter(|s| !s.is_empty()).context("Missing authorization code")?;
    let issued = if let Some(prior) = &prior {
        ensure!(params.get("client_id").is_none_or(|id| id == &prior.client_id), "OAuth client mismatch");
        prior.client_id.clone()
    } else {
        params.get("client_id").filter(|id| !id.is_empty() && id.as_str() != "dynamic_agent_client")
            .context("OpenAI did not issue a registered client ID")?.clone()
    };
    let http = client()?;
    let result = exchange(&http, &[
        ("grant_type", "authorization_code"), ("client_id", &issued), ("code", code),
        ("code_verifier", &verifier), ("redirect_uri", &redirect), ("resource", RESOURCE),
    ]).await?;
    let id_token = result.id_token.context("OpenAI did not return an identity token")?;
    let (subject, email) = validate_identity(&http, &id_token, &issued, &nonce).await?;
    if let Some(prior) = &prior {
        ensure!(prior.subject == subject && prior.issuer == ISSUER, "A different account was selected; credentials were not replaced");
    }
    let scopes: Vec<String> = result.scope.as_deref().unwrap_or("").split_whitespace().map(str::to_owned).collect();
    let granted = scopes.iter().any(|s| s == PLAN_SCOPE);
    let session = if granted {
        Some(Session {
            access_token: result.access_token,
            refresh_token: result.refresh_token.filter(|s| !s.is_empty()).context("No renewable ChatGPT session was granted")?,
            id_token, scopes, expires_at: now()?.checked_add(result.expires_in).context("Invalid token expiry")?,
        })
    } else {
        None
    };
    let record = Registration { client_id: issued, issuer: ISSUER.to_owned(), subject, email, session };
    write_private(&dir.join("account.json"), &record)?;
    if !granted {
        bail!("Identity verified, but ChatGPT plan usage was not granted; no inference will be attempted");
    }
    println!("ChatGPT account connected. Use rsclaw models auth chatgpt-models to see available models.");
    Ok(())
}

/// Refresh on demand; use only the approved account's issued client ID.
/// The rotating refresh token and the expiry are persisted atomically.
pub async fn access_token() -> Result<String> {
    let (dir, _lock) = locked_dir()?;
    let mut record = saved(&dir)?.context("Run rsclaw models auth chatgpt-login first")?;
    let session = required_session(&record)?;
    if session.expires_at > now()?.saturating_add(60) {
        return Ok(session.access_token.clone());
    }
    let http = client()?;
    let result = exchange(&http, &[
        ("grant_type", "refresh_token"), ("client_id", &record.client_id),
        ("refresh_token", &session.refresh_token), ("resource", RESOURCE),
    ]).await?;
    let scopes = result.scope.as_deref().map(|s| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
        .unwrap_or_else(|| session.scopes.clone());
    if !scopes.iter().any(|s| s == PLAN_SCOPE) {
        record.session = None;
        write_private(&dir.join("account.json"), &record)?;
        bail!("ChatGPT plan permission is no longer granted; sign in again");
    }
    let next = Session {
        access_token: result.access_token,
        refresh_token: result.refresh_token.filter(|s| !s.is_empty()).unwrap_or_else(|| session.refresh_token.clone()),
        id_token: session.id_token.clone(),
        scopes,
        expires_at: now()?.checked_add(result.expires_in).context("Invalid token expiry")?,
    };
    let token = next.access_token.clone();
    record.session = Some(next);
    write_private(&dir.join("account.json"), &record)?;
    Ok(token)
}

pub async fn models() -> Result<Vec<(String, String)>> {
    let token = access_token().await?;
    let response = client()?.get(format!("{RESOURCE}/models")).bearer_auth(token).send().await?;
    ensure!(response.status().is_success(), "ChatGPT model catalog request failed (HTTP {})", response.status());
    let catalog: Value = response.json().await?;
    let models = catalog["models"].as_array().context("Unexpected ChatGPT model catalog")?;
    Ok(models.iter().filter(|m| m["visibility"] == "list").filter_map(|m| {
        let slug = m["slug"].as_str()?.to_owned();
        let label = m["display_name"].as_str().unwrap_or(&slug).to_owned();
        Some((slug, label))
    }).collect())
}

pub fn status() -> Result<()> {
    let (dir, _lock) = locked_dir()?;
    match saved(&dir)? {
        None => println!("ChatGPT is not connected."),
        Some(record) => {
            println!("ChatGPT account: {}", record.email.as_deref().unwrap_or("(verified account)"));
            println!("Plan permission: {}", if required_session(&record).is_ok() { "granted" } else { "not active" });
            println!("Manage access and usage in ChatGPT Settings.");
        }
    }
    Ok(())
}

pub async fn logout() -> Result<()> {
    let (dir, _lock) = locked_dir()?;
    let Some(mut record) = saved(&dir)? else {
        println!("ChatGPT is not connected.");
        return Ok(());
    };
    let Some(session) = record.session.take() else {
        println!("ChatGPT is already signed out.");
        return Ok(());
    };
    // Stop local usage even if the authorization server is unreachable.
    write_private(&dir.join("account.json"), &record)?;
    let revoke: Result<()> = async {
        let http = client()?;
        let info = discovery(&http).await?;
        let endpoint = trusted_auth_url(&info["revocation_endpoint"])?;
        let response = http.post(endpoint).form(&[
            ("token", session.refresh_token.as_str()), ("token_type_hint", "refresh_token"),
            ("client_id", record.client_id.as_str()),
        ]).send().await?;
        ensure!(response.status().is_success(), "OAuth revocation failed");
        Ok(())
    }.await;
    if revoke.is_err() {
        println!("Signed out locally. Remote revocation could not be confirmed; disconnect RsClaw in ChatGPT Settings.");
    } else {
        println!("Signed out; renewable session revoked.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn callback_rejects_mismatched_state_and_duplicates() {
        assert!(parse_callback("GET /auth/callback?state=wrong&code=abc HTTP/1.1\r\n", "right").is_err());
        assert!(parse_callback("GET /auth/callback?state=right&state=right&code=abc HTTP/1.1\r\n", "right").is_err());
        let p = parse_callback("GET /auth/callback?state=right&code=abc HTTP/1.1\r\n", "right").unwrap();
        assert_eq!(p["code"], "abc");
    }

    #[test]
    fn validates_identity_binding() {
        let mut claims = json!({"iss":ISSUER,"aud":"client","nonce":"fresh","sub":"account","exp":200});
        assert_eq!(validate_claims(&claims, ISSUER, "client", "fresh", 100).unwrap(), "account");
        assert!(validate_claims(&claims, ISSUER, "other", "fresh", 100).is_err());
        assert!(validate_claims(&claims, ISSUER, "client", "wrong", 100).is_err());
        assert!(validate_claims(&claims, ISSUER, "client", "fresh", 200).is_err());
        claims["aud"] = json!(["client","another"]);
        assert!(validate_claims(&claims, ISSUER, "client", "fresh", 100).is_err());
    }

    #[test]
    fn rejects_non_openai_identity_urls() {
        assert!(trusted_auth_url(&json!("https://auth.openai.com.example.org/keys")).is_err());
        assert!(trusted_auth_url(&json!("http://auth.openai.com/keys")).is_err());
        assert!(trusted_auth_url(&json!("https://auth.openai.com/keys")).is_ok());
    }
}
