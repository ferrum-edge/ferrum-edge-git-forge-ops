use std::io::Write;

use reqwest::Client;
use serde::Deserialize;

#[derive(Debug, Clone)]
pub struct DeliveryResult {
    pub login: String,
    pub key_fingerprint: String,
    pub encrypted_b64: String,
}

#[derive(Debug, Deserialize)]
struct SshKey {
    key: String,
}

/// An age recipient for a published `ssh-ed25519` or `ssh-rsa` public key.
///
/// age 0.13 deprecates `age::ssh::Recipient` for new encryption because SSH
/// keys are not post-quantum, and points to `age::pq` keys instead. Delivery
/// still needs it: GitHub publishes only SSH keys for a user, and the recipient
/// decrypts with `age -d -i ~/.ssh/id_ed25519` (or `id_rsa`). This type is the
/// one place that names the deprecated API; the `ssh-ed25519` and `ssh-rsa`
/// stanzas it produces are the same age v1 format earlier releases wrote.
///
/// It holds only public key material. gitforgeops never accepts an SSH private
/// key and never performs RSA signing or decryption.
#[derive(Debug, Clone)]
pub struct SshRecipient(
    #[allow(deprecated)] // SSH keys are the only recipients GitHub publishes.
    age::ssh::Recipient,
);

impl SshRecipient {
    /// Parse one OpenSSH public key line. `None` for an unsupported or
    /// malformed key (for example ECDSA, or SSH-RSA below 2048 bits).
    #[allow(deprecated)] // See the type documentation.
    pub fn parse(openssh: &str) -> Option<Self> {
        openssh.parse::<age::ssh::Recipient>().ok().map(Self)
    }

    /// Age-encrypt `value` to this recipient as ASCII-armored text.
    pub fn encrypt(&self, value: &[u8]) -> crate::error::Result<String> {
        encrypt_for_ssh_recipient(self, value)
    }
}

/// Age-encrypt bytes for a parsed SSH recipient.
///
/// Kept separate from GitHub key discovery so the supported Ed25519 and RSA
/// public-recipient paths can be exercised without network access. This
/// operation uses only public key material; gitforgeops never accepts an SSH
/// private key and never performs RSA signing or decryption.
pub fn encrypt_for_ssh_recipient(
    recipient: &SshRecipient,
    value: &[u8],
) -> crate::error::Result<String> {
    let recipients: [&dyn age::Recipient; 1] = [&recipient.0];
    let encryptor = age::Encryptor::with_recipients(recipients.into_iter())
        .map_err(|e| crate::error::Error::Config(format!("age encryptor init: {e}")))?;

    let mut out = Vec::new();
    let mut writer = encryptor
        .wrap_output(
            age::armor::ArmoredWriter::wrap_output(&mut out, age::armor::Format::AsciiArmor)
                .map_err(|e| crate::error::Error::HttpClient(format!("age armor: {e}")))?,
        )
        .map_err(|e| crate::error::Error::HttpClient(format!("age wrap: {e}")))?;
    writer
        .write_all(value)
        .map_err(|e| crate::error::Error::HttpClient(format!("age write: {e}")))?;
    let armored = writer
        .finish()
        .map_err(|e| crate::error::Error::HttpClient(format!("age finish: {e}")))?;
    armored
        .finish()
        .map_err(|e| crate::error::Error::HttpClient(format!("age armor finish: {e}")))?;

    String::from_utf8(out)
        .map_err(|e| crate::error::Error::HttpClient(format!("age output was not UTF-8: {e}")))
}

/// A recipient's first age-compatible SSH public key, discovered once.
///
/// Discovery is a rate-limited GitHub request walk, so a batch that
/// delivers several credentials to one recipient resolves this snapshot once
/// and encrypts each value locally with [`DeliveryRecipient::encrypt`]. The
/// snapshot holds only public key material.
#[derive(Debug, Clone)]
pub struct DeliveryRecipient {
    login: String,
    key_fingerprint: String,
    recipient: SshRecipient,
}

impl DeliveryRecipient {
    /// The GitHub login whose published key this snapshot holds.
    pub fn login(&self) -> &str {
        &self.login
    }

    /// SHA-256 fingerprint of the discovered key, or `"unknown"`.
    pub fn key_fingerprint(&self) -> &str {
        &self.key_fingerprint
    }

    /// Age-encrypt `value` to this recipient's discovered key. No network I/O.
    pub fn encrypt(&self, value: &[u8]) -> crate::error::Result<DeliveryResult> {
        Ok(DeliveryResult {
            login: self.login.clone(),
            key_fingerprint: self.key_fingerprint.clone(),
            encrypted_b64: self.recipient.encrypt(value)?,
        })
    }
}

/// Discover `login`'s first compatible SSH public key from GitHub.
///
/// Returns `Ok(None)` only after all public-key pages were searched without a
/// usable recipient. Callers refuse credential publication when delivery is
/// required; incomplete discovery returns an error instead of "no usable keys".
///
/// `token` is the read-only workflow token (`GITHUB_TOKEN`), never the
/// provisioner token: with it the walk spends the token's quota instead of
/// the anonymous 60-per-hour budget shared by every process behind the same
/// egress IP. `None` (or a blank token) discovers anonymously. See
/// [`fetch_ssh_recipient`].
pub async fn discover_recipient(
    client: &Client,
    login: &str,
    token: Option<&str>,
) -> crate::error::Result<Option<DeliveryRecipient>> {
    discover_recipient_at(
        client,
        crate::secrets::DEFAULT_GITHUB_API_BASE,
        login,
        token,
    )
    .await
}

/// [`discover_recipient`] against an explicit GitHub API origin.
///
/// Production callers use [`discover_recipient`], which pins
/// [`crate::secrets::DEFAULT_GITHUB_API_BASE`]. Tests inject an in-process
/// loopback origin.
///
/// Refuses a `login` that is not a GitHub login (see
/// [`is_valid_github_login`]) before any request, since it is interpolated
/// into the key endpoint path.
pub async fn discover_recipient_at(
    client: &Client,
    api_base: &str,
    login: &str,
    token: Option<&str>,
) -> crate::error::Result<Option<DeliveryRecipient>> {
    check_recipient_login(login)?;
    let url = format!("{}/users/{login}/keys", api_base.trim_end_matches('/'));
    let Some((recipient, fingerprint)) = fetch_ssh_recipient(client, &url, token).await? else {
        return Ok(None);
    };
    Ok(Some(DeliveryRecipient {
        login: login.to_string(),
        key_fingerprint: fingerprint,
        recipient,
    }))
}

/// Refuse a credential recipient that is not a GitHub login (see
/// [`is_valid_github_login`]).
///
/// Key discovery checks this itself, but commands that take a recipient call
/// it first, before any state lock, bundle read or request.
pub fn check_recipient_login(login: &str) -> crate::error::Result<()> {
    if is_valid_github_login(login) {
        return Ok(());
    }
    Err(crate::error::Error::Config(format!(
        "Refusing credential recipient {login:?}: not a valid GitHub login"
    )))
}

/// Whether `login` is a GitHub user or app bot login.
///
/// Same rule as `LOGIN_RE` in `.github/scripts/merge_context.py`: an ASCII
/// alphanumeric first character followed by at most 38 alphanumerics or
/// hyphens, or by at most 33 of them and a `[bot]` suffix.
pub fn is_valid_github_login(login: &str) -> bool {
    let Some(rest) = login.strip_prefix(|c: char| c.is_ascii_alphanumeric()) else {
        return false;
    };
    let (body, max) = match rest.strip_suffix("[bot]") {
        Some(body) => (body, 33),
        None => (rest, 38),
    };
    body.len() <= max && body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Fetch the PR author's SSH public keys from GitHub and age-encrypt `value`
/// to the first compatible key.
///
/// For a single value only. Callers delivering several values to one
/// recipient use [`discover_recipient`] once and [`DeliveryRecipient::encrypt`]
/// per value. `Ok(None)` and `token` mean what they do for
/// [`discover_recipient`].
pub async fn deliver_to_author(
    client: &Client,
    login: &str,
    value: &[u8],
    token: Option<&str>,
) -> crate::error::Result<Option<DeliveryResult>> {
    match discover_recipient(client, login, token).await? {
        Some(recipient) => recipient.encrypt(value).map(Some),
        None => Ok(None),
    }
}

/// Maximum key-discovery requests per recipient discovery.
pub const MAX_SSH_KEY_PAGES: usize = 20;

/// Discover the first age-compatible public recipient from a GitHub-style key
/// endpoint. Pagination stays on that endpoint and stops at a bounded page cap.
/// No credential plaintext is passed to key discovery.
///
/// With a non-blank `token` every page is requested with
/// `Authorization: Bearer <token>`, so the walk uses that token's rate limit.
/// The token only ever reaches the original key endpoint: the pagination
/// check below runs before a page is requested, and the client follows no
/// redirects. Anonymous discovery stays the fallback: without a token, and
/// for the rest of the walk after GitHub answers 401 to the token (an expired
/// or revoked `GITHUB_TOKEN` must not break a lookup that needs none).
///
/// An exhausted rate limit (429, or 403 with `x-ratelimit-remaining: 0` or a
/// `retry-after`) is reported as such, with when to retry.
pub async fn fetch_ssh_recipient(
    client: &Client,
    keys_url: &str,
    token: Option<&str>,
) -> crate::error::Result<Option<(SshRecipient, String)>> {
    let mut first_url = reqwest::Url::parse(keys_url)
        .map_err(|e| crate::error::Error::Config(format!("SSH keys endpoint: {e}")))?;
    first_url.query_pairs_mut().append_pair("per_page", "100");
    let mut url = first_url.clone();
    let mut token = token.map(str::trim).filter(|token| !token.is_empty());
    for page in 0..MAX_SSH_KEY_PAGES {
        let mut resp = send_key_page(client, &url, token).await?;
        if token.is_some() && resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            crate::eoutln!(
                "warning: GitHub rejected GITHUB_TOKEN (401) for SSH key discovery; \
                 continuing unauthenticated, under the anonymous rate limit"
            );
            token = None;
            resp = send_key_page(client, &url, token).await?;
        }

        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let rate_limit = rate_limit_exhausted(status, resp.headers());
            let body = crate::http_client::read_error_body(resp).await;
            let message = match rate_limit {
                Some(retry) => format!(
                    "GitHub API rate limit exhausted during SSH key discovery ({}); {retry}. \
                     GitHub said: {body}",
                    if token.is_some() {
                        "authenticated with GITHUB_TOKEN"
                    } else {
                        "unauthenticated request: set GITHUB_TOKEN to use a token's quota \
                         instead of the anonymous 60 requests per hour shared by this egress IP"
                    }
                ),
                None => body,
            };
            return Err(crate::error::Error::ApiError { status, message });
        }
        // Decided now, refused only if this page holds no compatible key: a
        // key already found does not depend on the pagination header.
        let next = next_key_page(resp.headers());
        let keys: Vec<SshKey> = resp
            .json()
            .await
            .map_err(|e| crate::error::Error::HttpClient(e.to_string()))?;
        for ssh_key in keys {
            let trimmed = ssh_key.key.trim();
            let Some(recipient) = SshRecipient::parse(trimmed) else {
                continue;
            };
            let fingerprint = fingerprint_for(trimmed).unwrap_or_else(|| "unknown".to_string());
            return Ok(Some((recipient, fingerprint)));
        }
        let Some(next) = next? else {
            return Ok(None);
        };
        if page + 1 == MAX_SSH_KEY_PAGES {
            return Err(crate::error::Error::Config(
                "SSH key discovery exceeds pagination safety cap; recipient search is incomplete"
                    .into(),
            ));
        }
        url = reqwest::Url::parse(&next).map_err(|_| {
            crate::error::Error::HttpClient("invalid SSH key pagination URL".into())
        })?;
        if url.origin() != first_url.origin()
            || url.path() != first_url.path()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(crate::error::Error::HttpClient(
                "SSH key pagination must stay on the original key endpoint".into(),
            ));
        }
    }
    Err(crate::error::Error::Config(
        "SSH key discovery did not complete".into(),
    ))
}

async fn send_key_page(
    client: &Client,
    url: &reqwest::Url,
    token: Option<&str>,
) -> crate::error::Result<reqwest::Response> {
    let mut request = client
        .get(url.clone())
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", super::github_api::GITHUB_API_USER_AGENT);
    if let Some(token) = token {
        request = request
            .bearer_auth(token)
            .header("X-GitHub-Api-Version", "2022-11-28");
    }
    request
        .send()
        .await
        .map_err(|e| crate::error::Error::HttpClient(e.to_string()))
}

/// When to retry, if `status` and `headers` say GitHub's rate limit is
/// exhausted: a 429, or a 403 carrying `x-ratelimit-remaining: 0` or a
/// `retry-after` (GitHub's primary and secondary limits). `None` for any
/// other failure.
pub fn rate_limit_exhausted(status: u16, headers: &reqwest::header::HeaderMap) -> Option<String> {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
    };
    let retry_after = header("retry-after").and_then(|value| value.parse::<u64>().ok());
    let remaining_zero = header("x-ratelimit-remaining") == Some("0");
    if status != 429 && !(status == 403 && (remaining_zero || retry_after.is_some())) {
        return None;
    }
    if let Some(seconds) = retry_after {
        return Some(format!("retry after {seconds} second(s)"));
    }
    if let Some(reset) = header("x-ratelimit-reset").and_then(|value| value.parse::<u64>().ok()) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0);
        return Some(format!(
            "retry after the quota resets at unix time {reset} (in {} second(s))",
            reset.saturating_sub(now)
        ));
    }
    Some("retry later".to_string())
}

/// The next key page announced across every `Link` header of a response.
///
/// An unreadable or ambiguous value could hide a next page, and stopping
/// there would end the recipient search early, so it is refused; so are two
/// different `next` targets. The caller still checks the target's origin and
/// path before requesting it.
fn next_key_page(headers: &reqwest::header::HeaderMap) -> crate::error::Result<Option<String>> {
    use crate::policy::github_override::{next_link, NextLink};
    let refused = || crate::error::Error::HttpClient("invalid SSH key pagination header".into());
    let mut next: Option<String> = None;
    for value in headers.get_all(reqwest::header::LINK) {
        match next_link(value.to_str().map_err(|_| refused())?) {
            NextLink::Absent => {}
            NextLink::Ambiguous => return Err(refused()),
            NextLink::Next(target) => match &next {
                Some(existing) if existing != &target => return Err(refused()),
                _ => next = Some(target),
            },
        }
    }
    Ok(next)
}

fn fingerprint_for(openssh: &str) -> Option<String> {
    let parsed = ssh_key::PublicKey::from_openssh(openssh).ok()?;
    Some(parsed.fingerprint(ssh_key::HashAlg::Sha256).to_string())
}
