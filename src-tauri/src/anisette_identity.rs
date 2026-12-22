//! The device identity we present to Apple, and keeping the stored anisette
//! state in step with it.
//!
//! isideload sends Apple whatever the anisette server reports from
//! `/v3/client_info`, as `X-Mme-Client-Info` and `User-Agent`, for
//! provisioning and sign-in alike. Apple has been refusing those identities one
//! at a time:
//!
//! - Sept 2026: `com.apple.dt.Xcode` → HTTP 503 at sign-in.
//! - 2026-11-20: anything spelled `<macOS;…>` → HTTP 503 at sign-in. That is
//!   what every Android-ADI server reports (`ani.sidestore.io`, `.app`, …).
//! - The `<Mac OS X;10.12.6;…>` of the Mac-based servers gets past that, but
//!   many accounts are then refused with -22410, or -23782 ("A Mac with macOS
//!   version 10.13 or later is required"). See nab138/iloader#1205.
//!
//! A current macOS release in the old `Mac OS X;` spelling works, so we present
//! our own identity whatever the server says. A copy published at
//! [`PUBLISHED_URL`] takes precedence over the built-in one, so the next change
//! on Apple's side can be answered without a release.
//!
//! The stored anisette state (adi.pb) only works at the server that issued it
//! (or one sharing its state, see `anisette_servers`), under the identity it was
//! provisioned with — Apple answers -22410 when that identity changes. The state
//! is tagged with both, so a sign-in knows when it has to provision again.

use std::time::Duration;

use isideload::anisette::AnisetteClientInfo;
use serde_json::Value;
use tauri::AppHandle;
use tauri_plugin_store::StoreExt;
use tokio::sync::{Mutex, OnceCell};
use tracing::{info, warn};

use crate::anisette_servers::{self, AnisetteServer};
use crate::error::AppError;

/// macOS 27.2.1 (26B131), the build this was verified against on 2026-11-27.
///
/// Keep identical to the store app's `AnisetteIdentity.builtIn` and to the
/// published file. Accounts sent to the phone carry adi.pb provisioned under
/// this identity; a phone using a different one has to provision again, which
/// costs the user another 2FA prompt.
pub const BUILT_IN_CLIENT_INFO: &str =
    "<MacBookPro18,3> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
pub const BUILT_IN_USER_AGENT: &str = "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0";

/// Where the identity override and the server list are published. The store app
/// reads the same file.
pub const PUBLISHED_URL: &str = "https://loveipa.com/anisette-servers.json";

/// Key in `data.json` recording which server and identity the stored anisette
/// state was provisioned for.
const STATE_TAG_KEY: &str = "anisetteStateTag";

static PUBLISHED: OnceCell<Published> = OnceCell::const_new();
static SYNC_LOCK: Mutex<()> = Mutex::const_new(());

pub fn built_in() -> AnisetteClientInfo {
    AnisetteClientInfo {
        client_info: BUILT_IN_CLIENT_INFO.to_string(),
        user_agent: BUILT_IN_USER_AGENT.to_string(),
    }
}

/// What the website publishes, or nothing at all when it can't be fetched.
#[derive(Default)]
struct Published {
    identity: Option<AnisetteClientInfo>,
    servers: Vec<AnisetteServer>,
}

/// Settled once per run, so two sign-ins in one session never disagree — a
/// disagreement about the identity would cost a 2FA prompt between them.
async fn published() -> &'static Published {
    PUBLISHED
        .get_or_init(|| async {
            fetch_published().await.unwrap_or_else(|e| {
                warn!("Couldn't fetch the published anisette settings, using the built-in ones: {e}");
                Published::default()
            })
        })
        .await
}

/// The identity for this run: the published one when it can be fetched and is
/// valid, the built-in one otherwise.
pub async fn current() -> AnisetteClientInfo {
    published().await.identity.clone().unwrap_or_else(built_in)
}

/// The servers for this run, best first: the published list when it can be
/// fetched and isn't empty, the built-in one otherwise.
pub async fn servers() -> Vec<AnisetteServer> {
    let servers = &published().await.servers;
    if servers.is_empty() {
        anisette_servers::built_in()
    } else {
        servers.clone()
    }
}

async fn fetch_published() -> Result<Published, reqwest::Error> {
    let body = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()?
        .get(PUBLISHED_URL)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    Ok(Published {
        identity: parse_published(&body),
        servers: anisette_servers::parse_published(&body),
    })
}

/// Reads the `identity` object of the published file. Anything missing or
/// malformed falls back to the built-in identity rather than reaching Apple.
fn parse_published(body: &[u8]) -> Option<AnisetteClientInfo> {
    let root: Value = serde_json::from_slice(body).ok()?;
    let identity = root.get("identity")?;
    let parsed = validated(
        identity.get("clientInfo")?.as_str()?,
        identity.get("userAgent")?.as_str()?,
    );
    if parsed.is_none() {
        warn!("Ignoring the published anisette identity: it doesn't look valid");
    }
    parsed
}

/// Accepts only values that can go into an HTTP header and a client info shaped
/// `<model> <os;version;build> <framework (app)>`.
///
/// Says nothing about *which* OS spelling or version is right: that is exactly
/// what Apple keeps changing, and the published copy exists to follow it.
pub fn validated(client_info: &str, user_agent: &str) -> Option<AnisetteClientInfo> {
    let header_safe =
        |s: &str| !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| (0x20..0x7f).contains(&b));

    if !header_safe(client_info) || !header_safe(user_agent) || !has_client_info_shape(client_info)
    {
        return None;
    }

    Some(AnisetteClientInfo {
        client_info: client_info.to_string(),
        user_agent: user_agent.to_string(),
    })
}

/// Exactly three `<…>` groups separated by single spaces, none of them empty
/// or nested.
fn has_client_info_shape(s: &str) -> bool {
    let mut rest = s;
    for group in 0..3 {
        let Some(after_open) = rest.strip_prefix('<') else {
            return false;
        };
        let Some(close) = after_open.find('>') else {
            return false;
        };
        let inner = &after_open[..close];
        if inner.is_empty() || inner.contains('<') {
            return false;
        }
        rest = &after_open[close + 1..];
        if group < 2 {
            let Some(after_space) = rest.strip_prefix(' ') else {
                return false;
            };
            rest = after_space;
        }
    }
    rest.is_empty()
}

/// `ani.example.com`, `https://ani.example.com/` → `https://ani.example.com`.
///
/// The settings may hold a bare host, while the store app and the state tag
/// want a URL; normalizing both sides keeps them comparable.
pub fn normalize_server(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    }
}

fn state_tag(server: &str, identity: &AnisetteClientInfo) -> String {
    format!("{}\n{}", normalize_server(server), identity.client_info)
}

/// The server and client info in a tag written by [`state_tag`].
fn parse_state_tag(tag: &str) -> Option<(&str, &str)> {
    tag.split_once('\n')
}

fn read_state_tag(app: &AppHandle) -> Result<Option<String>, AppError> {
    let store = app
        .store("data.json")
        .map_err(|e| AppError::Misc(format!("Failed to get store: {e:?}")))?;
    Ok(store
        .get(STATE_TAG_KEY)
        .and_then(|v| v.as_str().map(str::to_string)))
}

fn write_state_tag(app: &AppHandle, tag: String) -> Result<(), AppError> {
    let store = app
        .store("data.json")
        .map_err(|e| AppError::Misc(format!("Failed to get store: {e:?}")))?;
    store.set(STATE_TAG_KEY, Value::String(tag));
    store
        .save()
        .map_err(|e| AppError::Misc(format!("Failed to save store: {e:?}")))
}

/// The server the stored anisette state belongs to, if it was provisioned under
/// `identity`. `None` means the state, if there is one, is of no use now.
pub fn state_server(
    app: &AppHandle,
    identity: &AnisetteClientInfo,
) -> Result<Option<String>, AppError> {
    Ok(read_state_tag(app)?.and_then(|tag| {
        let (server, client_info) = parse_state_tag(&tag)?;
        (client_info == identity.client_info).then(|| server.to_string())
    }))
}

/// Records which server and identity the stored anisette state belongs to.
pub async fn record_state(
    app: &AppHandle,
    server: &str,
    identity: &AnisetteClientInfo,
) -> Result<(), AppError> {
    let _guard = SYNC_LOCK.lock().await;
    write_state_tag(app, state_tag(server, identity))
}

/// Why the stored state can't be used with `server` under `identity`, going by
/// its tag. State without a tag was provisioned by 1.0.5 or older, under the
/// server's own identity.
fn staleness(tag: Option<&str>, server: &str, identity: &AnisetteClientInfo) -> Option<Stale> {
    let Some((tagged_server, client_info)) = tag.and_then(parse_state_tag) else {
        return Some(Stale::Identity);
    };
    if client_info != identity.client_info {
        Some(Stale::Identity)
    } else if !anisette_servers::share_state(tagged_server, &normalize_server(server)) {
        Some(Stale::Server)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stale {
    /// Provisioned under an identity Apple no longer accepts from us.
    Identity,
    /// Provisioned at a server unrelated to the one chosen now.
    Server,
}

/// Clears stored anisette state the next sign-in couldn't use anyway, and says
/// why, so the UI can warn about the coming 2FA prompt at startup rather than in
/// the middle of a sign-in. `None` when there was nothing to clear.
#[tauri::command]
pub async fn prepare_anisette(
    app: AppHandle,
    anisette_server: String,
) -> Result<Option<Stale>, AppError> {
    let identity = current().await;
    let _guard = SYNC_LOCK.lock().await;

    let Some(stale) = staleness(
        read_state_tag(&app)?.as_deref(),
        &anisette_server,
        &identity,
    ) else {
        return Ok(None);
    };

    let removed = crate::account::reset_anisette_state(app.clone())?;
    write_state_tag(&app, state_tag(&anisette_server, &identity))?;
    if !removed {
        return Ok(None);
    }
    info!("Cleared anisette state the next sign-in can't use: {stale:?}");
    Ok(Some(stale))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anisette_servers::FailoverProvider;
    use crate::anisette_servers::tests::MemoryStore;
    use isideload::anisette::AnisetteDataGenerator;
    use isideload::auth::grandslam::GrandSlam;
    use std::sync::Arc;
    use tokio::sync::RwLock;

    #[test]
    fn built_in_identity_passes_validation() {
        assert!(validated(BUILT_IN_CLIENT_INFO, BUILT_IN_USER_AGENT).is_some());
    }

    #[test]
    fn built_in_identity_uses_the_spelling_apple_accepts() {
        // The edge has answered 503 to `<macOS;` since 2026-11-20, and to the
        // Xcode identity since September.
        assert!(BUILT_IN_CLIENT_INFO.contains("<Mac OS X;"));
        assert!(!BUILT_IN_CLIENT_INFO.contains("macOS;"));
        assert!(BUILT_IN_CLIENT_INFO.contains("(com.apple.akd/1.0)"));
    }

    #[test]
    fn validation_rejects_malformed_values() {
        let ua = BUILT_IN_USER_AGENT;
        for bad in [
            "",
            "<a> <b>",
            "<a> <b> <c> <d>",
            "<a>  <b> <c>",
            "<a> <b> <c> ",
            "<> <b> <c>",
            "<a<b> <c> <d>",
            "<a> <b> <c>\r\nX-Injected: 1",
        ] {
            assert!(validated(bad, ua).is_none(), "accepted {bad:?}");
        }
        assert!(validated(BUILT_IN_CLIENT_INFO, "").is_none());
        assert!(validated(BUILT_IN_CLIENT_INFO, "akd\n").is_none());
        assert!(validated(&format!("<{}> <b> <c>", "a".repeat(300)), ua).is_none());
    }

    #[test]
    fn published_identity_is_used_only_when_valid() {
        let valid = br#"{"servers":[],"identity":{"clientInfo":"<Mac1,1> <Mac OS X;28.0;27A1> <com.apple.AuthKit/1 (com.apple.akd/1.0)>","userAgent":"akd/1.0 CFNetwork/4000 Darwin/28.0.0"}}"#;
        let parsed = parse_published(valid).expect("valid identity ignored");
        assert!(parsed.client_info.contains("28.0;27A1"));

        assert!(parse_published(br#"{"servers":[]}"#).is_none());
        assert!(parse_published(br#"{"identity":{"clientInfo":"nope","userAgent":"x"}}"#).is_none());
        assert!(parse_published(br#"{"identity":"<a> <b> <c>"}"#).is_none());
        assert!(parse_published(b"not json").is_none());
    }

    #[test]
    fn state_tag_ignores_how_the_server_is_written() {
        let identity = built_in();
        assert_eq!(
            state_tag("new.ani.sidestore.io", &identity),
            state_tag("https://new.ani.sidestore.io/", &identity)
        );
        assert_ne!(
            state_tag("new.ani.sidestore.io", &identity),
            state_tag("ani.stikstore.app", &identity)
        );
        let other = validated(
            "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            BUILT_IN_USER_AGENT,
        )
        .unwrap();
        assert_ne!(
            state_tag("new.ani.sidestore.io", &identity),
            state_tag("new.ani.sidestore.io", &other)
        );
    }

    /// The state survives a change to a server that shares it, and is stale for
    /// any other change.
    #[test]
    fn state_is_stale_only_when_it_cannot_be_used() {
        let identity = built_in();
        let tag = state_tag("new.ani.sidestore.io", &identity);
        let check = |server: &str| staleness(Some(&tag), server, &identity);
        assert_eq!(check("https://new.ani.sidestore.io"), None);
        assert_eq!(check("ani.stikstore.app"), None);
        assert_eq!(check("mac-ani.jkcoxson.com"), Some(Stale::Server));

        let other = validated("<a> <b> <c>", BUILT_IN_USER_AGENT).unwrap();
        assert_eq!(
            staleness(Some(&tag), "new.ani.sidestore.io", &other),
            Some(Stale::Identity)
        );
        assert_eq!(
            staleness(None, "new.ani.sidestore.io", &identity),
            Some(Stale::Identity)
        );
    }

    fn network_provider(
        server: &str,
        known: &[AnisetteServer],
        store: MemoryStore,
    ) -> (FailoverProvider, Arc<std::sync::Mutex<Vec<String>>>) {
        let switches = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = switches.clone();
        let provider = FailoverProvider::new(
            built_in(),
            server,
            known,
            Box::new(store),
            Box::new(move |from, to| log.lock().unwrap().push(format!("{from} -> {to}"))),
        );
        (provider, switches)
    }

    /// What AppleAccount does with a provider before it sends the Apple ID.
    async fn anisette_headers(
        provider: FailoverProvider,
    ) -> Result<std::collections::HashMap<String, String>, String> {
        let mut generator = AnisetteDataGenerator::new(Arc::new(RwLock::new(provider)));
        let client_info = generator.get_client_info().await.unwrap();
        assert_eq!(client_info.client_info, BUILT_IN_CLIENT_INFO);
        let gs = Arc::new(GrandSlam::new(client_info, false).await.unwrap());
        generator
            .get_anisette_data(gs)
            .await
            .map(|data| data.get_headers())
            .map_err(|e| format!("{e:?}"))
    }

    /// Every server on the list can register a device under our identity. Talks
    /// to Apple and the servers, so it only runs on request:
    /// `cargo test -- --ignored provisions_with_our_identity`.
    #[tokio::test]
    #[ignore]
    async fn provisions_with_our_identity() {
        let results = futures::future::join_all(anisette_servers::built_in().into_iter().map(
            |server| async move {
                // Alone on the list, so nothing can stand in for it.
                let only = [server.clone()];
                let (provider, _) =
                    network_provider(&server.address, &only, MemoryStore::default());
                (server.address, anisette_headers(provider).await)
            },
        ))
        .await;
        for (server, result) in results {
            let headers = result.unwrap_or_else(|e| panic!("{server} failed: {e}"));
            assert!(headers.contains_key("X-Apple-I-MD"), "{server}");
        }
    }

    /// A server that is gone hands over, and the device stays the same: this is
    /// what spares users the 2FA prompt. The dead one stands in for SideStore
    /// (New) by borrowing the state of its sibling.
    #[tokio::test]
    #[ignore]
    async fn a_sibling_takes_over_with_the_same_device() {
        let known = anisette_servers::built_in();
        for (issuer, sibling) in [(0, 1), (1, 0), (2, 3), (3, 2)] {
            let (issuer, sibling) = (&known[issuer], &known[sibling]);
            let store = MemoryStore::default();
            let (provider, _) =
                network_provider(&issuer.address, std::slice::from_ref(issuer), store.clone());
            let before = anisette_headers(provider).await.unwrap();

            // The issuer is off the list now, i.e. withdrawn.
            let (provider, switches) = network_provider(
                &issuer.address,
                std::slice::from_ref(sibling),
                store.clone(),
            );
            let after = anisette_headers(provider).await.unwrap();
            assert_eq!(before["X-Mme-Device-Id"], after["X-Mme-Device-Id"]);
            assert_eq!(
                *switches.lock().unwrap(),
                [format!("{} -> {}", issuer.address, sibling.address)]
            );
        }
    }

    /// Apple accepts a device registered this way at the first step of signing
    /// in, with exactly the requests isideload sends. The account doesn't exist,
    /// which is what Apple should object to; -22410 would mean it refuses the
    /// device, and HTTP 503 the identity.
    #[tokio::test]
    #[ignore]
    async fn apple_accepts_our_device() {
        use isideload::auth::apple_account::AppleAccount;

        let known = anisette_servers::built_in();
        let (provider, _) =
            network_provider(&known[0].address, &known, MemoryStore::default());
        let email = format!("xigua-check-{:x}@example.invalid", std::process::id());
        let error = AppleAccount::builder(&email)
            .anisette_provider(provider)
            .login("not a password", || None)
            .await
            .err()
            .expect("signed in to an account that doesn't exist");
        let text = error.to_string();
        assert!(
            text.contains("-20970") || text.contains("-20101") || text.contains("-20209"),
            "{text}"
        );
    }

    /// `cargo test -- --ignored published_file_is_valid`
    #[tokio::test]
    #[ignore]
    async fn published_file_is_valid() {
        let published = fetch_published().await.expect("fetch failed");
        let identity = published
            .identity
            .expect("the published file has no valid identity");
        // The two built-in copies and the published one should agree; if they
        // don't, phones and the helper provision under different identities.
        assert_eq!(identity.client_info, BUILT_IN_CLIENT_INFO);
        assert_eq!(identity.user_agent, BUILT_IN_USER_AGENT);
        assert_eq!(published.servers, anisette_servers::built_in());
    }
}
