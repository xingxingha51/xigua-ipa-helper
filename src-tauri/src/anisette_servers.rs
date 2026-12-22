//! Which anisette servers we use, and moving on when one of them is down.
//!
//! These are volunteer-run servers and any of them can be gone at short notice:
//! in December 2026 the default at the time was out on six days, and another one
//! shut down for good. isideload only knows the one server it is given, and has
//! no time limit on most of its requests, so a dead or silent server used to
//! fail the sign-in or hang it. [`FailoverProvider`] works down the list instead.
//!
//! Moving on usually costs nothing. The servers come in groups that share their
//! state (see [`share_state`]), and within a group the stored adi.pb keeps
//! working, so Apple still sees the same device and doesn't ask for a 2FA code.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use isideload::anisette::remote_v3::RemoteV3AnisetteProvider;
use isideload::anisette::{AnisetteClientInfo, AnisetteData, AnisetteProvider};
use isideload::auth::grandslam::GrandSlam;
use isideload::util::storage::InMemoryStorage;
use rootcause::prelude::*;
use serde::Serialize;
use serde_json::Value;
use tauri::AppHandle;
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::anisette_identity::{self, normalize_server};
use crate::secure_storage::create_sideloading_storage;

/// The key isideload stores its anisette state under.
const STATE_KEY: &str = "anisette_state";

/// For the first request to a server, which only shows that it is there.
const REACH_TIMEOUT: Duration = Duration::from_secs(10);
const HEADERS_TIMEOUT: Duration = Duration::from_secs(15);
/// For the whole registration, four round trips between the server and Apple.
const REGISTER_TIMEOUT: Duration = Duration::from_secs(35);

// MARK: the list

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnisetteServer {
    pub name: String,
    /// In the form [`normalize_server`] gives.
    pub address: String,
}

/// Used when the published list can't be fetched. Same servers, same order, as
/// the published file, the presets in `src/anisette.ts` and the store app's
/// `XiguaAnisetteServers.builtIn`. Most reliable first: over the 23 daily checks
/// up to 2026-12-22, StikStore never failed and SideStore (New) did on six.
const BUILT_IN: [(&str, &str); 4] = [
    ("StikStore", "https://ani.stikstore.app"),
    ("SideStore (New)", "https://new.ani.sidestore.io"),
    ("jkcoxson", "https://mac-ani.jkcoxson.com"),
    ("jkcoxson (Windows ADI)", "https://ani.jkcoxson.com"),
];

/// Servers that accept adi.pb issued by the others in the same group, under the
/// same device. Checked in all eight directions on 2026-12-22, up to Apple
/// accepting the resulting device at sign-in; across groups the servers answer
/// "not provisioned for this server (-45061)".
///
/// Should a group stop sharing, its servers will say the same and we provision
/// again, as for any other server. The store app has the same groups.
const SHARED_STATE: [&[&str]; 2] = [
    &["https://ani.stikstore.app", "https://new.ani.sidestore.io"],
    &["https://mac-ani.jkcoxson.com", "https://ani.jkcoxson.com"],
];

pub fn built_in() -> Vec<AnisetteServer> {
    BUILT_IN
        .iter()
        .map(|(name, address)| AnisetteServer {
            name: name.to_string(),
            address: address.to_string(),
        })
        .collect()
}

fn is_built_in(address: &str) -> bool {
    BUILT_IN.iter().any(|(_, a)| *a == address)
}

/// Whether adi.pb issued by one of the servers works at the other.
/// Takes normalized addresses.
pub fn share_state(a: &str, b: &str) -> bool {
    a == b
        || SHARED_STATE
            .iter()
            .any(|group| group.contains(&a) && group.contains(&b))
}

/// Reads the `servers` array of the published file, skipping entries that don't
/// look right. HTTPS only: this list is applied without the user seeing it.
pub fn parse_published(body: &[u8]) -> Vec<AnisetteServer> {
    let Ok(root) = serde_json::from_slice::<Value>(body) else {
        return Vec::new();
    };
    let mut servers: Vec<AnisetteServer> = Vec::new();
    for entry in root
        .get("servers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (Some(name), Some(address)) = (
            entry.get("name").and_then(Value::as_str),
            entry.get("address").and_then(Value::as_str),
        ) else {
            continue;
        };
        let address = normalize_server(address);
        let is_https_url = reqwest::Url::parse(&address).is_ok_and(|url| {
            url.scheme() == "https" && url.host_str().is_some_and(|host| host.contains('.'))
        });
        if !is_https_url || servers.iter().any(|s| s.address == address) {
            warn!("Skipping an entry of the published server list: {address}");
            continue;
        }
        servers.push(AnisetteServer {
            name: name.to_string(),
            address,
        });
    }
    servers
}

/// The presets for the settings page, and what a sign-in falls back on.
#[tauri::command]
pub async fn anisette_servers() -> Vec<AnisetteServer> {
    anisette_identity::servers().await
}

/// The servers to try, in order: the chosen one, then those sharing its state,
/// then the rest of the list.
///
/// A server the user typed in is tried alone: they had a reason not to use ours,
/// so we don't switch to one behind their back. A built-in one that is no longer
/// on the published list has been withdrawn and is skipped.
fn try_order(chosen: &str, known: &[AnisetteServer]) -> Vec<String> {
    let chosen = normalize_server(chosen);
    let is_known = known.iter().any(|s| s.address == chosen);
    if !is_known && !is_built_in(&chosen) {
        return vec![chosen];
    }

    let mut order = Vec::new();
    if is_known {
        order.push(chosen.clone());
    }
    let others = || {
        known
            .iter()
            .map(|s| s.address.clone())
            .filter(|a| *a != chosen)
    };
    order.extend(others().filter(|a| share_state(a, &chosen)));
    order.extend(others().filter(|a| !share_state(a, &chosen)));
    order
}

// MARK: failures

enum Failure {
    /// The server is up but can't use the stored state (-45061).
    StateRefused(Report),
    /// The server is down, misbehaving, or refused by Apple. Another may work.
    Server(Report),
    /// Apple couldn't be reached or is failing. Another server won't help.
    Apple(Report),
}

impl Failure {
    /// isideload's errors carry no type for this, but name the URL that failed
    /// and quote what the server said.
    ///
    /// Only -45061 means the state is no good. Any other complaint is trouble at
    /// the server's end, which is no reason to give up the device.
    fn from_report(report: Report) -> Self {
        let text = report.to_string();
        if text.contains("https://gsa.apple.com/") {
            Failure::Apple(report)
        } else if text.contains("Failed to get anisette headers") && text.contains("-45061") {
            Failure::StateRefused(report)
        } else {
            Failure::Server(report)
        }
    }
}

async fn within<T>(
    limit: Duration,
    what: &str,
    work: impl Future<Output = Result<T, Report>>,
) -> Result<T, Report> {
    match tokio::time::timeout(limit, work).await {
        Ok(result) => result,
        Err(_) => Err(report!("{what} timed out after {} s", limit.as_secs())),
    }
}

// MARK: finding a server that works

/// The stored anisette state, and the server that issued it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredState {
    server: String,
    state: Vec<u8>,
}

/// The two ways to get going at a server. A trait so the order in which servers
/// are tried can be tested without any.
#[async_trait::async_trait]
trait Connector {
    type Session: Send;

    /// Uses state issued earlier. Costs the user nothing.
    async fn resume(&self, server: &str, state: &[u8]) -> Result<Self::Session, Failure>;

    /// Registers a new device with Apple, and returns its state. The sign-in
    /// that follows will ask for a 2FA code.
    async fn register(&self, server: &str) -> Result<(Self::Session, Vec<u8>), Failure>;
}

#[derive(Debug)]
struct Established<S> {
    server: String,
    session: S,
    /// Set when a new device was registered.
    new_state: Option<Vec<u8>>,
}

/// Finds a server that works, `candidates` first to last.
///
/// Servers that can use the stored state come before registering a new device
/// anywhere, even at the chosen server: the user doesn't care which server it
/// is, but does care about having to enter another code. Unless the chosen
/// server doesn't share that state, i.e. they have just switched to it.
///
/// The stored state is left alone until something has replaced it, so failing
/// everywhere loses nothing.
async fn establish<C: Connector + Sync>(
    connector: &C,
    candidates: &[String],
    stored: Option<&StoredState>,
) -> Result<Established<C::Session>, Report> {
    let mut last_error = None;
    let mut down: Vec<&String> = Vec::new();
    let mut resumed: Vec<&String> = Vec::new();

    let usable_at = |server: &str| stored.filter(|s| share_state(&s.server, server));
    let resume_first = candidates.first().is_some_and(|c| usable_at(c).is_some());

    // Two passes over the same list. The first only looks for a server that can
    // go on with the stored state, the second also registers.
    for register in [false, true] {
        if !register && !resume_first {
            continue;
        }
        for server in candidates {
            if down.contains(&server) {
                continue;
            }

            if let Some(stored) = usable_at(server)
                && !resumed.contains(&server)
            {
                resumed.push(server);
                match connector.resume(server, &stored.state).await {
                    Ok(session) => {
                        return Ok(Established {
                            server: server.clone(),
                            session,
                            new_state: None,
                        });
                    }
                    Err(Failure::StateRefused(e)) => {
                        info!("{server} can't use the stored anisette state: {e}");
                        last_error = Some(e);
                    }
                    Err(Failure::Server(e)) => {
                        warn!("Anisette server {server} failed: {e}");
                        down.push(server);
                        last_error = Some(e);
                        continue;
                    }
                    Err(Failure::Apple(e)) => return Err(e),
                }
            }

            if !register {
                continue;
            }
            match connector.register(server).await {
                Ok((session, state)) => {
                    return Ok(Established {
                        server: server.clone(),
                        session,
                        new_state: Some(state),
                    });
                }
                Err(Failure::Apple(e)) => return Err(e),
                Err(Failure::StateRefused(e) | Failure::Server(e)) => {
                    warn!("Couldn't register a device at {server}: {e}");
                    last_error = Some(e);
                }
            }
        }
    }

    Err(last_error.unwrap_or_else(|| report!("No anisette server to try")))
}

// MARK: isideload

/// A server ready for use, with the headers that proved it.
struct Session {
    provider: RemoteV3AnisetteProvider,
    fresh: Option<AnisetteData>,
}

struct Remote {
    /// Only needed for registering.
    gs: Option<Arc<GrandSlam>>,
}

impl Remote {
    /// A provider that keeps its state to itself; `StateStore` does the storing.
    async fn reach(server: &str) -> Result<RemoteV3AnisetteProvider, Report> {
        let mut provider = RemoteV3AnisetteProvider::new(
            server,
            Box::new(InMemoryStorage::new()),
            "0".to_string(),
        )?;
        // What it reports isn't used, but isideload won't ask for headers
        // without having seen it.
        within(REACH_TIMEOUT, "Reaching the anisette server", async {
            provider.get_client_info().await
        })
        .await?;
        Ok(provider)
    }
}

async fn headers(provider: &RemoteV3AnisetteProvider) -> Result<AnisetteData, Report> {
    within(HEADERS_TIMEOUT, "Getting anisette headers", async {
        provider.get_anisette_data().await
    })
    .await
}

/// In the format isideload stores it in, which the account export also reads.
fn encode_state(provider: &RemoteV3AnisetteProvider) -> Result<Vec<u8>, Report> {
    let state = provider
        .state
        .as_ref()
        .ok_or_else(|| report!("The anisette provider has no state"))?;
    let mut encoded = Vec::new();
    plist::to_writer_xml(&mut encoded, state)?;
    Ok(encoded)
}

#[async_trait::async_trait]
impl Connector for Remote {
    type Session = Session;

    async fn resume(&self, server: &str, state: &[u8]) -> Result<Session, Failure> {
        let mut provider = Self::reach(server).await.map_err(Failure::from_report)?;
        match plist::from_bytes(state) {
            Ok(state) => provider.state = Some(state),
            Err(e) => {
                return Err(Failure::StateRefused(report!(
                    "The stored anisette state can't be read: {e}"
                )));
            }
        }
        let data = match headers(&provider).await {
            Ok(data) => data,
            // Without an adi.pb in it, the state was never of any use.
            Err(e) if matches!(provider.needs_provisioning(), Ok(true)) => {
                return Err(Failure::StateRefused(e));
            }
            Err(e) => return Err(Failure::from_report(e)),
        };
        Ok(Session {
            provider,
            fresh: Some(data),
        })
    }

    async fn register(&self, server: &str) -> Result<(Session, Vec<u8>), Failure> {
        let gs = self
            .gs
            .clone()
            .ok_or_else(|| Failure::Server(report!("Can't register without GrandSlam")))?;
        let mut provider = Self::reach(server).await.map_err(Failure::from_report)?;
        within(REGISTER_TIMEOUT, "Registering a device", async {
            provider.provision(gs).await
        })
        .await
        .map_err(Failure::from_report)?;
        let data = headers(&provider).await.map_err(Failure::from_report)?;
        let state = encode_state(&provider).map_err(Failure::Server)?;
        info!("Registered a new device at {server}");
        Ok((
            Session {
                provider,
                fresh: Some(data),
            },
            state,
        ))
    }
}

// MARK: storing the state

#[async_trait::async_trait]
pub trait StateStore: Send + Sync {
    /// The stored state, unless it was provisioned under another identity.
    fn load(&self) -> Option<StoredState>;

    /// Records the server the state now belongs to, along with the state itself
    /// if it is new. Not rewriting it otherwise matters on macOS, where every
    /// write to the keychain can bring up a password prompt.
    async fn save(&self, server: &str, new_state: Option<&[u8]>) -> Result<(), Report>;
}

struct AppStateStore {
    app: AppHandle,
    identity: AnisetteClientInfo,
}

#[async_trait::async_trait]
impl StateStore for AppStateStore {
    fn load(&self) -> Option<StoredState> {
        let server = anisette_identity::state_server(&self.app, &self.identity)
            .inspect_err(|e| warn!("Couldn't read the anisette state tag: {e}"))
            .ok()??;
        let state = create_sideloading_storage(&self.app)
            .inspect_err(|e| warn!("Couldn't open the storage for anisette state: {e}"))
            .ok()?
            .retrieve_data(STATE_KEY)
            .inspect_err(|e| warn!("Couldn't read the stored anisette state: {e}"))
            .ok()??;
        (!state.is_empty()).then_some(StoredState { server, state })
    }

    async fn save(&self, server: &str, new_state: Option<&[u8]>) -> Result<(), Report> {
        if let Some(state) = new_state {
            create_sideloading_storage(&self.app)
                .map_err(|e| report!("{e}"))?
                .store_data(STATE_KEY, state)?;
        }
        anisette_identity::record_state(&self.app, server, &self.identity)
            .await
            .map_err(|e| report!("{e}"))
    }
}

// MARK: the provider

type OnSwitch = Box<dyn Fn(&str, &str) + Send + Sync>;

struct Active {
    server: String,
    session: Session,
}

/// Anisette from whichever of our servers works, presenting our identity to
/// Apple instead of the server's own (see `anisette_identity`).
///
/// isideload builds its GrandSlam client from `get_client_info()`, and every
/// GrandSlam request carries those headers — provisioning included — so
/// answering with our identity there covers both.
pub struct FailoverProvider {
    identity: AnisetteClientInfo,
    chosen: String,
    candidates: Vec<String>,
    store: Box<dyn StateStore>,
    on_switch: OnSwitch,
    ready: AtomicBool,
    active: Mutex<Option<Active>>,
}

impl FailoverProvider {
    pub fn new(
        identity: AnisetteClientInfo,
        chosen: &str,
        known: &[AnisetteServer],
        store: Box<dyn StateStore>,
        on_switch: OnSwitch,
    ) -> Self {
        Self {
            identity,
            chosen: normalize_server(chosen),
            candidates: try_order(chosen, known),
            store,
            on_switch,
            ready: AtomicBool::new(false),
            active: Mutex::new(None),
        }
    }

    /// For a sign-in: the published settings and the app's own storage.
    /// `on_switch` is called with the old and the new address when another
    /// server than `chosen` takes over.
    pub async fn for_app(app: &AppHandle, chosen: &str, on_switch: OnSwitch) -> Self {
        let identity = anisette_identity::current().await;
        let store = AppStateStore {
            app: app.clone(),
            identity: identity.clone(),
        };
        Self::new(
            identity,
            chosen,
            &anisette_identity::servers().await,
            Box::new(store),
            on_switch,
        )
    }

    fn report_switch(&self, from: &str, to: &str) {
        if from != to {
            info!("Switched from anisette server {from} to {to}");
            (self.on_switch)(from, to);
        }
    }

    /// Moves a running session to another server sharing its state.
    async fn take_over(&self, active: &mut Active) -> Option<AnisetteData> {
        let state = encode_state(&active.session.provider)
            .inspect_err(|e| warn!("Couldn't carry the anisette state over: {e}"))
            .ok()?;
        for server in &self.candidates {
            if *server == active.server || !share_state(server, &active.server) {
                continue;
            }
            let Ok(mut session) = (Remote { gs: None }).resume(server, &state).await else {
                continue;
            };
            let data = session.fresh.take();
            let previous = std::mem::replace(&mut active.server, server.clone());
            active.session = session;
            if let Err(e) = self.store.save(server, None).await {
                warn!("Couldn't record the anisette server in use: {e}");
            }
            self.report_switch(&previous, server);
            return data;
        }
        None
    }
}

#[async_trait::async_trait]
impl AnisetteProvider for FailoverProvider {
    async fn get_anisette_data(&self) -> Result<AnisetteData, Report> {
        let mut guard = self.active.lock().await;
        let active = guard
            .as_mut()
            .ok_or_else(|| report!("No anisette server in use yet"))?;

        if let Some(data) = active.session.fresh.take()
            && !data.needs_refresh()
        {
            return Ok(data);
        }
        match headers(&active.session.provider).await {
            Ok(data) => Ok(data),
            Err(e) => {
                warn!("Anisette server {} stopped working: {e}", active.server);
                self.take_over(active).await.ok_or(e)
            }
        }
    }

    async fn get_client_info(&mut self) -> Result<AnisetteClientInfo, Report> {
        Ok(self.identity.clone())
    }

    async fn provision(&mut self, gs: Arc<GrandSlam>) -> Result<(), Report> {
        let established = establish(
            &Remote { gs: Some(gs) },
            &self.candidates,
            self.store.load().as_ref(),
        )
        .await?;

        self.store
            .save(&established.server, established.new_state.as_deref())
            .await?;
        self.report_switch(&self.chosen, &established.server);
        *self.active.get_mut() = Some(Active {
            server: established.server,
            session: established.session,
        });
        self.ready.store(true, Ordering::Release);
        Ok(())
    }

    fn needs_provisioning(&self) -> Result<bool, Report> {
        Ok(!self.ready.load(Ordering::Acquire))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    const STIK: &str = "https://ani.stikstore.app";
    const SIDE: &str = "https://new.ani.sidestore.io";
    const MAC: &str = "https://mac-ani.jkcoxson.com";
    const WIN: &str = "https://ani.jkcoxson.com";

    /// Keeps the state in memory.
    #[derive(Default, Clone)]
    pub(crate) struct MemoryStore(pub(crate) Arc<StdMutex<Option<StoredState>>>);

    #[async_trait::async_trait]
    impl StateStore for MemoryStore {
        fn load(&self) -> Option<StoredState> {
            self.0.lock().unwrap().clone()
        }

        async fn save(&self, server: &str, new_state: Option<&[u8]>) -> Result<(), Report> {
            let mut stored = self.0.lock().unwrap();
            let state = match (new_state, stored.take()) {
                (Some(new), _) => new.to_vec(),
                (None, Some(old)) => old.state,
                (None, None) => bail!("nothing stored"),
            };
            *stored = Some(StoredState {
                server: server.to_string(),
                state,
            });
            Ok(())
        }
    }

    // The list

    #[test]
    fn built_in_list_is_usable() {
        let servers = built_in();
        for (i, server) in servers.iter().enumerate() {
            assert_eq!(normalize_server(&server.address), server.address);
            assert!(!servers[..i].iter().any(|s| s.address == server.address));
        }
        for group in SHARED_STATE {
            for address in group {
                assert!(is_built_in(address), "{address} isn't on the list");
            }
        }
    }

    /// The settings page starts out with its own copy of the list.
    #[test]
    fn frontend_presets_match_the_built_in_list() {
        let source = include_str!("../../src/anisette.ts");
        let presets = &source[source.find("ANISETTE_PRESETS").unwrap()..];
        let presets = &presets[..presets.find("];").unwrap()];
        let mut from = 0;
        for (name, address) in BUILT_IN {
            let host = address.trim_start_matches("https://");
            let line = format!("[\"{host}\", \"{name}\"]");
            let at = presets[from..]
                .find(&line)
                .unwrap_or_else(|| panic!("{line} is missing or out of order"));
            from += at + line.len();
        }
        assert_eq!(presets.matches("[\"").count(), BUILT_IN.len());
        assert!(
            source.contains(&format!(
                "DEFAULT_ANISETTE_SERVER = \"{}\"",
                BUILT_IN[0].1.trim_start_matches("https://")
            )),
            "the default isn't the first preset"
        );
    }

    #[test]
    fn published_list_is_read_leniently() {
        let servers = parse_published(
            br#"{"servers":[
                {"name":"A","address":"https://a.example/"},
                {"name":"A again","address":"a.example"},
                {"name":"Plain HTTP","address":"http://b.example"},
                {"name":"No address"},
                "nonsense",
                {"name":"Bad","address":"https://"},
                {"name":"C","address":"c.example"}
            ]}"#,
        );
        let addresses: Vec<_> = servers.iter().map(|s| s.address.as_str()).collect();
        assert_eq!(addresses, ["https://a.example", "https://c.example"]);

        assert!(parse_published(b"<html>502</html>").is_empty());
        assert!(parse_published(br#"{"servers":{}}"#).is_empty());
    }

    // The order

    #[test]
    fn servers_sharing_the_state_come_first() {
        let known = built_in();
        assert_eq!(try_order("ani.stikstore.app", &known), [STIK, SIDE, MAC, WIN]);
        assert_eq!(try_order(SIDE, &known), [SIDE, STIK, MAC, WIN]);
        assert_eq!(try_order(WIN, &known), [WIN, MAC, STIK, SIDE]);
    }

    #[test]
    fn a_custom_server_is_tried_alone() {
        assert_eq!(
            try_order("ani.example.com", &built_in()),
            ["https://ani.example.com"]
        );
    }

    #[test]
    fn a_withdrawn_server_is_skipped() {
        let known: Vec<_> = built_in()
            .into_iter()
            .filter(|s| s.address != SIDE)
            .collect();
        assert_eq!(try_order(SIDE, &known), [STIK, MAC, WIN]);
    }

    // Finding one that works

    #[derive(Clone, Copy, PartialEq)]
    enum Server {
        Works,
        /// Works, but answers -45061 to state it should know.
        Forgot,
        Down,
        /// Up, but Apple refuses to register a device through it.
        CannotRegister,
        AppleBusy,
    }

    struct Fake {
        servers: Vec<(&'static str, Server)>,
        log: StdMutex<Vec<String>>,
    }

    impl Fake {
        fn new(servers: &[(&'static str, Server)]) -> Self {
            Self {
                servers: servers.to_vec(),
                log: StdMutex::default(),
            }
        }

        fn at(&self, server: &str) -> Server {
            self.servers.iter().find(|(s, _)| *s == server).unwrap().1
        }

        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl Connector for Fake {
        type Session = ();

        async fn resume(&self, server: &str, _: &[u8]) -> Result<(), Failure> {
            self.log.lock().unwrap().push(format!("resume {server}"));
            match self.at(server) {
                Server::Down => Err(Failure::Server(report!("down"))),
                Server::Forgot => Err(Failure::StateRefused(report!("-45061"))),
                _ => Ok(()),
            }
        }

        async fn register(&self, server: &str) -> Result<((), Vec<u8>), Failure> {
            self.log.lock().unwrap().push(format!("register {server}"));
            match self.at(server) {
                Server::Works | Server::Forgot => Ok(((), b"new".to_vec())),
                Server::Down | Server::CannotRegister => Err(Failure::Server(report!("no"))),
                Server::AppleBusy => Err(Failure::Apple(report!("503"))),
            }
        }
    }

    fn stored(server: &str) -> StoredState {
        StoredState {
            server: server.into(),
            state: b"old".to_vec(),
        }
    }

    async fn run(
        fake: &Fake,
        chosen: &str,
        stored: Option<StoredState>,
    ) -> Result<Established<()>, Report> {
        establish(fake, &try_order(chosen, &built_in()), stored.as_ref()).await
    }

    fn all(server: Server) -> [(&'static str, Server); 4] {
        [STIK, SIDE, MAC, WIN].map(|s| (s, server))
    }

    #[tokio::test]
    async fn stored_state_is_simply_used() {
        let fake = Fake::new(&all(Server::Works));
        let found = run(&fake, SIDE, Some(stored(SIDE))).await.unwrap();
        assert_eq!((found.server.as_str(), found.new_state), (SIDE, None));
        assert_eq!(fake.log(), [format!("resume {SIDE}")]);
    }

    /// December's outages: the server is down, but the one it shares its state
    /// with takes over without registering, so without a 2FA prompt.
    #[tokio::test]
    async fn an_outage_costs_nothing_when_a_related_server_is_up() {
        let mut servers = all(Server::Works);
        servers[1].1 = Server::Down;
        let fake = Fake::new(&servers);
        let found = run(&fake, SIDE, Some(stored(SIDE))).await.unwrap();
        assert_eq!((found.server.as_str(), found.new_state), (STIK, None));
        assert_eq!(fake.log(), [format!("resume {SIDE}"), format!("resume {STIK}")]);
    }

    #[tokio::test]
    async fn registers_elsewhere_when_the_whole_group_is_down() {
        let fake = Fake::new(&[
            (STIK, Server::Down),
            (SIDE, Server::Down),
            (MAC, Server::CannotRegister),
            (WIN, Server::Works),
        ]);
        let found = run(&fake, STIK, Some(stored(STIK))).await.unwrap();
        assert_eq!(found.server, WIN);
        assert_eq!(found.new_state.as_deref(), Some(&b"new"[..]));
        // Neither of the two found to be down is waited for a second time.
        assert_eq!(
            fake.log(),
            [
                format!("resume {STIK}"),
                format!("resume {SIDE}"),
                format!("register {MAC}"),
                format!("register {WIN}")
            ]
        );
    }

    #[tokio::test]
    async fn state_nobody_knows_any_more_is_replaced_at_the_chosen_server() {
        let mut servers = all(Server::Works);
        servers[0].1 = Server::Forgot;
        servers[1].1 = Server::Forgot;
        let fake = Fake::new(&servers);
        let found = run(&fake, STIK, Some(stored(STIK))).await.unwrap();
        assert_eq!(found.server, STIK);
        assert!(found.new_state.is_some());
        assert_eq!(
            fake.log(),
            [
                format!("resume {STIK}"),
                format!("resume {SIDE}"),
                format!("register {STIK}")
            ]
        );
    }

    /// Picking a server from the other group is the user's decision; it must
    /// not be undone just because the old state still works where it came from.
    #[tokio::test]
    async fn switching_to_an_unrelated_server_registers_there() {
        let fake = Fake::new(&all(Server::Works));
        let found = run(&fake, MAC, Some(stored(STIK))).await.unwrap();
        assert_eq!(found.server, MAC);
        assert_eq!(fake.log(), [format!("register {MAC}")]);
    }

    #[tokio::test]
    async fn a_new_user_is_registered_at_the_first_server_that_works() {
        let mut servers = all(Server::Works);
        servers[0].1 = Server::Down;
        let fake = Fake::new(&servers);
        let found = run(&fake, STIK, None).await.unwrap();
        assert_eq!(found.server, SIDE);
        assert_eq!(fake.log(), [format!("register {STIK}"), format!("register {SIDE}")]);
    }

    #[tokio::test]
    async fn apple_being_down_is_not_blamed_on_the_server() {
        let fake = Fake::new(&all(Server::AppleBusy));
        let error = run(&fake, STIK, None).await.unwrap_err();
        assert!(error.to_string().contains("503"));
        assert_eq!(fake.log(), [format!("register {STIK}")]);
    }

    #[tokio::test]
    async fn everything_failing_reports_the_last_error() {
        let fake = Fake::new(&all(Server::Down));
        assert!(run(&fake, STIK, Some(stored(STIK))).await.is_err());
        assert_eq!(fake.log().len(), 4);
    }

    /// The wording isideload and the servers use today, as logged by users.
    #[test]
    fn failures_are_told_apart() {
        let busy = report!(
            "HTTP status server error (503 Service Temporarily Unavailable) for url (https://gsa.apple.com/grandslam/MidService/startMachineProvisioning)"
        );
        assert!(matches!(Failure::from_report(busy), Failure::Apple(_)));

        let refused = report!("Failed to get anisette headers").attach(
            "not provisioned for this server (-45061); reprovision required: adi_pb is not modern-profile state",
        );
        assert!(matches!(
            Failure::from_report(refused),
            Failure::StateRefused(_)
        ));

        let overloaded = report!("Failed to get anisette headers")
            .attach("spawn engine worker: Resource temporarily unavailable (os error 11)");
        assert!(matches!(
            Failure::from_report(overloaded),
            Failure::Server(_)
        ));

        let down =
            report!("error sending request for url (https://new.ani.sidestore.io/v3/get_headers)");
        assert!(matches!(Failure::from_report(down), Failure::Server(_)));
    }
}
