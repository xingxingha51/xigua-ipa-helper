use isideload::{
    auth::apple_account::AppleAccount,
    dev::{
        app_ids::{AppIdsApi, ListAppIdsResponse},
        certificates::{CertificatesApi, DevelopmentCertificate},
        developer_session::DeveloperSession,
    },
    sideload::{SideloaderBuilder, builder::MaxCertsBehavior, sideloader::Sideloader},
};
use keyring::Entry;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Listener, Manager, State, Window};
use tauri_plugin_store::StoreExt;
use tracing::{debug, warn};

use crate::{
    anisette_servers::FailoverProvider,
    error::{AppError, is_apple_unavailable, is_device_refused},
    secure_storage::{check_keyring_available, create_sideloading_storage},
    sideload::{SideloaderGuard, SideloaderMutex},
};

#[tauri::command]
pub async fn login_new(
    handle: AppHandle,
    window: Window,
    sideloader_state: State<'_, SideloaderMutex>,
    email: String,
    password: String,
    anisette_server: String,
    save_credentials: bool,
) -> Result<(), AppError> {
    let account = login(&handle, &window, &email, &password, &anisette_server).await?;
    let mut sideloader_guard = sideloader_state.lock().unwrap();
    *sideloader_guard = Some(account);

    if save_credentials {
        let pass_entry = Entry::new("xigua-ipa-helper", &email).map_err(|e| {
            AppError::KeyringWithMessage(
                "Failed to create entry for credentials".into(),
                e.to_string(),
            )
        })?;
        // Writing to the macOS keychain can bring up a password prompt, so only
        // when there is something to change (upstream iloader #1407).
        if pass_entry.get_password().ok().as_deref() != Some(password.as_str()) {
            pass_entry.set_password(&password).map_err(|e| {
                AppError::KeyringWithMessage("Failed to save credentials".into(), e.to_string())
            })?;
        }
        let store = handle
            .store("data.json")
            .map_err(|e| AppError::Misc(format!("Failed to get store: {:?}", e)))?;
        let mut existing_ids = store
            .get("ids")
            .unwrap_or_else(|| Value::Array(vec![]))
            .as_array()
            .cloned()
            .unwrap_or_else(std::vec::Vec::new);
        let value = Value::String(email.clone());
        if !existing_ids.contains(&value) {
            existing_ids.push(value);
        }
        store.set("ids", Value::Array(existing_ids));
    }
    Ok(())
}

#[tauri::command]
pub async fn login_stored(
    handle: AppHandle,
    window: Window,
    email: String,
    anisette_server: String,
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<(), AppError> {
    let pass_entry = Entry::new("xigua-ipa-helper", &email).map_err(|e| {
        AppError::KeyringWithMessage(
            "Failed to create keyring entry for credentials".to_string(),
            e.to_string(),
        )
    })?;
    let password = pass_entry.get_password().map_err(|e| {
        AppError::KeyringWithMessage("Failed to get credentials".to_string(), e.to_string())
    })?;
    let account = login(&handle, &window, &email, &password, &anisette_server).await?;
    let mut sideloader_guard = sideloader_state.lock().unwrap();
    *sideloader_guard = Some(account);

    Ok(())
}

#[tauri::command]
pub fn delete_account(handle: AppHandle, email: String) -> Result<(), AppError> {
    let store = handle
        .store("data.json")
        .map_err(|e| AppError::Misc(format!("Failed to get store: {:?}", e)))?;
    let mut existing_ids = store
        .get("ids")
        .unwrap_or_else(|| Value::Array(vec![]))
        .as_array()
        .cloned()
        .unwrap_or_else(std::vec::Vec::new);
    existing_ids.retain(|v| v.as_str().is_none_or(|s| s != email));
    store.set("ids", Value::Array(existing_ids));
    let pass_entry = Entry::new("xigua-ipa-helper", &email).map_err(|e| {
        AppError::KeyringWithMessage(
            "Failed to create keyring entry for credentials".into(),
            e.to_string(),
        )
    })?;
    pass_entry.delete_credential().map_err(|e| {
        AppError::KeyringWithMessage("Failed to delete credentials".into(), e.to_string())
    })?;
    Ok(())
}

#[tauri::command]
pub fn logged_in_as(sideloader_state: State<'_, SideloaderMutex>) -> Option<String> {
    let sideloader_guard = sideloader_state.lock().unwrap();
    if let Some(account) = &*sideloader_guard {
        return Some(account.get_email().to_string());
    }
    None
}

#[tauri::command]
pub fn invalidate_account(sideloader_state: State<'_, SideloaderMutex>) {
    let mut sideloader_guard = sideloader_state.lock().unwrap();
    *sideloader_guard = None;
}

/// Clears the anisette state from both places isideload may keep it, not just
/// the storage in use right now.
///
/// Which one is in use follows the "don't use keyring" setting, and the
/// frontend only applies that after startup, later than the retired-server
/// migration calls this. A copy left in the other place would also be loaded
/// again as soon as that setting flips. (Clearing only the keyring meant this
/// did nothing for anyone on disk storage.)
#[tauri::command]
pub fn reset_anisette_state(app: AppHandle) -> Result<bool, AppError> {
    // Both run before either error is reported.
    let from_keyring = delete_anisette_state_from_keyring();
    let from_disk = delete_anisette_state_from_disk(&app);
    let removed = from_keyring? | from_disk?;

    if !removed {
        debug!("No existing anisette state found, nothing to delete.");
    }
    Ok(removed)
}

fn delete_anisette_state_from_keyring() -> Result<bool, AppError> {
    match Entry::new("xigua-ipa-helper", "anisette_state")
        .and_then(|entry| entry.delete_credential())
    {
        Ok(()) => {
            debug!("Anisette state deleted from keyring.");
            Ok(true)
        }
        Err(keyring::Error::NoEntry) => Ok(false),
        // Without a working keyring nothing can have been stored there.
        Err(e) if !check_keyring_available() => {
            debug!("Keyring unavailable, skipping it for the anisette reset: {e}");
            Ok(false)
        }
        Err(e) => Err(AppError::KeyringWithMessage(
            "Failed to delete anisette state".into(),
            e.to_string(),
        )),
    }
}

/// The path `FsStorage` writes it to: `<app data dir>/<key>`.
fn delete_anisette_state_from_disk(app: &AppHandle) -> Result<bool, AppError> {
    let state_file = app
        .path()
        .app_data_dir()
        .map_err(|e| AppError::Misc(format!("Failed to get app data directory: {e:?}")))?
        .join("anisette_state");

    match std::fs::remove_file(&state_file) {
        Ok(()) => {
            debug!("Anisette state deleted from disk.");
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(AppError::Misc(format!(
            "Failed to delete anisette state file: {e}"
        ))),
    }
}

/// Asks the user for a 2FA code and waits for it, noting in `prompted` that it
/// did.
fn two_factor_prompt(window: &Window, prompted: Arc<AtomicBool>) -> impl Fn() -> Option<String> {
    let window = window.clone();
    move || {
        prompted.store(true, Ordering::Relaxed);

        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let handler_id = window.listen("2fa-recieved", move |event| {
            let _ = tx.send(event.payload().to_string());
        });
        window
            .emit("2fa-required", ())
            .expect("Failed to emit 2fa-required event");

        let result = rx.recv_timeout(Duration::from_secs(120));
        window.unlisten(handler_id);

        result.ok().map(|code| code.trim_matches('"').to_string())
    }
}

/// Tells the UI which server took over, so the setting follows and later
/// sign-ins start there.
#[derive(Clone, Serialize)]
struct ServerSwitch {
    from: String,
    to: String,
}

/// How long to wait before trying again when Apple's sign-in service is failing.
/// It does so for a minute or two every now and then, with some requests still
/// getting through.
const APPLE_RETRY_WAITS: [Duration; 2] = [Duration::from_secs(3), Duration::from_secs(8)];

/// Signs in and hands back the account itself.
///
/// Split out so callers needing the raw account — the exporter builds its own
/// `DeveloperSession` from it — don't have to go through `Sideloader`, which
/// takes ownership and keeps its fields private.
///
/// Two failures are dealt with here rather than shown: Apple's service being
/// down for a moment, and Apple refusing the stored device (-22410), which only
/// registering a new one fixes. But not once a 2FA code has been asked for, as
/// starting over would ask for another.
pub async fn login_apple_account(
    app: &AppHandle,
    window: &Window,
    email: &str,
    password: &str,
    anisette_server: &str,
) -> Result<AppleAccount, AppError> {
    let prompted = Arc::new(AtomicBool::new(false));
    // Follows a switch, so a second attempt doesn't start at the dead server.
    let server = Arc::new(Mutex::new(anisette_server.to_string()));
    let mut waits = APPLE_RETRY_WAITS.into_iter();
    let mut registered_anew = false;

    loop {
        let events = window.clone();
        let in_use = server.clone();
        let start_at = server.lock().unwrap().clone();
        let provider = FailoverProvider::for_app(
            app,
            &start_at,
            Box::new(move |from, to| {
                *in_use.lock().unwrap() = to.to_string();
                let switch = ServerSwitch {
                    from: from.to_string(),
                    to: to.to_string(),
                };
                if let Err(e) = events.emit("anisette-server-switched", switch) {
                    warn!("Failed to emit anisette-server-switched event: {e}");
                }
            }),
        )
        .await;

        let error = match AppleAccount::builder(&email.to_lowercase())
            .anisette_provider(provider)
            .login(password, two_factor_prompt(window, prompted.clone()))
            .await
        {
            Ok(account) => return Ok(account),
            Err(error) => error,
        };

        if prompted.load(Ordering::Relaxed) {
            return Err(error.into());
        }
        if is_apple_unavailable(&error) {
            let Some(wait) = waits.next() else {
                return Err(error.into());
            };
            warn!("Apple's sign-in service is unavailable, trying again in {wait:?}: {error}");
            tokio::time::sleep(wait).await;
        } else if is_device_refused(&error) && !registered_anew {
            warn!("Apple refused the stored device, registering a new one: {error}");
            registered_anew = true;
            reset_anisette_state(app.clone())?;
        } else {
            return Err(error.into());
        }
    }
}

async fn login(
    app: &AppHandle,
    window: &Window,
    email: &str,
    password: &str,
    anisette_server: &str,
) -> Result<Sideloader, AppError> {
    let mut account = login_apple_account(app, window, email, password, anisette_server).await?;

    debug!("Logged in");

    let dev_session = DeveloperSession::from_account(&mut account).await?;

    debug!("Created developer session");

    let max_certs_callback = {
        let window_clone = window.clone();
        move |certs: &Vec<DevelopmentCertificate>| -> Option<Vec<String>> {
            let cert_infos: Vec<CertificateInfo> = certs
                .iter()
                .map(|cert| CertificateInfo {
                    name: cert.name.clone(),
                    certificate_id: cert.certificate_id.clone(),
                    serial_number: cert.serial_number.clone(),
                    machine_name: cert.machine_name.clone(),
                    machine_id: cert.machine_id.clone(),
                })
                .collect();
            window_clone
                .emit("max-certs-reached", cert_infos)
                .expect("Failed to emit max-certs-reached event");

            let (tx, rx) = std::sync::mpsc::channel::<Option<Vec<String>>>();
            let handler_id = window_clone.listen("max-certs-response", move |event| {
                let certs = event.payload();
                let certs = serde_json::from_str::<Option<Vec<String>>>(certs).unwrap_or(None);
                let _ = tx.send(certs);
            });

            let result = rx.recv_timeout(Duration::from_secs(300));
            window_clone.unlisten(handler_id);
            result.unwrap_or(None)
        }
    };

    // TODO: Team Selection

    let sideloader = SideloaderBuilder::new(dev_session, email.to_lowercase())
        .machine_name("xigua-ipa-helper".into())
        .storage(create_sideloading_storage(app)?)
        .max_certs_behavior(MaxCertsBehavior::Prompt(Box::new(max_certs_callback)))
        .build();

    debug!("Built sideloader");

    Ok(sideloader)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateInfo {
    pub name: Option<String>,
    pub certificate_id: Option<String>,
    pub serial_number: Option<String>,
    pub machine_name: Option<String>,
    pub machine_id: Option<String>,
}

#[tauri::command]
pub async fn get_certificates(
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<Vec<CertificateInfo>, AppError> {
    let mut sideloader = SideloaderGuard::take(&sideloader_state)?;

    let team = sideloader.get_mut().get_team().await?;
    let dev_session = sideloader.get_mut().get_dev_session();

    let certificates = dev_session.list_all_development_certs(&team, None).await?;

    Ok(certificates
        .into_iter()
        .map(|cert| CertificateInfo {
            name: cert.name,
            certificate_id: cert.certificate_id,
            serial_number: cert.serial_number,
            machine_name: cert.machine_name,
            machine_id: cert.machine_id,
        })
        .collect())
}

#[tauri::command]
pub async fn revoke_certificate(
    serial_number: String,
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<(), AppError> {
    let mut sideloader = SideloaderGuard::take(&sideloader_state)?;

    let team = sideloader.get_mut().get_team().await?;
    let dev_session = sideloader.get_mut().get_dev_session();

    dev_session
        .revoke_development_cert(&team, &serial_number, None)
        .await?;

    Ok(())
}

#[tauri::command]
pub async fn list_app_ids(
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<ListAppIdsResponse, AppError> {
    let mut sideloader = SideloaderGuard::take(&sideloader_state)?;

    let team = sideloader.get_mut().get_team().await?;
    let dev_session = sideloader.get_mut().get_dev_session();

    let response = dev_session.list_app_ids(&team, None).await?;

    Ok(response.clone())
}

#[tauri::command]
pub async fn delete_app_id(
    app_id_id: String,
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<(), AppError> {
    let mut sideloader = SideloaderGuard::take(&sideloader_state)?;

    let team = sideloader.get_mut().get_team().await?;
    let dev_session = sideloader.get_mut().get_dev_session();

    dev_session.delete_app_id(&team, &app_id_id, None).await?;

    Ok(())
}
