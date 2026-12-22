use idevice::IdeviceError;
use isideload::SideloadError;
use rootcause::Report;
use serde::Serialize;
use serde::ser::{SerializeStruct, Serializer};

#[derive(Debug, thiserror::Error, Clone, strum::AsRefStr)]
#[strum(serialize_all = "snake_case")]
pub enum AppError {
    #[error("{0}")]
    MaxApps(String),
    #[error("{0}")]
    NotEnoughAppIds(String),
    #[error("{0}")]
    DeviceComs(String),
    #[error("{0}")]
    Underage(String),
    #[error("{0}")]
    AccountLocked(String),
    #[error("{0}")]
    Developer(String),
    #[error("{0}")]
    Auth(String),
    #[error("{0}")]
    Download(String),
    #[error("{0}: {1}")]
    HouseArrest(String, String),
    #[error("{0}")]
    RemotePairing(String),
    #[error("{0}: {1}")]
    LockdownPairing(String, String),
    #[error("{0} canceled")]
    Canceled(String),
    #[error("Failed to emit status to frontend: {0}")]
    OperationUpdate(String),
    #[error("{0}: {1}")]
    DeviceComsWithMessage(String, String),
    #[error("{0}: {1}")]
    Usbmuxd(String, String),
    #[error("Not logged in")]
    NotLoggedIn,
    #[error("No device selected")]
    NoDeviceSelected,
    #[error("{0}")]
    Anisette(String),
    /// Apple's sign-in service answering with a server error.
    #[error("{0}")]
    AppleUnavailable(String),
    #[error("{0}")]
    Keyring(String),
    #[error("Keyring error: {0} - {1}")]
    KeyringWithMessage(String, String),
    #[error("{0}: {1}")]
    Storage(String, String),
    #[error("{0}")]
    Misc(String),
    #[error("{0}: {1}")]
    Filesystem(String, String),
}

impl Serialize for AppError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("AppError", 2)?;
        state.serialize_field("type", self.as_ref())?;
        state.serialize_field("message", &self.to_string())?;
        state.end()
    }
}

/// Whether Apple's sign-in service answered with a server error (HTTP 5xx).
///
/// isideload only gives this as text: "HTTP status server error (503 Service
/// Temporarily Unavailable) for url (https://gsa.apple.com/…)".
pub fn is_apple_unavailable(report: &Report) -> bool {
    report.iter_reports().any(|cause| {
        let text = cause.format_current_context().to_string();
        text.contains("HTTP status server error (5") && text.contains("https://gsa.apple.com/")
    })
}

/// Whether Apple refused the device the anisette data belongs to (-22410).
pub fn is_device_refused(report: &Report) -> bool {
    report.iter_reports().any(|cause| {
        matches!(
            cause.downcast_current_context::<SideloadError>(),
            Some(SideloadError::AuthWithMessage(-22410, _))
        )
    })
}

// from rootcause report
impl From<Report> for AppError {
    fn from(report: Report) -> Self {
        let report_str = report.to_string();

        // Ahead of the rest: it also turns up while getting anisette data, where
        // it would read as the anisette server's fault.
        if is_apple_unavailable(&report) {
            return AppError::AppleUnavailable(report_str);
        }

        for cause in report.iter_reports() {
            if cause.downcast_current_context::<keyring::Error>().is_some() {
                return AppError::Keyring(report_str);
            }
            if let Some(err) = cause.downcast_current_context::<SideloadError>() {
                match err {
                    &SideloadError::AuthWithMessage(code, _) => match code {
                        -20209 => return AppError::AccountLocked(report_str),
                        _ => {
                            return AppError::Auth(report_str);
                        }
                    },
                    &SideloadError::DeveloperError(code, _) => match code {
                        1102 => return AppError::Underage(report_str),
                        _ => {
                            return AppError::Developer(report_str);
                        }
                    },
                    SideloadError::IdeviceError(idev_err) => match idev_err {
                        IdeviceError::Socket(_) => {
                            return AppError::DeviceComs(report_str);
                        }
                        IdeviceError::ApplicationVerificationFailed(e) => {
                            if e.contains("maximum number of installed apps") {
                                return AppError::MaxApps(report_str);
                            }
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
            let cause_str = cause.to_string();
            if cause_str.contains("Not enough available app IDs") {
                return AppError::NotEnoughAppIds(report_str);
            }
            if cause_str.contains("Failed to get anisette data for login")
                || cause_str.contains("Failed to get anisette client info")
                || cause_str.contains("Failed to get anisette headers")
            {
                return AppError::Anisette(report_str);
            }
        }

        AppError::Misc(report_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootcause::prelude::*;

    const BUSY: &str = "HTTP status server error (503 Service Temporarily Unavailable) for url (https://gsa.apple.com/grandslam/GsService2)";

    /// Reported by users as a sign-in that fails for no visible reason.
    #[test]
    fn apple_outages_are_recognised_wherever_they_happen() {
        let signing_in: Report = report!("{BUSY}")
            .context("Failed to send initial login request")
            .into();
        assert!(is_apple_unavailable(&signing_in));
        assert!(matches!(
            AppError::from(signing_in),
            AppError::AppleUnavailable(_)
        ));

        let registering: Report = report!("{BUSY}")
            .context("Failed to get anisette data for login")
            .into();
        assert!(matches!(
            AppError::from(registering),
            AppError::AppleUnavailable(_)
        ));
    }

    #[test]
    fn an_anisette_server_failing_is_not_an_apple_outage() {
        let report: Report = report!(
            "HTTP status server error (502 Bad Gateway) for url (https://new.ani.sidestore.io/v3/get_headers)"
        )
        .context("Failed to get anisette data for login")
        .into();
        assert!(!is_apple_unavailable(&report));
        assert!(matches!(AppError::from(report), AppError::Anisette(_)));
    }

    #[test]
    fn only_22410_means_the_device_was_refused() {
        let auth = |code| -> Report {
            report!(SideloadError::AuthWithMessage(code, "…".into()))
                .context("GrandSlam error during initial login request")
                .into()
        };
        assert!(is_device_refused(&auth(-22410)));
        assert!(!is_device_refused(&auth(-20101)));
        assert!(matches!(AppError::from(auth(-20101)), AppError::Auth(_)));
    }

    /// The frontend looks suggestions up by this name (`errorSuggestionKeys`).
    #[test]
    fn variant_names_match_the_frontend() {
        let error = AppError::AppleUnavailable(String::new());
        assert_eq!(error.as_ref(), "apple_unavailable");
        assert!(include_str!("../../src/errors.tsx").contains("apple_unavailable:"));
    }
}
