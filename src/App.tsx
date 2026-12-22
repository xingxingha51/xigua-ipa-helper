import { useCallback, useEffect, useRef, useState } from "react";
import "./App.css";
import { AppleID } from "./AppleID";
import { Device, DeviceInfo } from "./Device";
import { invoke } from "@tauri-apps/api/core";
import { openUrl } from "@tauri-apps/plugin-opener";
import {
  installSideStoreOperation,
  Operation,
  OperationState,
  OperationUpdate,
} from "./components/operations";
import { listen } from "@tauri-apps/api/event";
import OperationView from "./components/OperationView";
import { toast } from "sonner";
import { Modal } from "./components/Modal";
import { Settings } from "./pages/Settings";
import { Pairing } from "./pages/Pairing";
import { ExportAccount } from "./pages/ExportAccount";
import { getVersion } from "@tauri-apps/api/app";
import logo from "./logo.png";
import { GlassCard } from "./components/GlassCard";
import { useTranslation } from "react-i18next";
import { usePlatform } from "./PlatformContext";
import { useStore } from "./StoreContext";
import i18n from "./i18next";
import {
  ANISETTE_SERVER_KEY,
  DEFAULT_ANISETTE_SERVER,
  anisetteServerName,
  fetchAnisetteServers,
  hostOf,
  isWithdrawnAnisetteServer,
  prepareAnisette,
  takeRetiredAnisetteMigration,
} from "./anisette";

function App() {
  const { t } = useTranslation();

  const [operationState, setOperationState] = useState<OperationState | null>(
    null,
  );
  const [loggedInAs, setLoggedInAs] = useState<string | null>(null);
  // Default on: handing the account over during install is the whole point of
  // the export feature — making it opt-in would leave most users doing the
  // manual dance they don't know exists.
  const [syncAccount, setSyncAccount] = useStore<boolean>("syncAccountOnInstall", true);
  const [anisetteServer, setAnisetteServer] = useStore<string>(
    ANISETTE_SERVER_KEY,
    DEFAULT_ANISETTE_SERVER,
  );
  const [selectedDevice, setSelectedDevice] = useState<DeviceInfo | null>(null);
  const [openModal, setOpenModal] = useState<null | "pairing" | "exportAccount">(null);
  const [version, setVersion] = useState<string>("");

  const refreshDevicesRef = useRef<(() => void) | null>(null);

  const [noKeyringAvailable, setNoKeyringAvailable] = useState<boolean>(false);
  const { platform } = usePlatform();

  const checkKeyring = useCallback(async () => {
    try {
      let available = await invoke<boolean>("keyring_available");
      setNoKeyringAvailable(!available);
    } catch (e) {
      console.error("Unable to check keyring availability:", e);
      setNoKeyringAvailable(true);
    }
  }, []);

  useEffect(() => {
    checkKeyring();
  }, [checkKeyring]);

  // Kept on screen until dismissed: it explains the 2FA prompt the next
  // sign-in will bring. Shown when this launch moved the user off a server that
  // is gone, or cleared anisette state that can't be used any more.
  // `i18n.t` rather than `t`: Settings, a child, applies the saved language in
  // its own effect, which has already run by now, while `t` is from the
  // render before it.
  useEffect(() => {
    (async () => {
      let gone = takeRetiredAnisetteMigration();
      // The setting as of this first render, already migrated by StoreProvider.
      let server = anisetteServer;

      const servers = await fetchAnisetteServers();
      if (isWithdrawnAnisetteServer(server)) {
        gone = server;
        server = servers[0][0];
        setAnisetteServer(server);
      }

      const stale = await prepareAnisette(server);
      if (!gone && !stale) return;

      const parts = [];
      if (gone) {
        parts.push(
          i18n.t("settings.anisette_server_switched", {
            server: anisetteServerName(gone),
            target: anisetteServerName(server),
          }),
        );
      }
      if (stale === "identity") {
        parts.push(i18n.t("settings.anisette_updated_body"));
      } else if (stale === "server") {
        parts.push(i18n.t("settings.anisette_code_again"));
      }
      toast.warning(
        i18n.t(
          stale === "identity"
            ? "settings.anisette_updated_title"
            : "settings.anisette_server_changed_title",
        ),
        {
          description: parts.join(""),
          duration: Infinity,
          closeButton: true,
        },
      );
    })();
  }, []);

  // A sign-in moved to another server because the chosen one didn't work. The
  // setting follows, so the next one doesn't have to find that out again.
  useEffect(() => {
    const unlisten = listen<{ from: string; to: string }>(
      "anisette-server-switched",
      ({ payload: { from, to } }) => {
        setAnisetteServer(hostOf(to));
        toast.info(
          i18n.t("settings.anisette_server_failover", {
            server: anisetteServerName(from),
            target: anisetteServerName(to),
          }),
        );
      },
    );
    return () => {
      unlisten.then((stop) => stop());
    };
  }, [setAnisetteServer]);

  useEffect(() => {
    const fetchVersion = async () => {
      const version = await getVersion();
      setVersion(version);
    };
    fetchVersion();
  }, []);

  const shortcutLabel = useCallback(
    (mac: string, windows: string, linux?: string) => {
      if (platform === "mac") return mac;
      if (platform === "linux") return linux ?? windows;
      return windows;
    },
    [platform],
  );

  const startOperation = useCallback(
    async (
      operation: Operation,
      params: { [key: string]: any },
    ): Promise<void> => {
      setOperationState({
        current: operation,
        started: [],
        failed: [],
        completed: [],
      });
      return new Promise<void>(async (resolve, reject) => {
        const unlistenFn = await listen<OperationUpdate>(
          "operation_" + operation.id,
          (event) => {
            setOperationState((old) => {
              if (old == null) return null;
              if (event.payload.updateType === "started") {
                return {
                  ...old,
                  started: [...old.started, event.payload.stepId],
                };
              } else if (event.payload.updateType === "finished") {
                return {
                  ...old,
                  completed: [...old.completed, event.payload.stepId],
                };
              } else if (event.payload.updateType === "failed") {
                return {
                  ...old,
                  failed: [
                    ...old.failed,
                    {
                      stepId: event.payload.stepId,
                      extraDetails: event.payload.extraDetails,
                    },
                  ],
                };
              }
              return old;
            });
          },
        );
        try {
          await invoke(operation.id + "_operation", params);
          unlistenFn();
          resolve();
        } catch (e) {
          unlistenFn();
          reject(e);
        }
      });
    },
    [setOperationState],
  );

  const ensuredLoggedIn = useCallback((): boolean => {
    if (loggedInAs) return true;
    toast.error(t("app.must_be_logged_in"));
    return false;
  }, [loggedInAs, t]);

  const ensureSelectedDevice = useCallback((): boolean => {
    if (selectedDevice) return true;
    toast.error(t("app.must_select_device"));
    return false;
  }, [selectedDevice, t]);

  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      if (event.key === undefined) return;
      const key = event.key.toLowerCase();
      const primaryPressed = platform === "mac" ? event.metaKey : event.ctrlKey;
      if (!primaryPressed) return;

      if (!event.shiftKey && key === "p") {
        event.preventDefault();
        if (!ensureSelectedDevice()) return;
        setOpenModal("pairing");
      } else if (!event.shiftKey && key === "r") {
        event.preventDefault();
        refreshDevicesRef.current?.();
      }
    };

    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [platform, ensureSelectedDevice, ensuredLoggedIn]);

  return (
    <main className="workspace">
      <header className="workspace-header">
        <div className="header-left">
          <div className="title-block">
            <img src={logo} alt={t("app.logo_alt")} className="logo" />
            <div>
              <h1 className="title">西瓜IPA安装助手</h1>
              <p className="subtitle">{t("subtitle")}</p>
            </div>
          </div>
          <span className="version-pill">
            {t("version")} {version}
          </span>
        </div>
        <div className="header-actions">
          <button
            className="toolbar-button"
            onClick={async () => {
              try {
                // Our own domain: *.pages.dev is often unreachable in mainland China.
                await openUrl("https://loveipa.com/");
              } catch (error) {
                console.error("Failed to open guide link", error);
                toast.error(t("app.open_github_failed"));
              }
            }}
          >
            {t("app.open_guide")}
          </button>
          {/* Attribution: this app is a fork of iloader (MIT). */}
          <button
            className="toolbar-button subtle"
            onClick={async () => {
              try {
                await openUrl("https://github.com/nab138/iloader");
              } catch (error) {
                console.error("Failed to open GitHub link", error);
                toast.error(t("app.open_github_failed"));
              }
            }}
          >
            {t("app.based_on")}
          </button>
        </div>
      </header>
      <div className="workspace-body">
        <aside className="workspace-sidebar">
          <section className="workspace-section">
            <div className="section-header">
              <p className="section-label">{t("app.section_account")}</p>
              {/* here to ensure spacing and stuff is correct */}
              <span className="section-hint placeholder" aria-hidden="true">
                Placeholder
              </span>
            </div>
            <GlassCard className="panel">
              <AppleID
                loggedInAs={loggedInAs}
                setLoggedInAs={setLoggedInAs}
                noKeyringAvailable={noKeyringAvailable}
              />
            </GlassCard>
          </section>
          <section className="workspace-section">
            <p className="section-label">{t("app.section_management")}</p>
            <div className="workspace-list">
              <button
                className="workspace-list-item"
                onClick={() => {
                  if (!ensureSelectedDevice()) return;
                  setOpenModal("pairing");
                }}
              >
                {t("app.manage_pairing_file")}{" "}
                <span aria-hidden="true">{shortcutLabel("⌘P", "Ctrl+P")}</span>
              </button>
              <button
                className="workspace-list-item"
                onClick={() => {
                  refreshDevicesRef.current?.();
                }}
              >
                {t("app.refresh_devices")}{" "}
                <span aria-hidden="true">{shortcutLabel("⌘R", "Ctrl+R")}</span>
              </button>
              <button
                className="workspace-list-item"
                onClick={() => {
                  if (!ensuredLoggedIn()) return;
                  setOpenModal("exportAccount");
                }}
              >
                {t("app.export_account")}
              </button>
            </div>
          </section>
        </aside>
        <section className="workspace-content">
          <section className="workspace-section">
            <div className="section-header">
              <p className="section-label">{t("app.devices")}</p>
              <span className="section-hint">
                {selectedDevice
                  ? t("app.active_device", {
                      name: `${selectedDevice.name} (${selectedDevice.version})`,
                    })
                  : t("app.select_device")}
              </span>
            </div>
            <GlassCard className="panel">
              <Device
                selectedDevice={selectedDevice}
                setSelectedDevice={setSelectedDevice}
                registerRefresh={(fn) => {
                  refreshDevicesRef.current = fn ?? null;
                }}
              />
            </GlassCard>
          </section>
          <section className="workspace-section">
            <div className="section-header">
              <p className="section-label">{t("app.installers")}</p>
              <span className="section-hint">{t("app.choose_build")}</span>
            </div>
            <GlassCard className="panel">
              <div className="action-row single-row">
                <button
                  className="primary-install"
                  onClick={() => {
                    if (!ensuredLoggedIn() || !ensureSelectedDevice()) return;
                    startOperation(installSideStoreOperation, {
                      nightly: false,
                      liveContainer: false,
                      // Hand the account over in the same run: signing in again
                      // on the device is the one manual step left, and we
                      // already have everything needed to skip it.
                      syncAccount,
                      email: syncAccount ? loggedInAs : null,
                      anisetteServer: syncAccount ? anisetteServer : null,
                    }).catch((e) => {
                      console.log(e.type);
                      console.error(e.message);
                    });
                  }}
                >
                  {t("app.sidestore_stable")}
                </button>
              </div>
              <label className="install-option">
                <input
                  type="checkbox"
                  checked={syncAccount}
                  onChange={(e) => setSyncAccount(e.target.checked)}
                />
                <span>{t("app.sync_account")}</span>
              </label>
            </GlassCard>
          </section>
          <section className="workspace-section">
            <p className="section-label">{t("app.settings")}</p>
            <GlassCard className="panel settings-panel">
              <Settings
                ensureSelectedDevice={ensureSelectedDevice}
                setSelectedDevice={setSelectedDevice}
                platform={platform}
                shortcutLabel={shortcutLabel}
                checkKeyring={checkKeyring}
              />
            </GlassCard>
          </section>
          {operationState && (
            <OperationView
              operationState={operationState}
              closeMenu={() => setOperationState(null)}
            />
          )}
        </section>
      </div>
      <Modal isOpen={openModal === "pairing"} close={() => setOpenModal(null)}>
        <Pairing />
      </Modal>
      <Modal
        isOpen={openModal === "exportAccount"}
        close={() => setOpenModal(null)}
      >
        <ExportAccount email={loggedInAs ?? ""} />
      </Modal>
    </main>
  );
}

export default App;
