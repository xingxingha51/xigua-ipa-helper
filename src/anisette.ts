import { invoke } from "@tauri-apps/api/core";
import type { Store } from "@tauri-apps/plugin-store";

export const ANISETTE_SERVER_KEY = "anisetteServer";
/**
 * For a first run. Changing it moves nobody who has signed in before to another
 * device as long as the old and the new one share their state (`SHARED_STATE` in
 * src-tauri/src/anisette_servers.rs), as SideStore (New), the default up to
 * 1.0.8, does with this one.
 */
export const DEFAULT_ANISETTE_SERVER = "ani.stikstore.app";

/**
 * The servers offered until the list published at
 * loveipa.com/anisette-servers.json has been read (`fetchAnisetteServers`), and
 * when it can't be. Keep in step with `BUILT_IN` in
 * src-tauri/src/anisette_servers.rs; a test there compares the two.
 *
 * Apple no longer sees the server's own identity (see
 * src-tauri/src/anisette_identity.rs), but the server still has to be able to
 * register a device, and since Nov 2026 Apple refuses every Android-ADI server
 * at that step with -29003 ("possible environment mismatch"). These are Mac-
 * or Windows-ADI servers; each passed provisioning on 2026-12-22.
 */
export const ANISETTE_PRESETS: [host: string, label: string][] = [
  ["ani.stikstore.app", "StikStore"],
  ["new.ani.sidestore.io", "SideStore (New)"],
  ["mac-ani.jkcoxson.com", "jkcoxson"],
  ["ani.jkcoxson.com", "jkcoxson (Windows ADI)"],
];

let servers = ANISETTE_PRESETS;
let fetched: Promise<[host: string, label: string][]> | null = null;

/** The servers known so far: the published ones once they have been read. */
export const knownAnisetteServers = () => servers;

/** Reads the published list, once per run. Never rejects. */
export const fetchAnisetteServers = () =>
  (fetched ??= invoke<{ name: string; address: string }[]>("anisette_servers")
    .then((list) => {
      if (list.length > 0) {
        servers = list.map(({ name, address }) => [hostOf(address), name]);
      }
      return servers;
    })
    .catch((e) => {
      console.error("Failed to read the anisette server list:", e);
      return servers;
    }));

/** What to call a server in a message: its name on the list, or its host. */
export const anisetteServerName = (server: string) => {
  const host = hostOf(server);
  return (
    [...servers, ...ANISETTE_PRESETS].find(([h]) => h === host)?.[1] ?? host
  );
};

/** One of ours that has been taken off the published list since this release. */
export const isWithdrawnAnisetteServer = (server: string) => {
  const host = hostOf(server);
  return (
    ANISETTE_PRESETS.some(([h]) => h === host) &&
    !servers.some(([h]) => h === host)
  );
};

/**
 * Servers dropped from the presets. Removing one from the list alone would
 * strand whoever picked it: the setting persists, and the dropdown shows an
 * unknown value as a custom server. See `migrateRetiredAnisetteServer`.
 */
const RETIRED_ANISETTE_SERVERS = new Set([
  // 1.0.9: shut down in Dec 2026 ("offline indefinitely").
  "anisette.lillq.me",
  // 1.0.6: Android-ADI servers, refused by Apple at provisioning (-29003). They
  // also report a `<macOS;` identity, which Apple has answered with 503 since
  // 2026-11-20. The first two were our presets; the rest are on SideStore's
  // public list, so someone may have typed them in as a custom server.
  "ani.sidestore.io",
  "ani.sidestore.app",
  "ani.npeg.us",
  "ani.uwucloud.fun",
  "ani.sjwon0368.dpdns.org",
  "ani.idevicehacked.com",
  "ani3server.fly.dev",
  "ani.jaydenha.uk",
  "anisette.crystall1ne.dev",
  "omni.ethxn.xyz",
  // 1.0.5: reported the Xcode identity, refused at sign-in since Sept 2026.
  "ani.sidestore.zip",
  "ani.846969.xyz",
  "ani.xu30.top",
  "anisette.wedotstud.io",
  "ani.neoarz.xyz", // domain lapsed, now a parked page listed for sale
]);

export function hostOf(server: string) {
  return server
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/+$/, "");
}

let migratedFrom: string | null = null;

/**
 * Moves the saved setting off a retired server. Runs before the app renders,
 * so no sign-in can go out through the old one first.
 *
 * The anisette state may need clearing too, since it was provisioned at the old
 * server, but that doesn't happen here: the backend tags the state with the
 * server and identity it was provisioned for (`prepare_anisette`).
 */
export async function migrateRetiredAnisetteServer(store: Store): Promise<void> {
  const current = await store.get<string>(ANISETTE_SERVER_KEY);
  if (
    typeof current !== "string" ||
    !RETIRED_ANISETTE_SERVERS.has(hostOf(current))
  ) {
    return;
  }

  await store.set(ANISETTE_SERVER_KEY, DEFAULT_ANISETTE_SERVER);
  await store.save();
  migratedFrom = current;
}

/** The retired server this launch moved the user off, handed out once. */
export function takeRetiredAnisetteMigration(): string | null {
  const server = migratedFrom;
  migratedFrom = null;
  return server;
}

/**
 * Why the next sign-in will ask for a 2FA code again: the state was provisioned
 * under an identity Apple no longer accepts, or at a server that has nothing to
 * do with the one in use now.
 */
export type StaleAnisette = "identity" | "server";

/**
 * Clears stored anisette state the next sign-in couldn't use. Resolves to the
 * reason, or null if there was nothing to clear.
 *
 * Can take a few seconds: the backend first fetches the published settings.
 */
export async function prepareAnisette(
  server: string,
): Promise<StaleAnisette | null> {
  try {
    return await invoke<StaleAnisette | null>("prepare_anisette", {
      anisetteServer: server,
    });
  } catch (e) {
    // Sign-ins check for themselves, so this only costs the early warning.
    console.error("Failed to prepare anisette state:", e);
    return null;
  }
}
