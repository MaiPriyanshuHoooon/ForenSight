// Key Details: every group is filled from its artifact, and a group nobody looked at never reads as empty.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";
installDomStub();
const { keyDetails } = await import("../src/modules/key-details.js");
const { typeOf, typeCounts, fileOf } = await import("../src/modules/file-types.js");

const f = (SubArtifact, Fields, ModuleId = "m") => ({ ModuleId, SubArtifact, Fields });
const run = (HostOs, facts, notes = [], ids = []) => Object.fromEntries(keyDetails({ facts, meta: { HostOs }, modules: ids.map((Id) => ({ Id })), footprint: notes.map((Detail) => ({ Detail })) }).map((g) => [g.id, g]));

test("Windows groups are filled from their artifacts", () => {
  const g = run("Windows", [
    f("Cloud-Sync", { record_type: "cloud account", provider: "OneDrive", account_cid: "abc" }),
    f("Outgoing RDP Connections", { remote_computer: "10.0.0.5", signed_in_as: "admin", user: "asha" }),
    f("RDP Sessions", { user_account: "bob", data_Address: "1.2.3.4", time_created_utc: "2026-01-02T00:00:00Z" }),
    f("RDP Sessions", { user_account: "bob", data_Address: "1.2.3.4", time_created_utc: "2026-01-01T00:00:00Z" }),
    f("USB Device History", { volume_name: "KINGSTON", last_connected: "2026-01-02T00:00:00Z", volume_created: "2026-01-01T00:00:00Z" }),
    f("Bluetooth Devices", { name: "Buds", paired: "yes", last_connected_utc: "2026-01-02T00:00:00Z" }),
    f("Application Installs and Removals", { application: "CCleaner", action: "Removed", time_created_utc: "2026-01-02T00:00:00Z" }),
    f("User File Counts", { file_type: "PDF", file_count: "7", folder: "Documents" }), f("User File Counts", { file_type: "PDF", file_count: "3", folder: "Desktop" }),
  ]);
  assert.equal(g.cloud.rows[0].v, "abc");
  assert.deepEqual(g.remote.rows.map((r) => [r.k, r.v]), [["Outgoing RDP", "10.0.0.5"], ["Incoming RDP", "1.2.3.4"]]);
  assert.match(g.remote.rows[1].sub, /2 sessions/);
  assert.match(g.usb.rows[0].sub, /Formatted 2026-01-01/);
  assert.match(g.apps.rows[0].v, /^Removed 2026-01-02/);
  assert.deepEqual([g.files.rows[0].k, g.files.rows[0].v, g.files.total], ["PDF", "10", 10]);
  assert.equal(g.airdrop, undefined);
});

test("not checked and none recorded stay apart", () => {
  const old = run("MacOS", [], [], ["crossplatform.osmetrics"]);
  assert.equal(old.bluetooth.state, "Not checked"); assert.equal(old.airdrop.state, "Not checked"); assert.equal(old.usb.state, "None recorded");
  const air = run("MacOS", [f("AirDrop History", { direction: "Received", transfer_time_utc: "2025-03-01T10:00:00Z", item_count: "2" })]).airdrop;
  assert.deepEqual([air.rows[0].k, air.rows[0].sub], ["Received", "2 items"]);
  assert.equal(run("MacOS", [], ["Bluetooth Devices: 0 remembered devices were listed."]).bluetooth.state, "None recorded");
});

test("Linux sign-ins fold by address and leave out local ones; one cloud app is one row", () => {
  const a = (remote) => f("Auth / Logons (journald)", { user: "root", remote, timestamp_utc: "2026-01-01T00:00:00Z" });
  const g = run("Linux", [a("10.0.0.9:5001"), a("10.0.0.9:5002"), a("local"), f("Cloud-Sync", { record_type: "installed item", app: "Dropbox" }), f("Cloud-Sync", { record_type: "installed item", app: "Dropbox" })], [], ["linux.artifacts", "crossplatform.osmetrics"]);
  assert.deepEqual(g.remote.rows.map((r) => r.v), ["10.0.0.9"]);
  assert.equal(g.cloud.rows.length, 1);
  assert.equal(g.apps.rows.find((r) => r.k === "Removed").v, "Not checked");
});

test("file types group by extension and skip rows that name no file", () => {
  assert.deepEqual(["a.PDF", "C:\\x\\b.docx", "/x/noext", "c.zzz"].map(typeOf), ["PDF", "Word", "Other", "Other"]);
  assert.deepEqual(typeCounts(["a.pdf", "b.pdf", "c", "d.docx"]), [["PDF", 2], ["Word", 1], ["Other", 1]]);
  assert.deepEqual(typeCounts(["a.exe", "b.exe"]), []);
  assert.equal(fileOf(f("Cookies (Metadata)", { path: "/a.mp4" })), null);
});
