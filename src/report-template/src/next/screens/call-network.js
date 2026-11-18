// network: one phone view as its own screen, drawn by device.js.
import { mountTab } from "./device.js";

export const mount = (host, app) => mountTab(host, app, "network");
