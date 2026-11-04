// The four phone visualisation views (sidebar order) and the one place that mounts them from the injected facts.
import { phoneDataset } from "./phone-data.js";
import { useDataset } from "./phone-viz-kit.js";
import { onViewLifecycle } from "./view-lifecycle.js";
import { renderPhoneTimeline } from "./phone-timeline.js";
import { renderPhoneNetwork } from "./phone-network.js";
import { renderPhoneCalls } from "./phone-calls.js";
import { renderPhoneMoney } from "./phone-money.js";

export const PHONE_VIEWS = [
  ["phone-timeline", "Person timeline", renderPhoneTimeline],
  ["phone-network", "Call network", renderPhoneNetwork],
  ["phone-calls", "Calls", renderPhoneCalls],
  ["phone-money", "Money in and out", renderPhoneMoney],
];

/** True when the scan holds phone calls or messages to draw; the views are hidden on computer scans. */
export function hasPhoneViz(viewIndex) {
  for (const [id, subs] of viewIndex) if (id.startsWith("mobile.") && ["Call Log", "Messages", "WhatsApp Calls", "WhatsApp Messages"].some((s) => subs.has(s))) return true;
  return false;
}

/** Builds one view into its section; it redraws every time the section comes on screen (a hidden section has no width). */
export function mountPhoneView(section, render, facts) {
  const ds = phoneDataset(facts);
  useDataset(ds);
  window.__phoneDs = ds; // test hook for the headless check
  const api = render(section, ds);
  onViewLifecycle(section, { enter: () => requestAnimationFrame(() => api.show?.()), exit: () => api.hide?.() });
  if (render === renderPhoneTimeline) api.show();
}
