// The two computer-scan pages beside Dashboard and Correlation: Story (story + data movement) and User Activity.
// The verdict itself lives only on the Dashboard; Story carries a one-line chip that links back to it.
import { el } from "./dom.js";
import { h, wireKit } from "./phone-viz-kit.js";
import { onViewLifecycle } from "./view-lifecycle.js";
import { renderStory } from "./insight-story.js";
import { renderDataMovement } from "./data-movement.js";
import { renderUserActivity } from "./user-activity.js";
import { parseVerdict, tierColor } from "./verdict-hero.js";

export const INSIGHT_VIEWS = [["story", "Story"], ["user-activity", "User Activity"]];

const title = (section, t, sub) => section.append(el("h1", { class: "text-[24px] font-semibold text-text-primary mb-1" }, t), el("p", { class: "text-[13px] text-text-secondary mb-4" }, sub));
const layoutOnEnter = (section, cards) => onViewLifecycle(section, { enter: () => requestAnimationFrame(() => cards.forEach((c) => c.layout())) });

export function mountStory(section, facts, verdictFact) {
  wireKit();
  title(section, "Story", "What happened on this machine, then where files went.");
  if (verdictFact) {
    const V = parseVerdict(verdictFact);
    section.appendChild(h("a", { class: "iv-chip", href: "#dashboard", style: `--tc:${tierColor(V)}` }, [h("i", { class: "dot", style: "background:var(--tc)" }), h("b", {}, V.word), `score ${V.score}`, h("span", { class: "mut" }, "see it on the Dashboard →")]));
  }
  const host = h("div", { class: "pv iv-flow" });
  section.appendChild(host);
  const cards = [renderStory(host, facts), renderDataMovement(host, facts)];
  layoutOnEnter(section, cards);
  cards.forEach((c) => c.layout());
}

export function mountUserActivity(section, facts) {
  wireKit();
  title(section, "User Activity", "What the person did on this machine, from the records only they leave.");
  const host = h("div", { class: "pv" });
  section.appendChild(host);
  const api = renderUserActivity(host, facts);
  onViewLifecycle(section, { enter: () => requestAnimationFrame(() => api.show()) });
  api.show();
}
