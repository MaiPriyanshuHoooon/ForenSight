// Shared floating-menu disclosure behavior — one global click-outside/Escape
// listener pair, reused by every floating menu in the report (chart ⋮
// structure switchers in kebab.js, the top bar's Export dropdown in
// topbar.js) instead of each duplicating its own open/close state machine.
// Only one floating menu is ever open at a time.
let openMenu = null;

function closeOpenMenu() {
  if (!openMenu) return;
  openMenu.panel.hidden = true;
  openMenu.btn.setAttribute("aria-expanded", "false");
  openMenu = null;
}

document.addEventListener("click", (e) => {
  if (openMenu && !openMenu.root.contains(e.target)) closeOpenMenu();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && openMenu) {
    const { btn } = openMenu;
    closeOpenMenu();
    btn.focus();
  }
});

/** Toggles a floating menu panel, closing any other open menu first.
 * @param {HTMLElement} root - the menu's outer container (click-outside boundary).
 * @param {HTMLElement} btn - the trigger button (gets `aria-expanded` synced).
 * @param {HTMLElement} panel - the panel toggled via the `hidden` property.
 */
export function toggleMenu(root, btn, panel) {
  const isOpen = panel.hidden === false;
  closeOpenMenu();
  if (!isOpen) {
    panel.hidden = false;
    btn.setAttribute("aria-expanded", "true");
    openMenu = { root, panel, btn };
  }
}

export { closeOpenMenu as closeMenu };
