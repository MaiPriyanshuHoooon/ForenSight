# Chapter 8 — The desktop GUI: Avalonia, MVVM, and a live scan that never freezes

The CLI is ForenSight's engine. The GUI is what an investigator actually touches on-scene: plug in
the USB, launch, pick a template, tick modules, press Scan, watch it run, open the report. It has
to work on Windows, macOS and Linux from one codebase. It has to run elevated without breaking the
desktop it sits on. It has to stay responsive while a dozen collectors on worker threads report
~100,000 progress events, and it must not touch the machine under examination in ways the CLI
wouldn't. An early build of the live-scan screen did the obvious thing and posted one UI update
per progress event. The app beachballed for the whole scan, the counter kept climbing *after* the
report was written, and "scan complete" never appeared, because it was queued behind the backlog.
This chapter is about the architecture that replaced it, and the platform traps (UAC, pkexec on
Wayland, GTK running as root) that only showed up on real machines.

## Learning goals

After this chapter you can:

- Explain the MVVM pattern and how Avalonia's XAML, data binding and `DataTemplate`s implement it,
  with CommunityToolkit.Mvvm generating the boilerplate.
- Describe a UI-thread model and why "pull a snapshot on a timer" beats "push per event" for
  high-frequency telemetry.
- Read the parallel-scan live screen (`RunningModules`, `FinishedModules`, per-module Skip) and
  explain the "fast module stays Pending" bug.
- Explain why blur is limited to static chrome, and how Avalonia's `BlurEffect` differs from CSS
  `backdrop-filter`.
- Describe how the GUI obtains elevation on each OS, and the side effects of running a desktop
  toolkit as root.
- Write headless Avalonia tests that drive real view models, and explain their pitfalls
  (`MainLoop`, `DispatcherTimer`, runtime bindings, timeouts).

## Prerequisites

- [Chapter 2 — Architecture](02-architecture.md): the GUI is a thin shell over the same registry
  and `ScanRunner` the CLI uses.
- [Chapter 7 — The HTML report](07-report-frontend.md): the Dark Glass tokens are shared.
- [Chapter 10 — Concurrency & correctness](10-concurrency-and-correctness.md) for locks and
  cancellation in depth.
- [Chapter 13 — Licensing](13-licensing-and-cryptography.md) for what the Licensing tab talks to.

---

## 1. Theory, from zero

### 1.1 Retained-mode UI and the visual tree

A desktop UI framework keeps a **tree of controls** (window → grid → border → text block). You
describe the tree, the framework measures and arranges it (**layout**), draws it (**render**), and
routes mouse/keyboard input to the right node. This is *retained mode*: the framework remembers the
tree and redraws it when something changes.

**Avalonia** is a cross-platform .NET UI framework in the WPF family. You describe the tree in
**XAML** (an XML dialect) or in C#. It draws everything itself with **Skia**, a 2D graphics
library, instead of wrapping native widgets, so a button looks the same on all three OSes. The
trade-off is that anything "native" (file dialogs, system tray, window transparency) has to be
bridged per platform.

### 1.2 Data binding and MVVM

Writing `label.Text = scan.Count.ToString()` everywhere couples UI to logic and gets out of sync.
**Data binding** declares the relationship instead: `<TextBlock Text="{Binding Count}"/>`. The
framework reads `Count` from the control's **DataContext** object and re-reads it when that object
raises `PropertyChanged` (the `INotifyPropertyChanged` interface). Collections notify with
`INotifyCollectionChanged`; `ObservableCollection<T>` implements it.

**MVVM (Model–View–ViewModel)** is the pattern built on this:

```
 Model          ViewModel                          View (XAML)
 ScanRunner  <- LiveScanViewModel                  LiveScanView.axaml
 Fact store     - properties (ItemsProcessed...)  - {Binding ItemsProcessed}
                - commands (CancelCommand...)     - Button Command="{Binding CancelCommand}"
                - raises PropertyChanged     --->  re-reads bound values
```

- The **View** is markup plus as little code-behind as possible.
- The **ViewModel** holds UI state and exposes **commands** (`ICommand`: `Execute` plus
  `CanExecute`, which enables or disables the button). It knows nothing about controls, so you can
  test it without a window.
- The **Model** is the domain: here, Core's `ScanRunner`, `ProgressBroadcaster`, fact store.

**CommunityToolkit.Mvvm** removes the boilerplate with C# **source generators** (code generated at
compile time). `[ObservableProperty] private int _count;` generates a `Count` property that raises
`PropertyChanged`. `[NotifyPropertyChangedFor(nameof(Other))]` also raises it for a derived
property. `[RelayCommand] private void Cancel()` generates `CancelCommand`, and
`[RelayCommand(CanExecute = nameof(CanX))]` wires the enable/disable check. The class must be
`partial` so the generated half can join it.

A **`DataTemplate`** tells the framework "when you need to display an object of type X, build this
view". Put a view model into a `ContentControl` and the matching template picks the view. That is
how navigation works in MVVM without the view model ever creating a view.

### 1.3 Styles, resources and tokens

Avalonia styles use **selectors** much like CSS: `Border.glassCard` (a `Border` with class
`glassCard`), `:pointerover` (hover), `.selected`. Values come from **resources**
(`{StaticResource AccentCyanBrush}`), which is the XAML equivalent of CSS custom properties. A
design system becomes a single resource dictionary. One subtlety bites: a bare type selector
matches **that exact type only**. `TextBlock.caption` does not style a `SelectableTextBlock`, even
though it derives from `TextBlock`. You need `:is(TextBlock).caption` to match derived types.

**Transitions** animate a property change (`BoxShadowsTransition`,
`TransformOperationsTransition`), just like CSS `transition`.

### 1.4 The UI thread

Nearly every UI framework has **one UI thread**. All control creation, layout, rendering and input
handling happens on it, and touching a control from any other thread throws ("Call from invalid
thread" in Avalonia). The UI thread runs a **dispatcher loop**: a queue of work items processed one
at a time. Other threads hand work to it with `Dispatcher.UIThread.Post(action)` (enqueue and
return) or `InvokeAsync` (enqueue and get a `Task`).

That gives two rules:

1. **Never do slow work on the UI thread.** A 30-minute scan on the UI thread is a frozen window.
   Run it on the thread pool (`Task.Run`) and let the UI thread only *display*.
2. **Never flood the dispatcher.** Every `Post` is a queued item. If workers post faster than the
   UI thread drains them, the queue grows without limit: latency climbs, memory climbs, and any
   later "important" message waits behind everything queued before it. The queue is FIFO, and a
   "done" message has no priority over ten thousand stale counter updates.

### 1.5 Push vs pull telemetry

Two ways to get worker progress onto the screen:

- **Push.** Every event posts a UI update. The latency per event is low, but the cost grows with
  the event rate, which *you* don't control.
- **Pull (polling).** Workers update thread-safe counters (`Interlocked.Add`). A UI-thread timer
  reads a **snapshot** every *N* ms. The cost is fixed at 1000/N updates per second whatever the
  event rate, and the display is at most N ms stale.

Humans can't read a number that changes faster than a few times a second, so polling at 2–10 Hz
costs almost nothing in perceived freshness and bounds the UI work absolutely. Events that are
rare *and* must not be lost (phase changes) can still be queued (a `ConcurrentQueue`) and drained
on each tick. The price of pulling is **sampling**: anything that starts and ends between two
reads is never seen. Remember that for the bug in section 2.5.

### 1.6 Indeterminate progress, honestly

A progress bar with a percentage claims to know the total. A forensic scan usually doesn't: how
many registry values, how many deleted MFT entries? A fake percentage is a lie that the operator
will act on ("it's at 90%, I'll wait"). An **indeterminate** indicator (a spinner, a marquee) says
"working, unknown duration", and real counters (items processed, hits) show that it is moving.
`UI.md` and `Planning.md` §13.2 require exactly that: no percentages, no artificial delays, no
implied totals.

### 1.7 Compositing, blur and why live surfaces must not blur

A modern renderer composes **layers**. A blur that samples what is behind an element (CSS
`backdrop-filter`, Windows acrylic) forces the renderer to draw the background, run a blur kernel
over it (cost grows with radius × area), and compose the result. On a static panel that happens
once. Put it on a panel whose contents change 60 times a second and it happens 60 times a second.
Box shadows cost the same way: a blurred shadow is a blur. So the rule is **blur is a static-chrome
effect**. Anything that animates or updates continuously gets a solid (or nearly solid) fill.

Avalonia adds a twist. Its `BlurEffect` blurs **the element's own content**, not what is behind it.
Real "blur-behind" in Avalonia comes from window transparency (`TransparencyLevelHint="AcrylicBlur"`)
together with `ExperimentalAcrylicBorder`, and it depends on the platform compositor (Windows 10/11
acrylic/mica; macOS vibrancy; Linux only with a compositor that supports it).

### 1.8 Privilege and the desktop session

A forensic GUI needs administrator/root rights to read raw volumes, other users' files and
protected stores. Each OS asks differently:

- **Windows**: a manifest (`requestedExecutionLevel level="requireAdministrator"`) makes the OS
  show the **UAC** prompt before the process starts. No relaunch needed.
- **macOS**: no manifest equivalent for an unsigned tool. Options: `osascript -e 'do shell script
  "…" with administrator privileges'` (the standard auth dialog), or a signed privileged helper
  (`SMJobBless`), which needs a signed bundle.
- **Linux**: `pkexec` (polkit) shows a graphical prompt, or `sudo` from a terminal. pkexec resets
  the environment, so the child loses `DISPLAY`, `XAUTHORITY` and so on.

Running a GUI as root has side effects. The process's `HOME`, per-user settings, icon themes,
default-app associations and "recent files" lists are now *root's*, not the operator's. Worse, a
toolkit that writes per-user state (GTK writes `recently-used.xbel`, dconf) may write it somewhere
on the machine under examination. For a forensic tool that is an evidence-integrity problem, not
just a cosmetic one.

### 1.9 Testing UI headlessly

You can test a view model like any class. To test that a *view* renders (bindings resolve, styles
apply), you need the framework running without a screen: Avalonia's **headless platform** replaces
windowing and rendering with in-memory versions. Two traps are general:

- A headless dispatcher still needs someone to pump its queue, and not every API supports that
  (Avalonia's headless platform does not support `Dispatcher.UIThread.MainLoop()`).
- Timers that rely on the platform's message loop (`DispatcherTimer`) may never fire headless. Code
  that relies on a timer then needs a test seam, a way to invoke "one tick" directly.

---

## 2. In ForenSight: the practical story

### 2.1 The stack and the six screens

`src/ForenSight.Gui/ForenSight.Gui.csproj` pins **Avalonia 11.3.18** (Desktop, Fluent theme),
**Avalonia.Controls.DataGrid 11.3.13** (the live facts grid, Gateway #17) and
**CommunityToolkit.Mvvm 8.4.2**. `Avalonia.Diagnostics` is included only in Debug. The GUI
references `ForenSight.Core` and `ForenSight.Modules` and calls the same
`ModuleRegistration.RegisterDefaults()` and `ScanRunner.RunAsync` as the CLI. There is no second
code path, which is the "CLI-first, GUI as thin shell" rule from [Chapter 2](02-architecture.md).

`UI.md` §9 defines six screens: **template selector / case setup**, **OS + scope selection**,
**module selection**, **live scan**, **licensing tab**, **result handoff**. In code, five are wizard
steps (`Models/WizardStep.cs`: `Template, Scope, Modules, LiveScan, Result`). Licensing is a
separate sidebar *section* (`AppSection.Licensing`), as is Gateway #10's saved-index **Search**
mode, because neither is a step in a scan.

### 2.2 Design tokens in XAML, and where the spec met reality

`Styles/Theme.axaml` redeclares every `UI.md` §1 token as a brush (`AccentCyanBrush #06b6d4`,
`HighRoseBrush #f43f5e`, `CriticalRedBrush #ef4444`, …). `App.axaml` pins `RequestedThemeVariant="Dark"`
and feeds the cyan accent into FluentTheme's palette (`Accent="#06b6d4"`), so every native
checkbox, toggle and focus ring picks it up without restyling each control template. It also
overrides FluentTheme's hover brush **keys** (`ButtonBackgroundPointerOver`, …) because Fluent's
grey hover states "read as disabled against this palette".

Fonts: six IBM Plex TTFs (v1.1.0, vendored from IBM's GitHub release) embedded as `AvaloniaResource`
and referenced as `avares://ForenSight.Gui/Assets/Fonts#IBM Plex Sans`. The comment records that
all three weights share one family name in their OpenType name table (checked with `fc-scan`), so
`FontWeight="SemiBold"` finds the embedded face instead of faking bold.

Three places where the implementation departed from the spec, each for a measured reason:

1. **Blur.** `UI.md` §6 says `BlurEffect` "genuinely reproduces backdrop-filter". It does not: it
   blurs its own subtree. `Theme.axaml` works around this with a content-free
   `Border.glassBlurLayer` stacked *behind* a card's real content, so only the semi-transparent
   fill is blurred and never the text. The spec's claim is wrong. The code is right.
2. **Hover glow.** `UI.md` §5 locks a two-layer 32px + 56px glow over 0.35 s. `Theme.axaml` uses
   one 32px layer over 0.18 s. The comment explains: *"every frame of a BoxShadow transition
   re-rasterizes the blur, and the module list renders a dozen-plus of these cards at once — the
   old TWO-layer glow … was visibly janky on hover."* The 56px layer was "the expensive half and
   contributed almost nothing visually".
3. **Progress indicator.** `CLAUDE.md` describes a "horizontal marquee indeterminate progress bar".
   The live screen actually uses a rotating ring (`Ellipse Classes="spinnerRing"`) with the item
   count in its centre. It is still genuinely indeterminate, which is the part the rule is really
   about. When the scan ends the ring's class switches to `spinnerRingDone`, because a CSS-style
   `Style.Animations` "spins forever for as long as its class matches the element", and a
   still-spinning ring on a finished scan would lie.

Live surfaces get their own class: `Border.liveSurface` uses `LiveSurfaceBrush`
(`rgba(30,41,59,0.92)`, nearly opaque) and **no Effect**. The Running-now strip, the log stream and
the live facts panel all use it.

### 2.3 The dispatcher flood, and pull at 2.5 Hz

The first live-scan screen pushed a `Dispatcher.UIThread.Post` for every
`ProgressBroadcaster.Updated` event. `ProgressBroadcaster` raises that event once per item
processed, **~100k times in a real scan**. The doc comment on `OnProgressUpdated` records what
happened: the queued callbacks "took minutes to drain: the app beachballed and became unscrollable
for the whole scan, the artifact counter kept climbing long after the scan had actually finished
and written its report, and completion never surfaced because `IsRunning = false` was queued
*behind* that backlog."

The replacement design:

- The scan runs on the thread pool: `await Task.Run(() => ScanRunner.RunAsync(...))`.
- `ProgressBroadcaster` keeps counters with `Interlocked` and exposes a `Snapshot` property that
  any thread can read.
- A `DispatcherTimer` with **400 ms** interval (≈2.5 Hz) runs `PumpUi` on the UI thread. It reads
  the snapshot, drains queued phase transitions, refreshes the running-module strip, and updates
  the activity table **in place** (indexed by `(module, sub-artifact)`) instead of rebuilding the
  collection, which would reset scroll position and fire a `CollectionChanged` storm.
- Event handlers on worker threads do **no UI work**. They dedupe phase changes (a lock-free check
  first, then a lock only on a real transition) and enqueue the rare real transitions.
- The log is rationed: activity lines are written at most every **3 s**, and `LogLines` is capped
  at **500** because it is bound to a non-virtualised `ItemsControl`.
- To keep the counter from jumping in 400 ms blocks, a second 16 ms (~60 fps) "odometer" timer
  walks the *displayed* count toward the real one. It eases big jumps and ticks slow scans one fact
  at a time (commit `0d24e6f`). That is cosmetic smoothing on the UI thread, with no extra
  cross-thread traffic.

### 2.4 Parallel scan reaches the GUI (2026-09-28)

`ffdbe07` made `ScanRunner` run collectors **in parallel** with resource classes (see
[Chapter 9](09-performance-engineering.md)). The live screen had assumed exactly one running
module. It parsed the phase string `"Collecting: X"` and had a single `_runningModuleId` and a
single header "Skip module" button. `9de5565` (`docs/PLAN-PARALLEL-SCAN.md` §4) replaced that:

- `ProgressBroadcaster.RunningModules` is a *pulled* snapshot of `id → current activity` for every
  module collecting right now. Each module reports through a child broadcaster (`ForModule`) whose
  counters forward to the parent.
- `LiveScanViewModel.RefreshRunningModules` runs on every tick. A module in the set becomes
  `Running` and joins the **"Running now"** strip. A module that left the set becomes `Complete`.
  `Skipped` is decided **only at the end** (`ReconcileModuleChecklist`), against the run's actual
  `ModulesRun` list. Live, a module blocked by licence or OS gating looks exactly like one that
  hasn't started yet.
- **Skip is per row.** `ModuleSkipControl` (Core) keeps one linked `CancellationTokenSource` per
  running module id. Skip cancels only that one. The scan-wide Cancel token stays separate.
- The strip is a live surface: solid fill, no blur, **no per-row spinner, no "3 of 8", no
  percentage**. The one global ring remains the only progress indicator.

### 2.5 The review bug: fast modules stayed Pending

Code review of `9de5565` found a sampling bug straight out of section 1.5. A module that
**started and finished between two 400 ms ticks** never appeared in any `RunningModules` snapshot.
`RefreshRunningModules` only flipped modules to Complete when it saw them *leave* the running set,
and it had never seen this one *in* it. So a fast module stayed **Pending** on screen for the rest
of the scan, until the end-of-run reconciliation fixed it. The fix in `1e74489` ("progress:
finished-module set so fast modules reach Complete in the GUI"):

- `ProgressBroadcaster.EndModule` now also records the id in a `_finished` set, exposed as
  `FinishedModules`.
- `RefreshRunningModules` first flips any `Pending` row whose id is in `FinishedModules` (and not
  running) straight to `Complete`.
- The same commit stopped a straggling worker thread from reviving an ended module's activity line:
  `SetModuleActivity` returns early if the module is no longer in `_running`.

The regression test uses a module (`Instant`) that returns immediately and asserts it reaches
Complete while another module is still running. The failure message is `"a module that finished
between ticks stayed Pending"`.

The general lesson: **when you poll state, poll events too.** A sampled "current set" loses short
lives. An append-only "has finished" set (or a counter) cannot.

### 2.6 Scope dropdowns and the hide-unknown-deleted switch

The Modules screen lets big folder-walking modules be **narrowed**. `144c5d5` gave each its own
"Search in" dropdown, a `FolderScope` view model: `MalwareScope` (`--hash-scope`), `DocumentScope`
(`--content-scope`) and `DeletedScope` (`--deleted-scope`, titled "Show deleted files that were
in"). The wording is part of the design. Ticking nothing means the whole volume, the slowest and
most complete answer. When some folders are ticked, the summary names what was left **out** and
says what that means. For a scope: *"will NOT be examined — this scan will say nothing about them,
which is not the same as finding them clean."* For the deleted-files filter, which only filters
*reporting*: *"will NOT be reported — recovery still reads the whole volume."* Those are two
different claims, and conflating them would mislead an operator on the stand.

`9de5565` added an off-by-default checkbox on the Deleted Files card, `HideUnknownLocationDeleted`
(CLI `--hide-unknown-deleted`). It hides recovered records whose original folder no tier could
resolve. It is threaded `CollectionContext → ScanRunner → ScanSession → ModuleSelectionViewModel`,
the number of hidden rows is disclosed in the footprint log, and `ScanSettings.Describe` shows it in
the report's settings table. A GUI checkbox is a CLI flag with a label: nothing the GUI can do is
unavailable to the CLI.

### 2.7 Elevation on each OS (`SelfElevation.cs`)

Why ask at all: *"nothing stops it starting unprivileged: the scan completes, reports no error, and
returns names-only rows for every root-gated artefact. A saved Wi-Fi table with 63 networks and no
connection history for any of them reads as a machine that never connected to anything."*

- **Windows.** `app.manifest` declares `requireAdministrator`, so UAC is raised by the OS before
  any managed code runs. The class comment notes this is also what Magnet OUTRIDER does.
- **macOS.** `osascript` with `do shell script … with administrator privileges`. It is **not**
  `nohup`: `do shell script` has no controlling terminal, and nohup's first action is to detach
  from one. It failed with "can't detach from console: Inappropriate ioctl for device", as measured
  from the elevation log. Redirecting stdin from `/dev/null` and backgrounding does the same job.
- **Linux.** `pkexec env … DISPLAY=… XAUTHORITY=… WAYLAND_DISPLAY=… XDG_RUNTIME_DIR=… <exe>`. On
  Wayland that still failed: Avalonia 11 draws through X11, which there means XWayland, and XWayland
  only admits the user who started it. The elevated copy asked for the password, couldn't open a
  window, exited, and the original carried on **unelevated**. The fix follows GParted's supported
  approach: `xhost +SI:localuser:root` for the lifetime of the child, then `xhost -SI:localuser:root`
  in a `finally`. The grant lives only in the X server's memory. Nothing is written to disk.

Common to all three: a `FORENSIGHT_ELEVATION_ATTEMPTED=1` variable so the child can never prompt
again, a `FORENSIGHT_NO_ELEVATE=1` opt-out, **argument arrays** for every spawn (never a shell
string), and cancelling is allowed. A partial collection that says it is partial beats no
collection. `HOME` and `SUDO_USER` are passed through on purpose: .NET resolves the Desktop via the
*effective* user, and an elevated run once wrote a finished Lab scan into `/var/root/Desktop`, which
the operator's own account can't list. `Models/OperatorPaths` reads those variables back.

Root also changes which app opens the report. `ResultHandoffViewModel.OpenAsOperator` records that
an elevated shell-execute resolved the default browser from **root's** association database and
opened Safari "on a machine whose owner uses Brave". Now, when privileged with a `SUDO_USER`, it
runs `/usr/bin/sudo -u <user> open|xdg-open <path>`. That *drops* privilege, so there is no prompt.

### 2.8 GTK as root (commit `dd95a8a`)

On Linux, Avalonia's native file dialogs go through GTK. Run as root, GTK couldn't find the
operator's icon theme, so **every icon was a missing-icon placeholder** (measured on Ubuntu 26.04).
The worse problem: given the operator's `HOME`, GTK **can write `recently-used.xbel` and dconf
state** into a home directory on the machine under examination. The fix is one line in
`Program.cs`: on Linux, `builder.UseManagedSystemDialogs()`, Avalonia's own file dialog drawn with
Skia like the rest of the app. It is less "native", but it touches nothing. The file pickers
(`LicenseFilePicker`) start in `OperatorPaths.Desktop`, because the elevated process's own
"Desktop" is root's.

A related Linux decision (`182376d`): on a headless server with no X11/fontconfig, the GUI prints
which library is missing, points at the CLI, and exits with code 3. It does not bundle
`libX11`/`libfontconfig`, because those talk to the local X server and `/etc/fonts`, and bundled
copies "break on exactly the systems they were meant to rescue".

### 2.9 The Licensing tab (`86e59a2`)

The Licensing tab shows status (emerald when active, rose when expired, per `UI.md` §9), tier, days
remaining, the device fingerprint in monospace, a request generator and licence import. It never
*issues* licences; that is a vendor signing-station command. Two design points were pinned by
tests:

- The request card **reads the device once**, from the same `ReadMediumAsync` call that fills the
  status card. If those two could differ, the screen might show one medium while the emailed
  request bound to another. `Request_card_fields_come_from_the_same_device_read_as_the_status_card`
  pins it. The commit notes the author checked the test isn't vacuous: hard-coding the fingerprint
  makes it fail.
- `CanGenerateRequest` is `false` until a real fingerprint has been read, so no request can ever
  bind to a placeholder.

A permanent (not tooltip) warning card covers the biggest support risk: generate the request from
a laptop instead of the USB, and the licence binds to the laptop forever.

---

## 3. In the code

### 3.1 Navigation by DataTemplate — `src/ForenSight.Gui/Views/MainWindow.axaml:13-29`

```xml
<Window.DataTemplates>
  <DataTemplate DataType="vm:TemplateSelectorViewModel">
    <views:TemplateSelectorView />
  </DataTemplate>
  ...
  <DataTemplate DataType="vm:LiveScanViewModel">
    <views:LiveScanView />
  </DataTemplate>
```

`MainWindowViewModel` exposes the current step's view model. A `ContentControl` bound to it picks
the view from these templates. The view models never reference a view type.

### 3.2 Glass vs live — `src/ForenSight.Gui/Styles/Theme.axaml:176-201`

```xml
<Style Selector="Border.glassCard">
  <Setter Property="Background" Value="{StaticResource GlassBgBrush}" />
  ...
</Style>
<Style Selector="Border.glassBlurLayer">
  <Setter Property="Background" Value="{StaticResource GlassBgBrush}" />
  <Setter Property="Effect"><BlurEffect Radius="10" /></Setter>
</Style>
<!-- Live-updating surfaces (§3/§10): solid-ish fill, explicitly NO Effect. -->
<Style Selector="Border.liveSurface">
  <Setter Property="Background" Value="{StaticResource LiveSurfaceBrush}" />
  ...
</Style>
```

Three classes, three jobs: a translucent card, a separate blur layer behind it (because
`BlurEffect` blurs its own subtree), and a near-opaque live surface with no effect at all. The
hover glow at `Theme.axaml:206-229` is the single-layer, 0.18 s version described in section 2.2.

### 3.3 Start: worker thread plus two timers — `src/ForenSight.Gui/ViewModels/LiveScanViewModel.cs:354-367`

```csharp
_factPollTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(400) };
_factPollTimer.Tick += OnFactPollTick;
_factPollTimer.Start();

_odometerTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(OdometerIntervalMs) };
_odometerTimer.Tick += OnOdometerTick;
_odometerTimer.Start();

_ = RunAsync(modules, _session.Analyzers, target, output, labMode, ...);
```

`DispatcherTimer` fires on the thread that created it, here the UI thread, so `PumpUi` can touch
bound properties directly. `RunAsync` checks the licence gate first (fail-closed, line 382), then
runs `ScanRunner.RunAsync` inside `Task.Run` (line 420). Results come back via
`Dispatcher.UIThread.Post`, a handful of times per scan, never per event.

### 3.4 The hot path that must not touch the UI — `LiveScanViewModel.cs:814-828`

```csharp
private void OnProgressUpdated(ScanProgress snapshot)
{
    // Lock-free fast path for the ~100k no-op calls; the lock is reached only on a real transition.
    if (string.Equals(snapshot.Phase, _lastSeenPhase, StringComparison.Ordinal))
        return;

    lock (_phaseGate)
    {
        if (string.Equals(snapshot.Phase, _lastSeenPhase, StringComparison.Ordinal))
            return;
        _lastSeenPhase = snapshot.Phase;
    }

    _pendingPhases.Enqueue(snapshot.Phase);
}
```

This is double-checked deduplication. The unlocked read is a cheap filter for the ~100k events
where nothing changed. The re-check under the lock makes two threads racing on the same transition
enqueue it only once. The only output is a `ConcurrentQueue` entry. The doc comment above it
(802-813) records the beachball incident.

### 3.5 The single pump — `LiveScanViewModel.cs:654-682`

```csharp
private void PumpUi()
{
    if (_progress is { } progress)
    {
        var snapshot = progress.Snapshot;
        Phase = snapshot.Phase;
        ActivityDetail = snapshot.Activity;
        ItemsProcessed = snapshot.ItemsProcessed;
        Hits = snapshot.Hits;
        RefreshRunningModules(progress.RunningModules, progress.FinishedModules);
    }
    while (_pendingPhases.TryDequeue(out var phase))
        AppendLog($"[{DateTime.Now:HH:mm:ss}] {phase}");
    ...
    RefreshActivity();
}
```

This is the *only* place scan telemetry reaches bound properties. Everything is pulled.

### 3.6 Snapshots from the broadcaster — `src/ForenSight.Core/ProgressBroadcaster.cs:48-70`

```csharp
public ScanProgress Snapshot => _parent?.Snapshot ??
    new(_phase, _activity, Interlocked.Read(ref _itemsProcessed), Interlocked.Read(ref _hits));

public IReadOnlyDictionary<string, string> RunningModules =>
    new Dictionary<string, string>(_running, StringComparer.Ordinal);

public IReadOnlyCollection<string> FinishedModules => _finished.Keys.ToArray();

internal void EndModule(string moduleId)
{
    _finished[moduleId] = 0;
    _running.TryRemove(moduleId, out _);
}
```

`RunningModules` returns a **copy** of a `ConcurrentDictionary`, so the UI iterates a stable
snapshot while workers keep mutating the original. `ScanProgress` (line 14) is a
`readonly record struct` with no total and no percentage, so indeterminacy is enforced by the type.
Note the order in `EndModule`: the id is added to `_finished` *before* it is removed from
`_running`. A poller running between the two statements sees it in both, which is harmless.
Reverse the order and a poller could see it in neither, for that instant.

### 3.7 RefreshRunningModules — `LiveScanViewModel.cs:540-578`

```csharp
foreach (var id in finished)
    if (!running.ContainsKey(id) && ModuleChecklist.FirstOrDefault(m => m.Id == id) is { State: ModuleChecklistState.Pending } fast)
        fast.State = ModuleChecklistState.Complete;

foreach (var (id, activity) in running)
{
    var item = ModuleChecklist.FirstOrDefault(m => m.Id == id);
    if (item is null) continue;
    item.State = ModuleChecklistState.Running;
    item.Activity = activity;
    if (_previousRunning.Add(id))
        RunningNow.Add(item);
}

_previousRunning.RemoveWhere(id => { ... item.State = Complete; RunningNow.Remove(item); ... });
```

Three passes: the `1e74489` fast-module fix, newly running modules (`HashSet.Add` returns true only
the first time, so each module joins the strip once), and modules that left the set. `RunningNow`
and `ModuleChecklist` share the *same* `ModuleChecklistItem` objects, so a row's count, activity and
`IsSkipping` state appear consistently in both lists.

### 3.8 Per-module skip — `src/ForenSight.Core/ModuleSkipControl.cs:17-49`

```csharp
internal CancellationTokenSource Begin(string moduleId, CancellationToken scanToken)
{
    var cts = CancellationTokenSource.CreateLinkedTokenSource(scanToken);
    lock (_gate) _running[moduleId] = cts;
    return cts;
}
internal void End(string moduleId, CancellationTokenSource cts)
{
    lock (_gate)
        if (_running.TryGetValue(moduleId, out var current) && ReferenceEquals(current, cts))
            _running.Remove(moduleId);
    cts.Dispose();
}
public bool RequestSkip(string moduleId)
{
    lock (_gate)
    {
        if (!_running.TryGetValue(moduleId, out var cts)) return false;
        cts.Cancel();
        return true;
    }
}
```

- **Linked** token: cancelling the scan cancels every module. Skipping a module leaves the scan
  running.
- **Keyed by id**: a click lands on exactly the module the operator saw.
- `ReferenceEquals` in `End`: removes only *its own* registration, never a newer one for the same id.
- `RequestSkip` returns `false` for a stale click (the module already finished). The view model
  treats that as a silent no-op (`LiveScanViewModel.cs:883-896`).

In the view, the Skip button's `DataContext` is the row item, not the view model, so it can't bind
straight to `SkipModuleCommand`. `LiveScanView.axaml.cs:135-140` routes the click through
code-behind: `sender is Button { DataContext: ModuleChecklistItem item }` → `vm.SkipModuleCommand.Execute(item.Id)`.
The strip itself is `LiveScanView.axaml:31-68`. Its comment states the live-surface rule and "no
per-row spinner/progress bar".

### 3.9 Elevation — `src/ForenSight.Gui/SelfElevation.cs:101-117`

```csharp
var granted = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DISPLAY"))
              && File.Exists(XhostPath)
              && Run(XhostPath, new[] { "+SI:localuser:root" });
try
{
    return RunPkexec(exe, home, user);
}
finally
{
    if (granted) Run(XhostPath, new[] { "-SI:localuser:root" });
}
```

`Run` (140-152) waits for the child, so the `finally` revokes the X grant when the operator closes
the elevated ForenSight, not when it starts. `Run` uses `ProcessStartInfo.ArgumentList`, so no
shell ever parses a path. `Program.Main` calls `TryRelaunchElevated()` before any window exists and
exits if the elevated copy took over (`Program.cs:15-16`).

### 3.10 Managed dialogs — `src/ForenSight.Gui/Program.cs:84-88`

```csharp
if (OperatingSystem.IsLinux())
    builder = builder.UseManagedSystemDialogs();
```

One line, one platform, with a comment explaining both the cosmetic symptom and the forensic
hazard.

### 3.11 Headless boot — `tests/ForenSight.Tests/Functional/LicensePickerAndRefusalTests.cs:12-92`

```csharp
AppBuilder.Configure<ForenSight.Gui.App>()
    .UseSkia()
    .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
    .SetupWithoutStarting();
...
while (!Stop)
{
    Dispatcher.UIThread.RunJobs();
    Thread.Sleep(5);
}
```

`HeadlessAvaloniaBoot.Ensure()` sets Avalonia up **once per test process** (a second setup throws)
on a dedicated background thread, and then pumps the queue with `RunJobs()` on that thread. It uses
the real `App`, so `Theme.axaml` and the embedded fonts load. `UseHeadlessDrawing = false` keeps
Skia: the pure headless drawing backend "has no font manager, so laying out any TextBlock throws
'Could not create glyphTypeface'". `LoopExited`/`LoopFailure` let later tests fail with the real
cause rather than a timeout.

### 3.12 Driving the real pump — `tests/ForenSight.Tests/Functional/LiveScanRunningNowTests.cs:109-136`

```csharp
Assert.True(c.Ran.Wait(TimeSpan.FromSeconds(30)), "module C never ran");
var rowC = vm.ModuleChecklist.Single(m => m.Id == c.Id);
PumpUntil(vm, () => rowC.IsComplete, "a module that finished between ticks stayed Pending");
...
Avalonia.Threading.Dispatcher.UIThread.Post(vm.PumpForTest);
```

The test builds a real `ScanRunner` run with `MaxParallelModules = 2`, two `Blocking` collectors
that park inside `CollectAsync` until released, and one `Instant` collector. It asserts that both
blocking modules show in `RunningNow` at once, that a targeted skip touches only its own row, and
that the instant module reaches Complete while another is still running. `PumpForTest` exists
because `DispatcherTimer` does not fire under the headless dispatcher. It is `internal`, exposed
through `InternalsVisibleTo`, and nothing in the app calls it.

---

## 4. Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| Avalonia | Cross-platform .NET UI framework that draws with Skia | `src/ForenSight.Gui` |
| XAML / `.axaml` | XML markup describing the control tree | `Views/*.axaml`, `Styles/Theme.axaml` |
| Data binding | Declarative link from a control property to a view-model property | `{Binding StatusHeadline}` |
| MVVM | Split into Model / ViewModel / View so UI logic is testable | `ViewModels/*`, `Views/*` |
| `INotifyPropertyChanged` | Interface a VM uses to say "re-read this property" | `ObservableObject` base |
| `[ObservableProperty]` / `[RelayCommand]` | CommunityToolkit.Mvvm generators for properties and commands | `LiveScanViewModel`, `LicensingViewModel` |
| `DataTemplate` | "Show objects of type X with view Y" | `MainWindow.axaml:13-29` |
| UI thread / dispatcher | The one thread allowed to touch controls, and its work queue | `Dispatcher.UIThread.Post` |
| `DispatcherTimer` | Timer whose ticks run on the UI thread | 400 ms pump, 16 ms odometer |
| Push vs pull | Per-event updates vs timed snapshot reads | `OnProgressUpdated` vs `PumpUi` |
| Indeterminate progress | Indicator with no percentage or total | `ScanProgress` has no total; spinner ring |
| Linked cancellation token | Token cancelled when its parent is, or independently | `ModuleSkipControl.Begin` |
| Static chrome / live surface | Surfaces that never / constantly change during a scan | `glassCard` vs `liveSurface` |
| `BlurEffect` | Avalonia effect that blurs an element's own content | `glassBlurLayer` |
| UAC / `requireAdministrator` | Windows elevation prompt raised from the manifest | `app.manifest:11` |
| pkexec / polkit | Linux graphical elevation | `SelfElevation.RunPkexec` |
| XWayland / `xhost +SI:localuser:root` | X11 compatibility on Wayland; grant root access to the display | `SelfElevation.RelaunchLinux` |
| Managed system dialogs | Avalonia-drawn file dialogs instead of GTK's | `Program.cs:87-88` |
| Headless platform | Avalonia running with no screen, for tests | `HeadlessAvaloniaBoot` |
| Test seam | A hook that lets a test trigger what a timer normally would | `PumpForTest`, `TickOdometerForTest` |

---

## 5. What we could have done differently

**Pull from the start.** The push design was the natural first draft and cost a whole redesign.
Any time events come from a source whose rate you don't control, start with snapshot + timer, and
queue only rare events that must not be lost. WPF, WinUI and Qt apps hit the same wall.

**Model "finished" as an event, not a state.** The Pending bug came from inferring completion from
disappearance out of a sampled set. An append-only finished set (what was added) or monotonic
per-module sequence numbers make that inference unnecessary. Design pollable state so that
short-lived things leave a trace.

**Compiled bindings everywhere.** A runtime-parsed binding with a cast (`$parent[UserControl].((vm:…)DataContext).IsLabMode`)
compiled cleanly and crashed the app the first time the Malware-detection drawer opened
(`23060f1`). Avalonia can compile bindings at build time (`x:CompileBindings="True"`, or
`AvaloniaUseCompiledBindingsByDefault` in the csproj). Then binding path errors fail the build
instead of the field operator. The views already declare `x:DataType`, so turning this on project-wide
is mostly a flag.

**Native blur-behind or none.** The `glassBlurLayer` trick gives the look without the real effect.
Avalonia's `TransparencyLevelHint="AcrylicBlur"` + `ExperimentalAcrylicBorder` would give genuine
blur-behind on Windows/macOS, but support varies by platform and compositor, and there are known
issues (black backgrounds on some runtimes). For a field tool that runs on arbitrary hardware,
predictable beats pretty. The honest fix is to correct `UI.md` §6 rather than chase the effect.

**Elevation.** OUTRIDER and most Windows DFIR tools simply require admin via the manifest, as
ForenSight does on Windows. On macOS a signed `SMJobBless`/`SMAppService` helper is the supported
route and avoids `osascript`. It needs the signing pipeline described in
[Chapter 14](14-build-packaging-release.md). On Linux the alternative to pkexec + xhost is to *not*
run the GUI as root at all: an unprivileged GUI talking to a small elevated worker over a pipe.
That is cleaner (no GTK/X-as-root issues), but it adds an IPC surface, which the "no localhost API
surface" rule in [Chapter 2](02-architecture.md) discourages. The current relaunch is the pragmatic
middle.

**Screenshot-level GUI tests.** Headless tests prove bindings and state. They don't prove what the
operator *sees* on a real window manager. The VM probe scripts (below) fill that gap by hand. A
screenshot-diff harness on the VMs would make it repeatable.

---

## 6. Common mistakes & how we caught them

1. **The dispatcher flood.** One `Post` per progress event, ~100k per scan. The app beachballed, the
   counter kept counting after the scan ended, completion never showed. Caught by running a real
   scan. Fixed with the 400 ms pull design, and pinned end to end by `LiveScanStreamingTests`
   (`6117f3b`), which parks a collector inside `CollectAsync` and asserts the grid, counter, status
   line and log all moved *before* it returns.
2. **Fast modules stuck at Pending.** Found in code review of `9de5565`, fixed in `1e74489` with
   `FinishedModules`, and pinned by `LiveScanRunningNowTests`.
3. **`MainLoop()` on headless.** `Dispatcher.UIThread.MainLoop()` is unsupported on Avalonia's
   headless platform and threw `PlatformNotSupportedException` on **both** Windows and macOS (first
   recorded as Windows-only). The pump thread died, and **6 licence tests failed as collateral in
   about half of full-suite runs** while passing alone. Replaced with a `RunJobs()` loop; after the
   fix, "1143/1143 on three consecutive runs" (`e4490ac`).
4. **`DispatcherTimer` never ticks headless.** Discovered while writing the live-telemetry test.
   Fixed with the `PumpForTest`/`TickOdometerForTest` seams instead of quietly testing one layer
   below the screen.
5. **Flaky timeouts under load.** Licence tests waited 8 s for a scan start whose gate spawns a
   child process to read the device serial. In isolation that took milliseconds. In the full suite,
   competing with other process-spawning fixtures, "a varying 1-to-6 of these eight failed every
   full-suite run". Deadlines became 60 s *hang guards*, not performance assertions. The render
   tests (`ModuleSelectionViewRenderTests`) use the same 60 s ceiling. `FactStoreBatchInsertTests`
   is still listed as timing-flaky under full-suite load in the 2026-09-27 handoff.
6. **A runtime binding cast killed the app** on ticking Malware detection (`23060f1`). Caught by an
   operator click, then pinned by `Every_card_drawer_renders_without_throwing`, which opens every
   drawer in a real headless window. "Nothing short of laying the view out catches it."
7. **Typography silently dropped.** Every label became a `SelectableTextBlock` so operators can copy
   paths. A theme written as `TextBlock.caption` would have stopped matching all of them, with no
   error anywhere. `Selectable_labels_still_pick_up_the_themes_typography` asserts heading sizes
   above 14px.
8. **pkexec on Wayland fell back to unelevated** without saying so, and **nohup under osascript
   never started the app**. Both were found on real hosts from the elevation log, which is kept for
   exactly that reason.
9. **Report opened in root's browser; output written to `/var/root/Desktop`.** Both fixed by
   carrying `SUDO_USER`/`HOME` through and dropping privileges for the open.
10. **GTK as root** drew placeholder icons and could write into the examined machine's home. Found
    by eye on an Ubuntu VM, fixed with managed dialogs (`dd95a8a`).

**The VM GUI probes (`tools/vm-seed/gui-probe/`).** Headless tests can't see the real desktop, so
the team drives the shipped binary on the VMs:

- **Windows**: `schtasks /create /it /rl highest` runs the GUI elevated *in the console session*, so
  no UAC prompt blocks screenshots. `shot.ps1` captures, `ui.ps1` maximises, and `click.ps1 -Name
  <prefix>` finds a control by its UI Automation name and clicks it with real mouse events
  (`SetCursorPos` + `mouse_event`). The handoff warns that PowerShell over stdin "cannot run
  multi-line blocks or here-strings", so scripts are copied over and run with `-File`.
- **Linux**: `gui.sh` grants root the display (`xhost +SI:localuser:root`) and starts the binary
  with `sudo -n env DISPLAY=… XAUTHORITY=… FORENSIGHT_ELEVATION_ATTEMPTED=1 setsid …`. `shot.py`
  captures the ForenSight top-level window directly, because "Rootless XWayland paints nothing on
  the root window". `click.py` clicks at window-relative coordinates through XTest.
- `prof.ps1` and `gaps.py` time a run and find long gaps in `footprint.json`, which is how a
  60–90 s stall after "opened RAW volume handle" was hunted.

---

## 7. Self-check

1. What does the ViewModel in MVVM know about the View?
   <details><summary>Answer</summary>Nothing: it exposes properties and commands; the View binds to them. That is why ForenSight's VMs can be driven directly in tests.</details>
2. What does `[ObservableProperty] private string _phase;` generate?
   <details><summary>Answer</summary>A public <code>Phase</code> property whose setter raises PropertyChanged (plus partial <code>OnPhaseChanged</code> hooks). The class must be partial.</details>
3. Why can't a collector thread set `vm.ItemsProcessed` directly?
   <details><summary>Answer</summary>Bound properties drive controls, and controls may only be touched on the UI thread; Avalonia throws "Call from invalid thread".</details>
4. Why did per-event `Post` make "scan complete" appear late?
   <details><summary>Answer</summary>The dispatcher queue is FIFO; IsRunning=false was queued behind ~100k pending counter updates.</details>
5. What is the pump frequency and why is it fine for humans?
   <details><summary>Answer</summary>400 ms ≈ 2.5 Hz. Nobody reads a counter faster than a few updates a second; the 16 ms odometer smooths the display.</details>
6. What does polling lose that pushing doesn't, and how did ForenSight compensate?
   <details><summary>Answer</summary>Anything that starts and ends between two samples. Rare must-see events (phase transitions) go through a ConcurrentQueue; module completion is recorded in an append-only FinishedModules set.</details>
7. Why is `Skipped` decided only at the end of the run?
   <details><summary>Answer</summary>Live, a module gated by licence/OS or one that errored looks the same as one not started yet; only the final ModulesRun credit list can tell them apart.</details>
8. Why does `ModuleSkipControl.End` compare with `ReferenceEquals`?
   <details><summary>Answer</summary>So it only removes its own registration and never a newer token registered under the same id.</details>
9. Why must the Running-now strip not blur?
   <details><summary>Answer</summary>It updates every tick; blur is re-rendered every frame the content changes, which costs GPU time on a scanning machine. UI.md restricts blur to static chrome.</details>
10. What is wrong with `UI.md` §6's claim about `BlurEffect`?
    <details><summary>Answer</summary>BlurEffect blurs the element's own content, not what is behind it; it does not reproduce backdrop-filter. The code uses a separate blur layer behind the content.</details>
11. How does Windows elevation differ from macOS/Linux in ForenSight?
    <details><summary>Answer</summary>Windows uses app.manifest requireAdministrator so the OS raises UAC before launch; macOS (osascript) and Linux (pkexec) relaunch the binary elevated.</details>
12. Why was `xhost +SI:localuser:root` needed on Ubuntu, and how is it scoped?
    <details><summary>Answer</summary>Avalonia draws via XWayland, which admits only the session user; root's window couldn't open. The grant is in X server memory only and revoked in a finally once the elevated child exits.</details>
13. Give two reasons GTK-as-root was replaced.
    <details><summary>Answer</summary>Icons rendered as placeholders (root lacks the operator's icon theme), and GTK could write recently-used.xbel/dconf state into a home on the examined machine.</details>
14. Why can't the headless test boot call `Dispatcher.UIThread.MainLoop()`?
    <details><summary>Answer</summary>It is unsupported on the headless platform and throws, killing the pump; tests use a RunJobs() loop on the dispatcher's own thread instead.</details>
15. Why does `LiveScanViewModel` have an `internal PumpForTest()`?
    <details><summary>Answer</summary>DispatcherTimer does not fire under the headless dispatcher, so tests need to trigger the real pump directly to assert what the screen would show.</details>

---

## 8. Hands-on exercises

1. **Trace a counter.** Starting at `ProgressBroadcaster.ReportItems` (`ProgressBroadcaster.cs:107`), follow a count to the ring's centre text in `LiveScanView.axaml`. Name every
   thread boundary it crosses.
2. **Reproduce the Pending bug.** In a scratch branch, delete the first `foreach` in
   `RefreshRunningModules` and run `dotnet test --filter LiveScanRunningNowTests` (on bound media;
   it carries `RequiresBoundMedia`). Confirm it fails with "stayed Pending". Restore it.
3. **Measure a flood.** Write a tiny Avalonia app (not in the repo) whose worker posts 100,000
   `Dispatcher.UIThread.Post` calls updating a `TextBlock`. Time how long after the worker finishes
   the text settles. Then convert it to a 400 ms `DispatcherTimer` reading an `Interlocked` counter
   and compare.
4. **Break a style.** In a scratch copy of `Theme.axaml`, change `:is(TextBlock).sectionHeading` to
   `TextBlock.sectionHeading`. Run `ModuleSelectionViewRenderTests` and read the failure. Revert.
5. **Elevation on a Linux VM.** On an Ubuntu VM (never a real case machine), launch the GUI binary
   unelevated. Watch the pkexec prompt, then run `xhost` in another terminal while ForenSight is
   open and again after it closes. Confirm the `SI:localuser:root` grant appears and disappears.
6. **Probe the GUI on a Windows VM.** Use `tools/vm-seed/gui-probe/`: start the GUI with `schtasks
   /create /it /rl highest`, click through to the Modules screen with `click.ps1`, and screenshot
   every drawer. Compare with what `Every_card_drawer_renders_without_throwing` covers.

---

## 9. Further reading

- [Avalonia — Threading model](https://docs.avaloniaui.net/docs/app-development/threading) — the UI
  thread, `Post` vs `InvokeAsync`, and the invalid-thread exception.
- [Avalonia — Headless testing with xUnit](https://docs.avaloniaui.net/docs/testing/headless-xunit)
  and [Setting up the headless platform](https://docs.avaloniaui.net/docs/testing/setting-up-the-headless-platform)
  — the officially supported harness, compared with `HeadlessAvaloniaBoot`.
- [Microsoft Learn — MVVM source generators](https://learn.microsoft.com/en-us/dotnet/communitytoolkit/mvvm/generators/overview)
  — what `[ObservableProperty]` and `[RelayCommand]` generate.
- [Microsoft Learn — ObservableProperty](https://learn.microsoft.com/en-us/dotnet/communitytoolkit/mvvm/generators/observableproperty)
  — partial methods, `NotifyPropertyChangedFor`, naming rules.
- [Avalonia — Working with windows](https://docs.avaloniaui.net/docs/how-to/window-how-to) —
  transparency levels and acrylic, the real "blur-behind" route.
- [Avalonia — ManagedFileDialogExtensions](https://docs.avaloniaui.net/api/avalonia/dialogs/managedfiledialogextensions)
  — `UseManagedSystemDialogs`, the fix for GTK-as-root.
- [web.dev — backdrop-filter](https://web.dev/articles/backdrop-filter) — how blur-behind works and
  why it is expensive; the same reasoning applies to Avalonia's compositor.
- [Microsoft Learn — How User Account Control works](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works)
  — manifests, `requireAdministrator`, and elevation prompts.
- [polkit — pkexec(1)](https://www.freedesktop.org/software/polkit/docs/latest/pkexec.1.html) — why
  the environment is reset and what that means for GUI programs.
- [Martin Fowler — Presentation Model](https://martinfowler.com/eaaDev/PresentationModel.html) — the
  pattern MVVM descends from, with the testing argument made clearly.
