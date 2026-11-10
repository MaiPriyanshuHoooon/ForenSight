# Desktop GUI mockups (ForenSight Blue)

Flow: Case → Scope → Modules → Scan → Report, with Licence and Settings beside it. A sidebar stepper answers "where am I / what's left"; every step has one primary action in the same bottom-right place, and "Scan now with defaults" skips straight from Case to Scan.

| Screen | Key decision | Apple-design principle |
|---|---|---|
| Case (`setup.html`) | Only the case number is required; inline validation as you type; licence and host shown beside the form | Feedback (validate inline), Simplicity |
| Scope (`scope.html`) | Target picked as large options, not a dropdown | Direct, specific labels |
| Modules (`modules.html`) | Grouped by what it tells you; anything with a cost (network, secrets, RAM size) says so before it's turned on | Agency, Responsibility |
| Scan (`scan.html`) | Indeterminate progress, per-module states, live counters and a streaming footprint log on solid fills, no blur | Feedback (status), honest progress |
| Report (`done.html`) | Verdict first, then order of work, then the saved files with their hashes | Purpose, hierarchy |
| Licence (`licence.html`, `licence-error.html`) | Each launch check listed in plain words; a refusal says exactly what's wrong and what to do; limits stated, not softened | Safety, Responsibility |
| Settings (`settings.html`) | Workers as a 1:1 slider with "Match this computer"; the only network exception off and labelled | Direct manipulation, Agency |

Maker G built Case, Scope, Modules and Scan; the main session built Report, Licence and Settings on Maker G's components after its run ended at the usage limit.
