# Chapter 10 — Concurrency and correctness: making parallel work give the same answer

On 27 September 2026 `ScanRunner` stopped running collectors one at a time and started running up to
four at once. The scheduler loop was the easy part. The hard part was making sure the evidence did not
change: every fact stored exactly once, `facts.json` in the same order whoever finished first, a Cancel
that stops every running collector (and every child process they spawned) *before* the report says the
scan was cancelled, and a Skip button that stops exactly the module the operator clicked. The code review
found a blocking bug in the ordering rule. The security audit found that cancelling a scan could leave a
RAM acquirer running. The Windows CI runner found a race in one of the new concurrency tests on release
day. This chapter builds the theory from threads upward, then walks through each of those problems with
the real code.

---

## Learning goals

After this chapter you can:

- Explain the difference between threads, tasks and `async`/`await`, and why "async" does not mean
  "on another thread".
- Define a **race condition** and a **data race**, find both in real code, and fix them with locks,
  `Interlocked`, concurrent collections or immutability.
- Use `ConcurrentDictionary` + `Lazy<T>` (ExecutionAndPublication) to run expensive work **exactly
  once**, and explain why `GetOrAdd` alone does not guarantee that.
- Use C# **records** and `with` copies to give each concurrent worker its own context, and reason about
  which members are still shared by reference.
- Design **cancellation**: `CancellationTokenSource`, linked tokens, exception filters, draining running
  work before reporting, and per-unit Skip.
- Kill a **child process tree** on any cancellation, and explain why forgetting to is a
  forensic-integrity bug.
- Make parallel output **deterministic**, and spot the prefix-matching bug the review caught.
- Write concurrency tests that don't flake: `TaskCompletionSource` barriers, bounded waits, test seams.
  Diagnose the two real flaky tests in this repo.
- Keep a GUI responsive and thread-safe while background threads produce ~100k events.

## Prerequisites

- [Chapter 2 — Architecture](02-architecture.md): `ScanRunner`, `CollectionContext`, the fact store.
- [Chapter 9 — Performance engineering](09-performance-engineering.md): *why* the scheduler exists, its
  resource classes and the measured results.
- [Chapter 8 — The desktop GUI](08-desktop-gui-avalonia.md) for the Avalonia side of §4.9.

---

## 1. Theory, basic to advanced

### 1.1 Threads

A **thread** is an independent path of execution with its own stack, scheduled onto CPU cores by the
operating system. Threads in one process **share memory**: the heap, static fields and every object
reachable from both. That sharing is the source of every problem in this chapter. The OS may pause a
thread at any instruction and run another, so from the program's point of view **two threads' steps
interleave in an order you do not control.**

Creating an OS thread is expensive (a stack of about a megabyte, plus kernel bookkeeping). .NET keeps a
**thread pool**, a set of reusable worker threads that run short work items.

### 1.2 Tasks

A **`Task`** is a promise of a result that will exist later. `Task.Run(() => Work())` queues `Work` to
the thread pool and returns a `Task` that completes when it finishes. A task is not a thread. Many tasks
share a few pool threads, and a task that is *waiting* (for disk, a child process or a timer) usually
occupies **no thread at all**.

### 1.3 `async` / `await`

`await someTask` means *"if this isn't finished, return to my caller now, and resume the rest of this
method when it is."* The compiler rewrites the method into a **state machine**: the locals become fields,
and the code after each `await` becomes a continuation. Three consequences matter here:

- **`async` does not create a thread.** Stephen Cleary's essay title says it: *There Is No Thread.* A
  method that awaits I/O uses no thread while it waits.
- **A continuation may run on a different thread** than the code before the `await`, unless a
  `SynchronizationContext` (such as a UI dispatcher) routes it back.
- **Synchronous work inside an `async` method still blocks.** If a collector's `CollectAsync` parses for
  40 s before its first `await`, whoever called it is stuck for 40 s. That's why ForenSight's scheduler
  wraps each collector in `Task.Run` (§4.3).

### 1.4 Race conditions and data races

These are two different things. Keep them apart.

- A **data race** is two threads accessing the same memory location concurrently, at least one writing,
  with no synchronisation. The outcome is undefined at the memory level: torn values, lost updates,
  stale reads.
- A **race condition** is a *logic* bug where correctness depends on timing, even if every individual
  access is synchronised. "Check, then act" is the classic example:

```
Thread A: if (!set.Contains(x))      Thread B: if (!set.Contains(x))
Thread A:     store(x)               Thread B:     store(x)      → x stored twice
```

Each `Contains` might be perfectly thread-safe. The *pair* is not atomic. The fix is to make the check
and the act one indivisible step: hold a lock across both, or use a single atomic operation such as
`HashSet.Add` returning `false` for "already there", under a lock.

The classic lost update is `count++`, which is really *read, add one, write*. Two threads can both read
5 and both write 6.

### 1.5 Locks

`lock (gate) { … }` (a `Monitor`) lets only one thread at a time into any block locked on the same
object. It gives you two guarantees:

1. **Mutual exclusion**: critical sections don't interleave.
2. **Visibility**: writes made inside the lock by one thread are seen by the next thread that takes it.

Rules of thumb:

- Lock on a **private** object, never on `this` or a type.
- **Keep critical sections short.** Never `await` inside a `lock` (the compiler forbids it), and avoid
  slow I/O while holding one.
- **Take locks in a fixed order** if you ever need two, or you invite deadlock.
- **Holding a lock for a long batch starves readers.** ForenSight's fact store commits in 2,000-row
  chunks for exactly this reason (§4.10).

### 1.6 Atomic operations and the memory model

For a single counter, a lock is overkill. `Interlocked.Increment(ref n)`, `Interlocked.Add` and
`Interlocked.CompareExchange` are **atomic** read-modify-write instructions.

The **memory model** is the set of rules about what one thread may observe of another's writes. Compilers
and CPUs reorder memory operations for speed. On ARM64, which is what all ForenSight's VMs and the
operator's Mac run, the hardware reorders more aggressively than on x86. The .NET memory model (now
written down in `dotnet/runtime`'s `Memory-model.md`) guarantees, among other things, that:

- reads and writes of aligned values up to pointer size (including object references) are **atomic**:
  no torn references;
- `volatile` reads/writes and `Volatile.Read`/`Volatile.Write` have **acquire/release** semantics;
- `lock` and `Interlocked` operations are **full fences**.

Practical translation: a plain `bool` or `string` field written by one thread and read by another won't
tear, but the reader may see a **stale** value for an unspecified time. When staleness is harmless, that
is fine (§4.9 shows two examples). When it isn't, use `volatile`, `Volatile.Read`, `Interlocked` or a lock.

A useful advanced pattern is the **CAS loop** (compare-and-swap), for operations `Interlocked` doesn't
provide directly, such as "atomic max":

```csharp
int seen;
while ((seen = Volatile.Read(ref target)) < value &&
       Interlocked.CompareExchange(ref target, value, seen) != seen) { }
```

This reads the current value. If ours is larger, it tries to swap, and it retries if another thread
changed the value in between. ForenSight's concurrency tests use exactly this to track peak parallelism
(`tests/ForenSight.Tests/Functional/ScanRunnerConcurrencyTests.cs:58-62`).

### 1.7 Concurrent collections

`System.Collections.Concurrent` provides thread-safe collections:

- **`ConcurrentQueue<T>`**: lock-free FIFO. Many producers enqueue and a consumer drains. ForenSight's
  footprint log and the GUI's pending-phase queue use it.
- **`ConcurrentDictionary<TKey, TValue>`**: thread-safe map. Important subtlety: **`GetOrAdd(key,
  factory)` may call `factory` more than once** under contention. Only one result is stored, but the
  factory's *side effects* can happen twice. Microsoft's docs say so explicitly.

Enumerating a concurrent collection gives a **moment-in-time-ish** view that won't throw, but it is not
a consistent snapshot across all keys. If you need a snapshot, copy it (`new Dictionary<…>(concurrent)`
or `.ToArray()`).

### 1.8 `Lazy<T>` and "exactly once"

`Lazy<T>` runs its factory on the first `.Value` access. Its thread-safety mode matters:

| Mode | Behaviour |
|---|---|
| `ExecutionAndPublication` (default) | A lock ensures **only one thread runs the factory**. The others block and get the same value. Exceptions are cached. |
| `PublicationOnly` | Several threads may run the factory. The first to finish wins. Exceptions are not cached. |
| `None` | Not thread-safe. |

Combine it with `ConcurrentDictionary` and you get the standard **"compute once per key"** idiom:

```csharp
dict.GetOrAdd(key, _ => new Lazy<T>(() => Expensive())).Value
```

`GetOrAdd` may build two cheap `Lazy` wrappers, but only the stored one's `.Value` is ever called, and
`ExecutionAndPublication` makes that single factory run once even when many threads ask at the same
moment. Microsoft's docs also warn that `ExecutionAndPublication` can deadlock if the factory takes locks
that the waiters hold. Keep factories self-contained.

### 1.9 Immutability, records and `with`

The simplest thread-safe object is one nobody can change. If an object is immutable, any number of
threads can read it with no locks.

A C# **`record`** gives you value-based equality and, with `init`-only properties, a convenient
immutable shape. `var b = a with { X = 1 };` makes a **shallow copy** of `a` with `X` replaced. The word
*shallow* is the whole point:

```
a ──► { Target="C:",  Progress=P0, ScanMemo=M, PublishFacts=F0 }
b ──► { Target="C:",  Progress=P1, ScanMemo=M, PublishFacts=F1 }
                                        ▲ same object — shared by reference
```

Fields you replace are private to the copy. Fields you don't replace **point at the same objects**.
That is sometimes exactly what you want (a shared cache) and sometimes a hidden shared-state bug.

### 1.10 Cancellation in .NET

.NET cancellation is **cooperative**. Nothing is forcibly aborted.

- A **`CancellationTokenSource` (CTS)** is the thing you cancel. Its **`CancellationToken`** is what you
  hand to work.
- Work checks `token.IsCancellationRequested`, calls `token.ThrowIfCancellationRequested()`, or passes the
  token to APIs (`Task.Delay`, `WaitForExitAsync`, `ReadAsync`) that throw `OperationCanceledException`.
- **`CreateLinkedTokenSource(parent)`** makes a child CTS that is cancelled when the parent is *or* when
  the child itself is cancelled. That is the tool for "cancel this one module, *or* everything".
- `cts.CancelAfter(timeout)` turns a timeout into a cancellation.
- **Who creates a CTS disposes it.** Never dispose a token source you were handed.

C# **exception filters** (`catch (OperationCanceledException) when (condition)`) let you tell *which*
cancellation happened without catching and rethrowing. That distinction is central to §4.6.

### 1.11 Structured concurrency: never leave work running behind you

If you start several tasks and the first one fails, `await Task.WhenAll(tasks)` throws the first
exception, but **the others are still running**. If your method now returns (or writes "scan cancelled"
to an evidence log), those siblings are still touching the target disk. **Structured concurrency** is the
discipline that a scope does not exit until every task it started has finished. .NET does not enforce it,
so you write it: catch, `await Task.WhenAll(running)` (ignoring their outcomes), then rethrow.

### 1.12 Processes are not tasks

Cancelling a token that a task passed to `Process.WaitForExitAsync` stops the **wait**. It does not stop
the **process**. A spawned child (`vmmap`, AVML, a RAM acquirer) keeps running after its parent stopped
caring. `Process.Kill(entireProcessTree: true)` (.NET Core 3.0+) kills the child and its descendants.
Microsoft's docs note that `Kill` is asynchronous, and that after a tree kill, `WaitForExit`/`HasExited`
report completion when the *given* process exits, even if descendants have not yet. So: kill, then
wait (bounded), then proceed.

### 1.13 Determinism

Parallel code finishes in a different order every run. A forensic output must not. Two techniques:

1. **Slot by index**: allocate `results = new T[n]`, and worker `i` writes `results[i]`. Order is fixed by
   construction.
2. **Stable re-sort** at the end by a key that doesn't depend on timing (registry order). A **stable**
   sort keeps the relative order of equal keys, so each module's facts stay in their original sequence.

### 1.14 Testing concurrent code

`Thread.Sleep(100)` and "it usually finishes in time" make **flaky** tests: ones that pass or fail
depending on machine load. Martin Fowler calls non-deterministic tests "a virulent infection" that teaches
a team to ignore red builds. The fixes:

- **Barriers instead of sleeps.** A `TaskCompletionSource` (TCS) is a task *you* complete. Module A awaits
  B's TCS and B awaits A's, so both are *provably* running at the same time.
- **Bounded waits.** Every `await tcs.Task.WaitAsync(Bound)` has a timeout, so a regression fails in 15 s
  instead of hanging CI for hours.
- `TaskCreationOptions.RunContinuationsAsynchronously` on a TCS, so completing it doesn't run the waiter's
  continuation inline on the completer's thread. Inline continuations are a classic source of surprise
  reentrancy and deadlock.
- **Wait for the thing you assert on**, not for something that usually happens just before it (§4.12).
- **Test seams**: a small hook in production code that fires at an exact moment, so the test doesn't have
  to guess when that moment is (§4.11).

---

## 2. In ForenSight: the practical story

### 2.1 What was shared when collection was sequential

`docs/PLAN-PARALLEL-SCAN.md` §1 is an audit of the old sequential runner that lists every piece of shared
state. The findings that became work items:

| # | Fact (sequential runner) | Why concurrency breaks it |
|---|---|---|
| 2 | **One** `CollectionContext` shared by every module | Per-module fields (progress, publish callback) would be overwritten |
| 3 | `publishedThisModule` and its lock were **scan-wide**, cleared in `finally` after each module | Module A's `Clear()` wipes B's dedupe state; B's returned list is then stored twice |
| 5 | `ModuleSkipControl` held **one** `_current` CTS | "Skip" would cancel whichever module registered last |
| 6 | `ProgressBroadcaster` had one `_phase`/`_activity` (last writer wins) | Modules overwrite each other's status |
| 7 | GUI derived Running/Complete by **parsing the phase text** | Assumes one running module |
| 10 | `EphemeralFactStore.All()` returns insertion order | Concurrency would **interleave** modules in `facts.json` |
| 12 | `ScanMemo` is `ConcurrentDictionary<string, Lazy<object>>` | Already safe: concurrent first callers block on one build |
| 18 | Mutable statics (`_accounts ??=`, `[ThreadStatic]`, locked caches) | Audited and **benign**, and the plan says so explicitly |
| 22 | This run's `--output` folder recognised as "ours" only at the end | A parallel walker could hash a growing RAM image inside `--output` |

The plan's approach is the right one for any concurrency retrofit: **list every piece of state that
more than one unit of work can reach, and decide for each one whether to make it per-unit, make it
thread-safe, or prove it harmless.**

### 2.2 The build, review and audit loop

`ffdbe07` built the scheduler (per-module contexts, id-keyed skip, progress children, re-sorted output).
Then:

- **Code review** found a blocking determinism bug: `OrderByModule` ranked `x.lab` with `x` through a
  prefix rule, so `windows.artifacts.lab` facts and `windows.artifacts` facts came out in completion order
  (§4.5).
- **Code review / security audit** (`1e74489`): no module may start after a scan-wide cancel; any exception
  must drain running collectors before it propagates; walks must prune `--output` and the tool's own
  scratch dirs; fast modules must reach "Complete" in the GUI; activity from an ended module must be
  ignored.
- **Audit finding** (`48b9878`): `ProcessRunner` killed its child only on its own timeout, never on a
  caller's cancel, so Cancel/Skip could orphan AVML, the Windows acquirer or `vmmap` (§4.7).
- **Operator decision** (`fcc09ac`): physical RAM is captured first and alone **at every cap, including
  cap 1**, because the HDD auto-fallback lands on cap 1 and order of volatility cannot depend on it.
- **Real-host gate:** identical per-sub-artifact fact counts at cap 1 and cap 4 on all three hosts, except
  inherently live rows (see [Chapter 9](09-performance-engineering.md) §2.3).
- **Release day** (`3a08807`): the win-x64 CI runner failed
  `Module_finishing_last_is_still_listed_and_written_first`. It was a race in the *test*, not the product
  (§4.12).

---

## 3. In the code

### 3.1 `CollectionContext` became a `sealed record`, and each module gets a copy

```csharp
public sealed record CollectionContext
{
    public required string TargetPath { get; init; }
    public required string OutputDirectory { get; init; }
    public bool LabMode { get; init; }
    public required ProgressBroadcaster Progress { get; init; }
    ...
    public Action<IReadOnlyList<Fact>> PublishFacts { get; init; } = static _ => { };
    ...
    public System.Collections.Concurrent.ConcurrentDictionary<string, bool> DisclosedSidecarBinaries { get; } = new();
    public System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<object>> ScanMemo { get; } = new();
```

(`src/ForenSight.Core/CollectionContext.cs:8-22, 62, 275, 283`.) In `CollectOneAsync`:

```csharp
var publishedThisModule = new HashSet<Fact>(ReferenceEqualityComparer.Instance);
var publishGate = new object();
var context = baseContext with
{
    PublishFacts = batch =>
    {
        lock (publishGate)
        {
            var fresh = batch.Where(publishedThisModule.Add).ToList();
            if (fresh.Count > 0)
                factStore.AddRange(fresh);
        }
    },
    Progress = progress.ForModule(module.Id, module.DisplayName),
};
```

(`src/ForenSight.Core/ScanRunner.cs:766-782`.)

What is per-module and what is shared:

| Member | After `with` | Why |
|---|---|---|
| `PublishFacts` | **per module** (new closure) | Its dedupe set and lock must not be touched by siblings |
| `Progress` | **per module** (child broadcaster) | Its activity line is keyed by module id |
| `ScanMemo` | **shared** (same object) | The whole point: one `$MFT` index per scan |
| `DisclosedSidecarBinaries` | **shared** | One disclosure per scan, not per module |
| `Footprint` | **shared** | One chronological log; `FootprintLog` is a `ConcurrentQueue` |
| strings, bools | copied values | Immutable, so sharing wouldn't matter anyway |

`ScanMemo` and `DisclosedSidecarBinaries` are get-only properties initialised with `= new()`. How does
a `with` copy share them? A `with` expression calls the record's compiler-generated **copy
constructor**, which copies every *field*, including the backing fields of those get-only
auto-properties. The copy points at the same dictionaries. This is exactly the "shared by reference"
case from §1.9, done on purpose. It is still the kind of thing you should verify rather than assume,
and the plan's test 11 (`Scan_memo_factory_runs_once_when_two_modules_race_for_it`) does.

### 3.2 The publish dedupe: from a scan-wide set to a per-module one

**The problem.** Collectors can publish facts *live* (so the GUI's facts grid fills during the scan)
**and** return their full list at the end. To avoid storing a fact twice, the runner remembers what was
published, by **reference identity**, never value equality: two genuinely distinct facts can have equal
fields, and deduplicating those would delete evidence.

Before the parallel scheduler, that set was one per scan and cleared after each module:

```csharp
// (pre-ffdbe07) ScanRunner.cs
var publishedThisModule = new HashSet<Fact>(ReferenceEqualityComparer.Instance);   // :266, scan-wide
var publishGate = new object();
...
finally
{
    ...
    lock (publishGate)
        publishedThisModule.Clear();                                             // :475-476
}
```

(`git show ffdbe07^:src/ForenSight.Core/ScanRunner.cs`, lines 266-267, 474-476.) Sequentially that is
correct: exactly one module uses the set at a time. Run two modules at once and trace it:

```
A publishes a1..a100      → set = {a1..a100}
B publishes b1..b50       → set = {a1..a100, b1..b50}
A finishes → Clear()      → set = {}
B returns b1..b200        → "unpublished" = b1..b200  (b1..b50 not in set any more)
                          → b1..b50 STORED TWICE
```

Every line is individually locked. The bug is a **race condition in the protocol**, not a data race. The
fix is to make the state per-module (a local in `CollectOneAsync`), so no sibling can reach it. The
regression test reproduces the attack directly: two modules each publish 10,000 facts from `Parallel.For`
*and* return the same instances, and exactly 20,000 must be stored.

```csharp
Parallel.For(0, facts.Length / 100, chunk => context.PublishFacts(facts.AsSpan(chunk * 100, 100).ToArray()));
return facts; // the same instances again: must not be stored twice
```

(`tests/ForenSight.Tests/Functional/ScanRunnerConcurrencyTests.cs:239-256`.) The plan notes this test
**fails on the old shared set**. A concurrency fix should come with a test that fails without it.

Note too that `batch.Where(publishedThisModule.Add)` uses `HashSet.Add`'s return value as the atomic
"check and act" under the lock (§1.4).

### 3.3 The dispatcher: one thread decides, many tasks work

```csharp
void Start(int index)
{
    // A scan-wide cancel never starts another module; the catch below drains the running ones.
    cancellationToken.ThrowIfCancellationRequested();
    var module = modules[index];
    ...
    // Task.Run: some collectors do their work synchronously inside CollectAsync and must not block dispatch.
    running[Task.Run(() => CollectOneAsync(module, context, factStore, progress, footprint, skipControl, cancellationToken))] = index;
    SetPhase();
}

async Task AwaitOneAsync()
{
    var done = await Task.WhenAny(running.Keys);
    var index = running[done];
    running.Remove(done);
    slots[index] = await done; // only a scan-wide cancel escapes CollectOneAsync
    ...
}
```

(`src/ForenSight.Core/ScanRunner.cs:678-706`.)

- `running` is a plain `Dictionary`, and it **needs no lock**: only the dispatcher's own async flow reads
  or writes it. Confining state to one logical thread is often the simplest synchronisation there is.
- `Task.Run` protects the dispatcher from collectors that are synchronous inside `CollectAsync`
  (§1.3). Without it, the first such collector would run on the dispatcher's thread and nothing else
  would start until it finished.
- `Task.WhenAny` returns the first finished task. **`await done`** then observes its result or exception.
  `WhenAny` itself never throws.
- `slots[index]` is the slot-by-index determinism trick (§1.13) for the `ModulesRun` list.
- The licence is re-verified per module **on this dispatcher thread, never inside a collector's task**
  (`:659-673`). A security check should not run concurrently with the code it gates.

### 3.4 Exception isolation: one module's failure is one module's problem

`CollectOneAsync` has three `catch` arms, and their **order and filters** are the design:

```csharp
catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
{
    throw;
}
catch (OperationCanceledException) when (moduleCts is not null && moduleCts.IsCancellationRequested)
{
    // The operator's Skip click ... credited with an IncompleteReason, facts kept
    ...
}
catch (Exception ex)
{
    // Facts it published live are already in the store, so the module MUST still be credited ...
    ...
    return published > 0 ? new(module.Id, module.DisplayName, $"Collection stopped early — ...") : null;
}
finally
{
    if (moduleCts is not null)
        skipControl!.End(module.Id, moduleCts);
    progress.EndModule(module.Id);
}
```

(`src/ForenSight.Core/ScanRunner.cs:832-888`.)

1. **Scan-wide cancel** is rethrown. It is the only exception allowed to escape a collector.
2. **Per-module skip**: the module's *linked* CTS was cancelled but the scan's wasn't. Contain it,
   disclose it, keep what was published, and credit the module as incomplete.
3. **Anything else**: the collector crashed. Disclose it, keep its partial evidence, and don't disturb
   siblings. "Partial evidence from a failed collector is still evidence."
4. `finally` always unregisters the skip token and removes the module from the running set, whichever arm
   ran.

Because the check is `cancellationToken.IsCancellationRequested` (the *scan's* token), a skip, which only
cancels the linked child, can never be mistaken for a scan-wide cancel. The first filter is false for a
skip, and the second catches it. Analyzers use the same shape (`ScanRunner.cs:414-424`).

Test 9, `A_throwing_module_does_not_disturb_a_sibling_publishing_at_the_same_time`, proves the isolation
under real concurrency.

### 3.5 Deterministic output, and the review's blocking bug

Facts land in the store in completion order. Before anything is written, they are re-sorted:

```csharp
internal static IReadOnlyList<Fact> OrderByModule(IReadOnlyList<Fact> facts, IReadOnlyList<string> moduleOrder)
{
    var rank = new Dictionary<string, int>(StringComparer.Ordinal);
    for (var i = 0; i < moduleOrder.Count; i++)
        rank.TryAdd(moduleOrder[i], i);
    return facts.OrderBy(f => rank.TryGetValue(f.ModuleId, out var r) ? r : moduleOrder.Count).ToList();
}
```

(`src/ForenSight.Core/ScanRunner.cs:636-642`, applied at `:393` and `:462`.) LINQ's `OrderBy` is a
**stable** sort, so each module's internal fact order survives.

The first version tried to be clever. A fact whose id was a *sub-id* of a module ("x.y.z" of "x.y")
ranked with that module:

```csharp
// (ffdbe07, removed in 1e74489)
if (id == moduleOrder[i] || id.StartsWith(moduleOrder[i] + ".", StringComparison.Ordinal))
```

`windows.artifacts.lab` *starts with* `windows.artifacts.`, so both modules got the same rank. With equal
keys, a stable sort keeps **input order**, and input order was completion order. So whenever the Lab
tier finished first, its facts came out first. **Completion order leaked back into `facts.json`**, which is
exactly what the re-sort exists to prevent. It also passed every test, because no test had a module and a
dotted sibling finishing out of order. The review flagged it as blocking. The fix is exact-match only, plus
a test that reproduces the trigger:

```csharp
var live = new Fake("t.x", body: async (self, _, _) =>
{
    await labDone.Task.WaitAsync(Bound);          // t.x finishes second...
    return new[] { One(self.Id) };
});
var lab = new Fake("t.x.lab", body: (self, _, _) =>
{
    labDone.TrySetResult();                       // ...t.x.lab first
    return Task.FromResult<IReadOnlyList<Fact>>(new[] { One(self.Id) });
});
...
Assert.Equal(new[] { "t.x", "t.x.lab" }, result.Facts.Select(f => f.ModuleId));
```

(`tests/ForenSight.Tests/Functional/ScanRunnerConcurrencyTests.cs:498-517`.) Two lessons: **string-prefix
matching on hierarchical ids is almost always wrong** (`x.lab` vs `x.labels`), and **a determinism
guarantee needs a test that forces the adversarial completion order**.

The footprint log is deliberately **not** reordered. Its interleaving is the chronological truth of what
the tool did to the host, and a timeline that has been "tidied" is no longer a record.

### 3.6 Cancellation: scan-wide, drained, then disclosed

The dispatcher's outer `catch`:

```csharp
catch
{
    // Every sibling stops touching the target before the exception leaves, so the termination
    // disclosure is the last thing that happens; their own outcomes are irrelevant now.
    try { await Task.WhenAll(running.Keys); }
    catch { /* the run is already ending with the first exception */ }
    throw;
}
```

(`src/ForenSight.Core/ScanRunner.cs:742-749`.) This is structured concurrency (§1.11) written by hand.
Why it matters *forensically*: the report writes a "SCAN CANCELLED BEFORE COMPLETION" disclosure with the
state of the output folder. If a sibling collector were still reading the target after that line, the
evidence log would be false. The test checks this ordering with a deliberately slow unwind:

```csharp
Body blocking = async (self, context, token) =>
{
    if (Interlocked.Increment(ref started) == 3)
        allStarted.TrySetResult();
    try { await Task.Delay(Bound, token); }
    finally
    {
        await Task.Delay(100, CancellationToken.None); // a slow unwind must still be waited for
        context.Footprint.Record(FootprintKind.Other, self.Id, $"{self.Id} stopped");
        Interlocked.Increment(ref stoppedCount);
    }
    return Array.Empty<Fact>();
};
...
Assert.All(new[] { "t.c1", "t.c2", "t.c3" }, id => Assert.True(details.IndexOf($"{id} stopped") < termination));
```

(`ScanRunnerConcurrencyTests.cs:298-330`.) Note `CancellationToken.None` in the `finally`: cleanup must
not itself be cancelled by the token that triggered it.

Two review fixes (`1e74489`) tightened this further:

- `Start` calls `cancellationToken.ThrowIfCancellationRequested()`, so **no module starts after a
  scan-wide cancel**. A non-cooperative collector that returns normally after the cancel would otherwise
  let the loop start the next one. Test: `A_scan_cancelled_between_modules_never_starts_the_next_one`
  (`ScanRunnerConcurrencyTests.cs:519-538`).
- The earlier version drained only when the finished task was faulted or cancelled. Wrapping the whole
  dispatch in `try/catch` drains on **any** exception from any point, including one thrown by `Start`.

### 3.7 Per-module Skip: id-keyed linked tokens

```csharp
public sealed class ModuleSkipControl
{
    private readonly object _gate = new();
    private readonly Dictionary<string, CancellationTokenSource> _running = new(StringComparer.Ordinal);

    internal CancellationTokenSource Begin(string moduleId, CancellationToken scanToken)
    {
        var cts = CancellationTokenSource.CreateLinkedTokenSource(scanToken);
        lock (_gate)
            _running[moduleId] = cts;
        return cts;
    }

    internal void End(string moduleId, CancellationTokenSource cts)
    {
        lock (_gate)
        {
            if (_running.TryGetValue(moduleId, out var current) && ReferenceEquals(current, cts))
                _running.Remove(moduleId);
        }
        cts.Dispose();
    }

    public bool RequestSkip(string moduleId)
    {
        lock (_gate)
        {
            if (!_running.TryGetValue(moduleId, out var cts))
                return false;
            cts.Cancel();
            return true;
        }
    }
}
```

(`src/ForenSight.Core/ModuleSkipControl.cs:11-50`.)

- **Linked token**: the module's token fires on *either* Skip *or* scan-wide Cancel, so collectors watch
  a single token.
- **Keyed by id**: the old single `_current` field meant "skip whatever is running", which is ambiguous
  once four things are running. The zero-argument `RequestSkip()` was **removed**, not kept for
  compatibility, so no caller can use the ambiguous form by accident.
- **`ReferenceEquals(current, cts)` in `End`**: only remove the entry if it is still *this* run's CTS, so
  a late `End` can never unregister a newer entry.
- **A stale click is inert**: if the module already finished, `RequestSkip` returns `false` and the GUI
  ignores it. A click can never "fall through" to the next module.
- **`Cancel()` inside the lock**: `Cancel` runs registered callbacks synchronously. That is safe here
  because nothing registered on these tokens takes `_gate`. If a callback ever did, this would deadlock,
  so keep it in mind (§5).

### 3.8 Killing child process trees on any cancellation (the audit finding)

`ProcessRunner` spawns every external tool (`system_profiler`, `vmmap`, AVML, the Windows acquirer,
tesseract) with argument arrays (see [Chapter 11](11-forensic-integrity-and-security.md)). Before
`48b9878` its kill path was:

```csharp
catch (OperationCanceledException) when (!ct.IsCancellationRequested)
{
    // Either the timeout fired or a read hit the capture cap ... we forcibly kill the child tree
```

Read the filter: *"catch this only if the **caller** did not cancel."* It was written to separate "our
own timeout fired" from "the caller cancelled". The consequence was that when the operator pressed
Cancel or Skip, the filter was false, the `catch` was skipped, the exception propagated, and **the child
was never killed**. A cancelled RAM acquisition could leave an elevated acquirer running on the suspect's
machine, still writing gigabytes, after the report claimed the scan had stopped. The audit rated this a
forensic-integrity bug, not a leaked handle.

After the fix:

```csharp
catch (OperationCanceledException)
{
    var reason = ct.IsCancellationRequested
        ? "operator cancel/skip"
        : capExceeded
            ? $"stdout/stderr exceeded the {MaxCaptureChars / (1024 * 1024)} MB capture cap"
            : $"timed out after {timeout}";
    footprint.Record(
        FootprintKind.CliChild,
        moduleId,
        $"{subArtifact}: forcibly killed pid {proc.Id} (entire process tree) — {reason}.");
    TryKill(proc);
    await TryWaitForExitAsync(proc);
    await ObserveAsync(stdOutTask);
    await ObserveAsync(stdErrTask);

    if (ct.IsCancellationRequested)
        throw new OperationCanceledException(ct);
    ...
```

(`src/ForenSight.Modules/common/ProcessRunner.cs:91-119`.)

- **Every** cancellation kills the tree. The reason is decided *inside* the handler, not by a filter.
- The footprint line is written **before** the kill, because the kill is itself an action on the host.
- `TryKill` → `proc.Kill(entireProcessTree: true)` (`:147-151`), best-effort.
- `TryWaitForExitAsync` waits up to 5 s with its **own** CTS (`:155-163`). A caller that deletes a
  partial RAM image or stops a driver service right afterwards (`MemoryAcquirerRunner`'s `finally`) must
  not race a still-exiting child.
- `ObserveAsync` awaits the stdout/stderr reader tasks so their faults are observed, not left as
  unobserved task exceptions.
- It rethrows `OperationCanceledException(ct)` for a caller cancel, so `ScanRunner`'s filters in §3.4 see
  the right kind of cancellation.

The deeper lesson: **an exception filter is a decision about what *not* to handle.** When the catch body
is cleanup that must always happen, a filter that skips it for some cancellations is a bug.

### 3.9 Progress: per-module children, pulled not pushed

```csharp
public ScanProgress Snapshot => _parent?.Snapshot ??
    new(_phase, _activity, Interlocked.Read(ref _itemsProcessed), Interlocked.Read(ref _hits));

public IReadOnlyDictionary<string, string> RunningModules =>
    new Dictionary<string, string>(_running, StringComparer.Ordinal);

internal ProgressBroadcaster ForModule(string moduleId, string displayName)
{
    _running[moduleId] = "";
    return new ProgressBroadcaster(this, moduleId, displayName);
}

internal void EndModule(string moduleId)
{
    _finished[moduleId] = 0;
    _running.TryRemove(moduleId, out _);
}
```

(`src/ForenSight.Core/ProgressBroadcaster.cs:48-70`.)

- Counters use `Interlocked.Add`/`Interlocked.Read` (`:114`, `:126`). `Interlocked.Read` matters for a
  `long` on 32-bit platforms, where a 64-bit read can tear.
- `_phase` and `_activity` are `volatile string` (`:29-30`): a reference write is atomic, and `volatile`
  makes the newest one visible promptly.
- `RunningModules` returns a **copy** (§1.7), so the GUI iterates a stable snapshot.
- `_finished` exists because of a review finding: a fast module could start and end **between two GUI
  ticks** and never be seen running, so it stayed "Pending" forever.
- `SetModuleActivity` ignores activity from a module no longer in `_running` (`:130-139`): *"A straggling
  worker thread of a module that already ended must not resurrect it."* A `Parallel.For` worker can
  still be finishing its last iteration after the module's `finally` ran.

### 3.10 `Lazy` inside `ConcurrentDictionary`: exactly one `$MFT` index

```csharp
var builtHere = false;
var memo = context.ScanMemo.GetOrAdd(ScanMemoIndexKeyPrefix + _volumePath,
    _ => new Lazy<object>(() => { builtHere = true; return BuildIndexes(moduleId, context); }));
built = (MftIndexes)memo.Value;
if (!builtHere && built.Path is not null)
    context.Footprint.Record(FootprintKind.Other, moduleId,
        $"Raw-volume reader: reused this scan's $MFT index of '{_volumePath}' ...");
```

(`src/ForenSight.Modules/windows/WindowsRawVolumeReader.cs:1966-1974`.)

Two modules race here. Both may construct a `Lazy` (the dictionary factory can run twice), but only one
is stored, and both get that one back from `GetOrAdd`. Both call `.Value`. `ExecutionAndPublication`
makes one of them run `BuildIndexes` while the other blocks and then receives the same result. The
`builtHere` flag is a **local of each caller**, captured by that caller's lambda. Only the caller whose
lambda actually ran sees `true`, so exactly one module discloses "built" and the other discloses
"reused". The comment says why `memo.IsValueCreated` would not do: under the race it can read `false` for
both callers. `SidecarDigests` uses the same idiom with `Lazy<Task<string>>`
(`src/ForenSight.Core/SidecarDigests.cs:37-38`). The `Lazy` guarantees one *task* is started, and every
caller awaits it.

### 3.11 The fact store: one lock, chunked so readers never starve

```csharp
public void AddRange(IEnumerable<Fact> facts)
{
    ...
    while (more)
    {
        lock (_gate)
        {
            using var tx = _connection.BeginTransaction();
            using var cmd = CreateInsertCommand();
            cmd.Transaction = tx;
            cmd.Prepare();
            for (var i = 0; i < InsertBatchSize && more; i++, more = source.MoveNext())
            {
                Bind(cmd, source.Current);
                cmd.ExecuteNonQuery();
                CountLocked(source.Current);
            }
            tx.Commit();
        }
        AfterChunkCommitted?.Invoke();
    }
}
```

(`src/ForenSight.Core/EphemeralFactStore.cs:98-122`.) A single SQLite connection is not thread-safe, and
a `:memory:` database can't be opened from a second connection, so **every** statement goes through one
lock. The GUI polls `GroupCounts()` every ~400 ms while collectors insert. A 310k-row `$MFT` timeline under
one lock would freeze the live view for the whole insert, so the lock is released every 2,000 rows. That
is a deliberate trade between throughput (bigger transactions) and reader latency (shorter hold times).
`PLAN-PARALLEL-SCAN.md` §5 leaves a `ponytail:` note that JSON serialisation inside the lock is known
contention, to be moved out only if it shows up on the critical path.

### 3.12 Bounded parallelism with per-worker resources

Two places in the performance work (see [Chapter 9](09-performance-engineering.md) §4.6, §4.9) are
concurrency patterns worth naming:

- **`ThreadLocal<Stream>` pool** for deleted-file hashing (`MftDeletedCollector.cs:316-331`): each
  `Parallel.For` worker lazily opens its **own** `FileStream`, because a stream has one position and is
  not thread-safe. `trackAllValues: true` lets the `finally` dispose every one. Results go to
  `results[i]` and are applied in order afterwards.
- **`Task.WhenAll` into `Fact?[] slots`** for `vmmap` (`MacOsVolatileStateCollector.cs:210-212`): each
  task writes its own index. No lock is needed, because no two tasks write the same element, and
  `Task.WhenAll` completing guarantees all the writes are visible to the continuation.

### 3.13 GUI thread-safety

Avalonia, like every UI toolkit, has **one UI thread**. Only it may touch controls or bound properties.
ForenSight's live scan screen follows three rules:

1. **Run the scan off the UI thread.** `await Task.Run(() => ScanRunner.RunAsync(...))`
   (`src/ForenSight.Gui/ViewModels/LiveScanViewModel.cs:420-421`).
2. **Pull, don't push.** The progress event fires ~100k times per scan on collector threads. An older
   version posted a UI callback per event, and the comment records what happened: ~100k queued callbacks,
   a beachballing app, a counter that kept climbing after the scan had finished, and a completion signal
   stuck *behind* the backlog (`LiveScanViewModel.cs:805-813`). Now the event handler only enqueues genuine
   phase *transitions* into a `ConcurrentQueue`, and a 400 ms `DispatcherTimer` on the UI thread pulls a
   snapshot (`PumpUi`, `:654-668`).
3. **Heavy reads go to the pool and marshal back.** `RefreshActivity` runs `store.GroupCounts()` via
   `Task.Run` and posts the result with `Dispatcher.UIThread.Post`, with a staleness guard: if a new scan
   swapped the store in the meantime, the old result is dropped (`:744-770`).

`OnProgressUpdated` is a small, correct **double-checked** pattern:

```csharp
if (string.Equals(snapshot.Phase, _lastSeenPhase, StringComparison.Ordinal))
    return;
lock (_phaseGate)
{
    if (string.Equals(snapshot.Phase, _lastSeenPhase, StringComparison.Ordinal))
        return;
    _lastSeenPhase = snapshot.Phase;
}
_pendingPhases.Enqueue(snapshot.Phase);
```

(`LiveScanViewModel.cs:814-828`.) The first read is outside the lock and may be stale. That is harmless,
because a stale "different" read just falls through to the locked re-check, which is authoritative. It
is safe because a reference read cannot tear (§1.6) and the decision is always made again under the lock.

For the parallel scheduler, the GUI shows a "Running now" strip built from `RunningModules` each tick,
with per-row Skip bound to the module id (`RefreshRunningModules`, `:540-578`; `SkipModule(id)`,
`:883-895`). The live surface uses solid fills, not blur, per `UI.md`. See
[Chapter 8](08-desktop-gui-avalonia.md).

### 3.14 The concurrency test harness

`ScanRunnerConcurrencyTests` states its own rule at the top: *"with TaskCompletionSource barriers, never
with timing; every wait is bounded"* (`ScanRunnerConcurrencyTests.cs:9`, `Bound = 15 s` at `:12`). The
simplest test proves two modules really overlap:

```csharp
private static Body Meet(TaskCompletionSource mine, TaskCompletionSource other) => async (self, _, _) =>
{
    mine.TrySetResult();                 // "I am running"
    await other.Task.WaitAsync(Bound);   // "…and I won't finish until you are running too"
    ...
```

(`:83`.) If the scheduler ran them sequentially, the first would wait for a partner that never starts and
fail after 15 s. The barrier **cannot** pass by luck.

---

## 4. The two flaky tests, in detail

### 4.1 `FactStoreBatchInsertTests.A_live_poll_is_served_while_AddRange_is_still_writing`

**What it must prove:** the store's lock is released between chunks, so a GUI poll isn't starved.

**Version 1** spawned a free-running poll thread (`Task.Delay(1)` loop) and counted how often it got in
while a 60k-fact `AddRange` ran. It failed on **roughly half of full-suite runs** and passed alone every
time. Under a saturated parallel xUnit run, the poller could be starved for the whole ~20 ms the insert
took. The property was real. The measurement was not.

**Version 2** (`4fca0ae`) added a test seam in production, `internal Action? AfterChunkCommitted`
(`EphemeralFactStore.cs:72-75`), which fires on the writer's thread at each chunk boundary with the lock
already released:

```csharp
store.AfterChunkCommitted = () =>
{
    var read = Task.Run(() => store.GroupCounts()); // a real second thread, not a reentrant same-thread lock
    if (read.Wait(TimeSpan.FromSeconds(5)))
        partialCounts.Add(read.Result.Count > 0 ? read.Result[0].Count : 0);
    else
        readTimedOut = true;
};
```

(`tests/ForenSight.Tests/Functional/FactStoreBatchInsertTests.cs:58-65`.) The read is on a **real second
thread**. `Monitor` is reentrant, so a same-thread read would take the lock even if it were still held,
and the test would prove nothing. The assertions got **stronger**: no read may block 5 s, the gate must be
released more than once, and some read must see a partial count. The commit records a mutation check:
firing the seam once after the whole batch fails with *"AddRange only released the gate 1 time(s)"*. It
also states the cost honestly: "a test seam in shipping code is a real if small cost; a test that is red
half the time is a larger one."

**Still flaky afterwards.** The 2026-09-27 handoff (§1) records this test as *"flaky under full-suite load
and passes alone"*. The repo doesn't record a diagnosis. One plausible cause, stated as a hypothesis:
`read.Wait(5s)` is sync-over-async on a thread-pool work item. Under a saturated suite, the thread pool
may not *start* the `Task.Run` within 5 s (thread-pool starvation grows the pool slowly), so the read
"times out" without ever contending for the lock. If that is the cause, running the reader on a dedicated
thread (`new Thread(...)` or `TaskCreationOptions.LongRunning`) would separate "the lock was held" from
"no thread was available". Confirm it before changing anything.

### 4.2 `ScanRunnerConcurrencyTests.Module_finishing_last_is_still_listed_and_written_first`

**What it proves:** registry order wins over completion order in `ModulesRun` and `facts.json`, while the
footprint keeps the true chronological order (`t.second` finished before `t.first`).

**The failure:** release v0.9.5's CI run failed it on **win-x64**. The original `t.first` body was
`await bDone.Task.WaitAsync(Bound); return …`, and `t.second` completed `bDone` and returned.

Trace the interleaving the test did not intend:

```
t.second body:     bDone.TrySetResult()          ──► t.first resumes (another pool thread)
t.second body:     return facts                  ──► t.second's task completes
t.first body:      return facts                  ──► t.first's task completes
dispatcher:        WhenAny → sees ... either one first!
dispatcher:        records "Collector 'Fake t.first' finished"   ← could be recorded FIRST
dispatcher:        records "Collector 'Fake t.second' finished"
```

`bDone` signalled that `t.second`'s **body** was about to return, but the assertion was about the
**dispatcher recording** `t.second`'s finish line, which happens later, on the dispatcher's continuation
after `WhenAny`. Both tasks could complete before the dispatcher looked, and then either finish line could
be written first. On macOS and Linux it never lost the race. On a loaded win-x64 runner it did.

**The fix** (`3a08807`) waits for the exact event the test asserts on:

```csharp
await bDone.Task.WaitAsync(Bound);
// Wait for the scheduler to record t.second's finish, so the footprint order below is deterministic.
var deadline = DateTime.UtcNow + Bound;
while (!ctx.Footprint.Snapshot().Any(e => e.Detail.StartsWith("Collector 'Fake t.second' finished", StringComparison.Ordinal)))
{
    if (DateTime.UtcNow > deadline) throw new TimeoutException("t.second never recorded its finish");
    await Task.Delay(10);
}
```

(`ScanRunnerConcurrencyTests.cs:111-121`.) It is a bounded poll, and a regression fails with a clear
message instead of hanging. The product was right the whole time.

**General rule:** *signal on the event you assert on, not on a precursor of it.* When you can't get a
signal (the dispatcher is internal), poll the observable effect with a deadline.

---

## 5. Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| Thread | An OS-scheduled path of execution sharing the process's memory | Thread-pool workers running collectors |
| Thread pool | Reusable worker threads for short work items | `Task.Run`, `Parallel.For` |
| Task | A promise of a future result; not a thread | `Task<ModuleRun?>` per collector |
| `async`/`await` | Compiler-built state machine that resumes after awaited work completes | `CollectAsync`, `RunCollectorsAsync` |
| Data race | Unsynchronised concurrent access with at least one write | Would-be: shared `HashSet` without a lock |
| Race condition | Correctness depends on timing, even with safe individual accesses | Scan-wide publish set `Clear()`; the test race |
| Critical section | Code only one thread may run at a time | `lock (publishGate)` |
| `Interlocked` | Atomic read-modify-write operations | Progress counters, test peak tracking |
| Memory model | Rules for what one thread can see of another's writes | `volatile string _phase` |
| `volatile` | Field whose reads/writes aren't cached or reordered across it | `ProgressBroadcaster._phase` |
| CAS loop | Retry loop using `CompareExchange` for custom atomic ops | `InterlockedMax` in tests |
| `ConcurrentDictionary` | Thread-safe map; `GetOrAdd` factory may run more than once | `ScanMemo`, `SidecarDigests` |
| `ConcurrentQueue` | Lock-free FIFO | Footprint log, GUI pending phases |
| `Lazy<T>` ExecutionAndPublication | Factory runs exactly once; other callers block and share it | `$MFT` index, sidecar digests |
| Record / `with` | Immutable-style type; shallow copy with some members replaced | `CollectionContext` per module |
| Shallow copy | Copy whose un-replaced members point at the same objects | `ScanMemo` shared across copies |
| `CancellationTokenSource` | The object you cancel; issues tokens | Scan cancel, per-module skip |
| Linked token | Cancelled when any parent or itself is cancelled | `ModuleSkipControl.Begin` |
| Exception filter | `catch … when (cond)`: choose which exceptions to handle | Skip vs scan-wide cancel |
| Structured concurrency | A scope doesn't exit while its tasks still run | Drain in the dispatcher's `catch` |
| Process tree kill | Terminating a child and its descendants | `Kill(entireProcessTree: true)` |
| Orphaned child | A spawned process left running after its parent stopped caring | The pre-`48b9878` RAM acquirer on cancel |
| Stable sort | Sort that keeps the relative order of equal keys | `OrderByModule` |
| Determinism | Same input gives same output regardless of timing | `facts.json` order |
| `TaskCompletionSource` | A task you complete manually; a barrier in tests | `Meet`, `bDone` |
| Bounded wait | A wait with a timeout, so a regression fails instead of hanging | `WaitAsync(Bound)` |
| Flaky test | Passes or fails depending on timing or load | FactStore live-poll, footprint-order test |
| Test seam | A small hook in production code for deterministic testing | `AfterChunkCommitted` |
| UI thread / dispatcher | The one thread allowed to touch UI; a queue onto it | `Dispatcher.UIThread.Post` |
| Pull vs push | Consumer polls a snapshot vs producer sends every event | `PumpUi` at 400 ms |

---

## 6. What we could have done differently

**Design for concurrency from day one.** The sequential runner grew a scan-wide publish set, a
single-slot skip control and phase-text parsing in the GUI. All three were correct sequentially and all
three had to be rewritten. If `CollectionContext` had been a per-module record from the start, the
retrofit would have been a scheduler and nothing else. Cheap rule: **if a unit of work gets a "context",
give each unit its own.**

**Actor or channel design instead of shared state.** An alternative architecture has each collector
write facts into a `System.Threading.Channels` channel, with one consumer inserting into SQLite. The store
would then need no lock at all, since only one thread would ever touch the connection, and backpressure
would be built in. We kept the lock because the store is also read by the GUI and it worked. A channel is
the upgrade if store contention is ever profiled on the critical path.

**`Parallel.ForEachAsync` for the scheduler?** It would have been a few lines (the plan's rejected
Option B), but it can't express "never two `VolumeScan` holders" or "RAM first and alone". A hand-written
dispatcher of about 100 lines was the right call. Velociraptor makes a similar trade: it runs artifact
queries concurrently but lets each declare resource limits.

**Make every cleanup-must-happen path unconditional.** The `ProcessRunner` bug came from a filter on a
cleanup block. A code-review checklist item, *"does any `catch … when` guard work that must always
happen?"*, would have caught it before an auditor did.

**Harden the small benign races anyway.** `_factPollInFlight` in `LiveScanViewModel` (`:92`, `:747-753`)
is a plain `bool`, set on the UI thread and cleared on a pool continuation. That is a data race whose
worst case is one extra or one skipped poll, so it is harmless. `Interlocked.Exchange` would make it
airtight for one line. It is benign today, and we haven't changed it.

**`Cancel()` under a lock.** `ModuleSkipControl.RequestSkip` cancels while holding `_gate`. It is safe
because no registered callback takes `_gate`. Moving `cts.Cancel()` after the lock (copy the reference
out first) would remove the hazard for future code.

**Quarantine flaky tests visibly.** The live-poll test was "known flaky" in a handoff note for days. An
xUnit `[Trait("Category","Flaky")]` plus a CI filter, or a tracked issue, keeps the knowledge in the code,
not in someone's memory. Fowler's article recommends exactly this.

**Industry note.** Magnet OUTRIDER and KAPE both run multiple collection targets concurrently. KAPE's
target copying is multi-threaded, then modules run on the copies. Neither publishes an order-of-volatility
guarantee like ForenSight's "RAM first and alone at every cap", which is worth defending in an interview:
it trades ~10 s on Linux for a cleaner memory image (`PLAN-PARALLEL-SCAN.md` §2, §6).

---

## 7. Common mistakes and how we caught them

| Mistake | Symptom | Caught by | Fix |
|---|---|---|---|
| Scan-wide dedupe set cleared per module | Facts stored twice under concurrency | Plan's shared-state audit (§1 #3) before any code | Per-module set in `CollectOneAsync` (`ffdbe07`), test 6 |
| Prefix rule in `OrderByModule` | `x.lab` facts ordered by completion | **Code review (blocking)** | Exact-match only + adversarial test (`1e74489`) |
| Draining only on a faulted finished task | Other exception paths could leave siblings running | Review | `try/catch` around whole dispatch (`1e74489`) |
| Starting a module after cancel | Non-cooperative collector let the next one start | Review | `ThrowIfCancellationRequested` in `Start` |
| Fast module never shown running | GUI stuck on "Pending" | Review | `FinishedModules` set |
| Late activity from an ended module | "Running" row resurrected | Review | `SetModuleActivity` ignores non-running ids |
| Walker hashing a growing RAM image in `--output` | Hidden by sequential order; exposed by concurrency | Plan §1 #22 | `OwnRunPaths` prunes output + own scratch dirs |
| `when (!ct.IsCancellationRequested)` on the kill path | Orphaned AVML/acquirer/`vmmap` on Cancel/Skip | **Security audit** | Kill tree on any cancel, wait, disclose (`48b9878`) |
| RAM-first only above cap 1 | HDD auto-fallback (cap 1) lost order of volatility | Operator review | RAM first and alone at every cap (`fcc09ac`) |
| Unbounded wait in a test | A regression would hang CI | Self-review | `WaitAsync` bound on the `vmmap` test (`0bceddf`) |
| Free-running poll thread in a test | ~50% red under suite load | Full-suite runs | Seam-driven test (`4fca0ae`) |
| Signalling on a precursor event | win-x64 CI red on release day | CI on a different OS and arch | Wait for the recorded finish (`3a08807`) |

Notice who caught what. **Tests caught the bugs the tests were written to catch. Reviews and audits
caught the bugs nobody had thought to test.** Each finding then became a test. That cycle is covered in
[Chapter 15](15-process-and-ai-agents.md).

---

## 8. Self-check

1. Does `async` code run on a background thread?
   <details><summary>Answer</summary>Not necessarily. `await` releases the thread while waiting; the continuation may run on any pool thread (or the UI thread under a SynchronizationContext). Synchronous work before the first `await` runs on the caller's thread — why the dispatcher uses `Task.Run`.</details>

2. What is the difference between a data race and a race condition?
   <details><summary>Answer</summary>A data race is unsynchronised concurrent memory access with a write. A race condition is a timing-dependent logic bug that can exist even when every access is locked, like the scan-wide `Clear()`.</details>

3. Trace how the old scan-wide `publishedThisModule` stores a fact twice with two modules running.
   <details><summary>Answer</summary>B publishes b1..b50 into the shared set; A finishes and clears the set; B returns b1..b200; b1..b50 are no longer in the set, so they're treated as unpublished and inserted again.</details>

4. After `baseContext with { PublishFacts = …, Progress = … }`, which members are shared between modules?
   <details><summary>Answer</summary>Everything not replaced: `ScanMemo`, `DisclosedSidecarBinaries`, `Footprint` (and immutable values). The copy constructor copies field references.</details>

5. Why is `ConcurrentDictionary.GetOrAdd` alone not enough to build the `$MFT` index once?
   <details><summary>Answer</summary>Its value factory can run more than once under contention. Wrapping the work in `Lazy<T>` (ExecutionAndPublication) ensures only the stored Lazy's factory runs, exactly once.</details>

6. Why can't `memo.IsValueCreated` decide which module discloses "built" vs "reused"?
   <details><summary>Answer</summary>Two racing callers can both read `false` before either finishes. A per-caller `builtHere` flag set inside the factory is exact.</details>

7. Why does `OrderByModule` need a *stable* sort, and what did the prefix rule break?
   <details><summary>Answer</summary>Stability keeps each module's internal fact order. The prefix rule gave `x` and `x.lab` equal rank, so stability preserved their completion order — nondeterministic output.</details>

8. How does `CollectOneAsync` tell an operator Skip from a scan-wide Cancel?
   <details><summary>Answer</summary>Exception filters in order: scan token cancelled → rethrow; else the module's linked CTS cancelled → Skip handling. The linked token fires for both, but only a skip leaves the scan token uncancelled.</details>

9. Why must the dispatcher `await Task.WhenAll(running)` before rethrowing?
   <details><summary>Answer</summary>So no sibling is still touching the target when the "scan cancelled" termination disclosure is written; otherwise the evidence log would be false.</details>

10. What exactly was wrong with `catch (OperationCanceledException) when (!ct.IsCancellationRequested)` in ProcessRunner?
    <details><summary>Answer</summary>On a caller cancel the filter was false, the catch — which contained the kill — was skipped, and the child (e.g. an elevated RAM acquirer) kept running.</details>

11. Why does ProcessRunner wait (bounded) after `Kill(entireProcessTree: true)`?
    <details><summary>Answer</summary>Kill is asynchronous; the caller may then delete a partial image or stop a driver, and must not race a still-exiting child.</details>

12. Why is the live-poll test's reader on `Task.Run` rather than called directly inside the seam?
    <details><summary>Answer</summary>`Monitor` is reentrant: the writer's own thread could re-enter even if the gate were held, proving nothing. A second thread gives genuine contention.</details>

13. Why did `Module_finishing_last_is_still_listed_and_written_first` fail only on win-x64?
    <details><summary>Answer</summary>It signalled on `t.second`'s body finishing, not on the dispatcher recording its finish line; both tasks could complete before the dispatcher observed them, so the recorded order was up to scheduling — a loaded runner lost the race.</details>

14. Why does the GUI pull progress at 400 ms instead of handling each event?
    <details><summary>Answer</summary>~100k events per scan posted as UI callbacks flooded the dispatcher: the UI froze, counters lagged the real scan, and completion queued behind the backlog.</details>

15. Is the unlocked first read of `_lastSeenPhase` in `OnProgressUpdated` a bug?
    <details><summary>Answer</summary>No. A reference read can't tear; a stale read only causes a fall-through to the locked re-check, which makes the real decision.</details>

---

## 9. Hands-on exercises

Work in a scratch branch. Never on evidence.

1. **Reintroduce the shared set.** In a scratch branch, hoist `publishedThisModule` out of
   `CollectOneAsync` into `RunCollectorsAsync` and clear it in `CollectOneAsync`'s `finally`. Run
   `Racing_publishers_that_also_return_their_facts_store_each_exactly_once`. Explain the count you get.
2. **Reintroduce the prefix rule.** Restore the `StartsWith(moduleOrder[i] + ".")` branch in
   `OrderByModule` and run `A_module_and_its_dotted_lab_sibling_keep_registry_order_whoever_finishes_first`.
   Then write one more test with ids `t.x` and `t.xy` and check the exact-match rule handles it.
3. **Orphan a child.** Write a throwaway xUnit test that calls `ProcessRunner.RunAsync("sleep", ["30"], …)`
   with a token you cancel after 200 ms, then checks (`pgrep sleep` via an argument-array `Process`) that no
   `sleep` survives. Temporarily restore the old `when (!ct.IsCancellationRequested)` filter and watch it
   fail.
4. **Make a test flaky, then fix it.** Copy `Two_light_modules_run_at_the_same_time` and replace the
   barriers with `Task.Delay(50)` plus a timestamp comparison. Run it 50 times with
   `dotnet test --filter … -- xUnit.MaxParallelThreads=1` and then under full-suite load. Count failures.
   Restore the barriers.
5. **Probe the live-poll hypothesis.** Change the reader in `A_live_poll_is_served_while_AddRange_is_still_writing`
   to a dedicated `Thread`, run the full suite 10 times, and compare the failure rate with the original. Write
   up whether the thread-pool-starvation hypothesis in §4.1 holds.
6. **Skip under load.** On the Linux VM, start a quick-triage scan in the GUI and skip one of the running
   modules. Check the footprint for the SKIPPED line, confirm the siblings finished normally, and check
   that the skipped module appears as incomplete in the report.

---

## 10. Further reading

- [Microsoft Learn — Cancellation in Managed Threads](https://learn.microsoft.com/en-us/dotnet/standard/threading/cancellation-in-managed-threads) — the cooperative model, linked tokens, and who disposes what.
- [Microsoft Learn — Lazy Initialization](https://learn.microsoft.com/en-us/dotnet/framework/performance/lazy-initialization) and [LazyThreadSafetyMode](https://learn.microsoft.com/en-us/dotnet/api/system.threading.lazythreadsafetymode) — the modes, exception caching, and the deadlock warning.
- [Microsoft Learn — ConcurrentDictionary.GetOrAdd](https://learn.microsoft.com/en-us/dotnet/api/system.collections.concurrent.concurrentdictionary-2.getoradd) — read the remark that the factory may run more than once.
- [Microsoft Learn — Process.Kill](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.process.kill) — `entireProcessTree`, asynchrony, and what `HasExited` means after a tree kill.
- [dotnet/runtime — Memory-model.md](https://github.com/dotnet/runtime/blob/main/docs/design/specs/Memory-model.md) — the official .NET memory model, including ARM64-relevant guarantees.
- [Microsoft Learn — Potential Pitfalls in Data and Task Parallelism](https://learn.microsoft.com/en-us/dotnet/standard/parallel-programming/potential-pitfalls-in-data-and-task-parallelism) — shared state, thread affinity, and not parallelising on the UI thread.
- [Stephen Cleary — There Is No Thread](https://blog.stephencleary.com/2013/11/there-is-no-thread.html) — why awaiting I/O consumes no thread.
- [Stephen Cleary — Don't Block on Async Code](https://blog.stephencleary.com/2012/07/dont-block-on-async-code.html) — the sync-over-async deadlock, relevant to `.Wait()` in tests.
- [Martin Fowler — Eradicating Non-Determinism in Tests](https://martinfowler.com/articles/nonDeterminism.html) — causes of flaky tests (async, isolation, time) and quarantine.
- [xUnit.net — Running Tests in Parallel](https://xunit.net/docs/running-tests-in-parallel) — test collections, and why `[Collection("RealWindowsVolume")]` serialises some classes.
- Joe Duffy, *Concurrent Programming on Windows* (Addison-Wesley, 2008) — the deep reference on .NET locks, memory models and the thread pool.
