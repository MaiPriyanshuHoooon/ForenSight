<div class="cover" markdown="1">

<p class="cover-kicker">ForenSight Engineering Handbook</p>

<p class="cover-title">Optimization, Concurrency &amp; Robustness</p>

<p class="cover-sub">30 real problems we hit while building a forensic triage tool, and how we solved them — explained so you can reuse every idea in backend, frontend, GUI and system design work.</p>

<p class="cover-meta">Built from the ForenSight codebase, its commit history and the course chapters in <code>docs/course/</code><br>October 2026</p>

</div>

<!--TOC-->

# How to read this book

## What this book is

ForenSight is a desktop forensic tool. An investigator plugs a USB stick into a suspect's computer, runs a scan, and gets an HTML report of what the person did on that machine. To make it fast, stable and safe we had to solve many classic engineering problems: race conditions, slow disk reads, a frozen GUI, a 177 MB report that crashed the browser, hostile files built to break our parsers, and more.

This book takes each of those problems and teaches the **general concept** behind it, using our real story as the example. The goal is that after reading a chapter you can spot the same problem in a booking system, an e-commerce backend, a React dashboard or a system-design interview, and know the standard fixes.

## How every chapter is laid out

Each chapter follows the same eight steps, so you always know where to look:

| Section | What it gives you |
|---|---|
| **1. The problem in plain words** | What the concept is, explained simply, with the technical terms you need |
| **2. Where you meet it in real development** | Two or three everyday scenarios: booking systems, banks, chat apps, dashboards |
| **3. The idea in pseudo-code** | "Code" written in plain English: the broken version, then the fixed one |
| **4. What happened in ForenSight** | The real problem we hit, the numbers, and *why* we chose this fix |
| **5. System design view** | How the same idea looks when you design a whole system (many servers, queues, caches) |
| **6. Web development view** | The same concept in Node/Express + React + Postgres/Redis, and what changes when your "API" talks to a server instead of the OS |
| **7. Alternatives we could have used** | Other valid solutions, and why we didn't pick them here |
| **8. Remember this** | One or two lines to keep in your head |

## How to read the pseudo-code

The pseudo-code is not C# or JavaScript. It explains itself, and the comments tell you the result:

```
if (seat is NOT in db) {          // Person A checks: free. Person B checks: free.
    save booking for this person   // A saves. B also saves.
}
// RESULT: the seat is booked twice.
// Each line was correct on its own. The TIMING made the outcome wrong.
```

`// RESULT:` lines tell you what goes wrong (or right). `// FIX:` lines point out the important change.

## A 5-minute picture of ForenSight

You'll understand the stories better with this picture in your head:

```
Suspect's computer
      │
      ▼
 COLLECTORS  (about 19 modules: browser history, registry, deleted files, RAM ...)
      │        each one reads one kind of evidence and produces "facts" (rows)
      ▼
 FACT STORE  (an in-memory SQLite database, wiped when the app exits)
      │
      ▼
 ANALYZERS   (look for credit-card numbers, known-bad file hashes, keywords ...)
      │
      ▼
 REPORT      (one offline HTML file + facts.json, written to the USB stick)
```

- **Collectors** read the target computer. Some read the raw disk directly (the NTFS `$MFT`, the master table of every file on a Windows drive).
- The **GUI** (built with Avalonia, a C# desktop UI framework) shows a live scan screen while this runs.
- The **report** is a single HTML file built with Vite, Tailwind and Chart.js. It must open offline, with no internet.
- Everything is **read-only**: the tool must never change the suspect's machine. That rule makes several of our solutions stricter than a normal app's would be.

A few terms that appear everywhere:

| Term | Meaning |
|---|---|
| **Fact** | One row of evidence, like "Chrome visited example.com at 10:42" |
| **Module** | One collector or analyzer |
| **Scan** | One full run of the selected modules against a computer |
| **Footprint log** | A timestamped list of everything the tool itself did to the machine. It turned out to be our best profiler |
| **Cap** | How many modules may run at the same time (default 4) |

Now let's start with the hardest topic first: running many things at once.


# Part I — Concurrency & Multithreading

Concurrency means **more than one thing is in progress at the same time**. It makes programs faster and keeps UIs responsive. It also creates a whole family of bugs that never appear when things run one at a time. In September 2026 ForenSight's scan engine went from running one collector at a time to running up to four at once. Every chapter in this Part comes from that change.

## Chapter 1 — Threads, tasks and async/await: the ground floor

### 1. The problem in plain words

Before fixing concurrency bugs, you need to know the three building blocks.

- A **thread** is a worker that executes code. The operating system (OS) gives each thread a slice of CPU time and can pause it at *any instruction* to run another thread. All threads in one process **share the same memory**. That sharing causes every bug in this Part.
- Creating a thread is expensive (around 1 MB of stack plus kernel bookkeeping). So .NET keeps a **thread pool**: a small group of reusable threads that pick up short jobs.
- A **task** is a promise of a result that will exist later. `Task.Run(work)` puts `work` on the thread pool. A task is *not* a thread. A thousand tasks can share eight pool threads, and a task that is **waiting** (for the disk, a network reply or a timer) usually uses **no thread at all**.
- **async/await**: `await something` means "if this isn't finished yet, give the thread back and come back to the next line when it is". The compiler turns your method into a **state machine** behind the scenes.

Three facts people get wrong:

1. **`async` does not create a thread.** Waiting on I/O costs no thread.
2. **Code after an `await` may run on a different thread** than the code before it.
3. **Heavy CPU work inside an `async` method still blocks.** If a method computes for 40 seconds before its first `await`, its caller is stuck for 40 seconds.

Two kinds of work need different tools:

| Kind of work | Example | What helps |
|---|---|---|
| **I/O-bound** (waiting) | Reading disk, calling an API, querying a DB | `async/await` (free while waiting) |
| **CPU-bound** (computing) | Parsing 900k records, hashing files | Real threads: `Task.Run`, `Parallel.For` |

### 2. Where you meet it in real development

- **A web server** handling 10,000 users: most time is spent waiting for the database. Async lets a few threads serve thousands of requests, because a waiting request holds no thread.
- **A mobile app** downloading images while the user scrolls: the download is I/O (async), resizing the image is CPU work (background thread), and drawing must happen on the UI thread.
- **A video editor** exporting a file: rendering frames is CPU-bound, so it is split across cores.

### 3. The idea in pseudo-code

```
// WRONG: the "async" method does heavy CPU work before any await
async function collectEvidence() {
    parse 900,000 records          // 40 seconds of pure CPU, no await yet
    await save results
}
start collectEvidence()            // the caller is frozen for 40 s
start nextModule()                 // RESULT: never starts until the first one finishes

// FIX: push CPU-heavy work onto the thread pool explicitly
start Task.Run(collectEvidence)    // returns immediately; a pool thread does the parsing
start Task.Run(nextModule)         // RESULT: both really run at the same time
```

### 4. What happened in ForenSight

Some of our collectors do all their work synchronously inside a method called `CollectAsync`. The name says "async", but it parses for many seconds before its first `await`. When we built the parallel scheduler, the scheduler loop called each collector directly. The first heavy collector would have run **on the scheduler's own thread**, and nothing else could start until it finished: "parallel" would have quietly become sequential.

The fix is one call: every collector is wrapped in `Task.Run(() => CollectOneAsync(...))` (`ScanRunner.cs`). The code comment says why: *"some collectors do their work synchronously inside CollectAsync and must not block dispatch."*

We also chose the right tool per job. Waiting for a child process (`vmmap`, a RAM acquirer) uses `await`. Parsing `$MFT` records uses `Parallel.For` on real threads (Chapter 16).

### 5. System design view

In system design the same split appears as **I/O-bound services vs CPU-bound services**. An API gateway is I/O-bound: it mostly waits on other services, so an event-loop or async model handles huge concurrency cheaply. An image-processing or video-transcoding service is CPU-bound: you scale it by adding cores and machines, and you put it **behind a queue** so the API never waits on it directly.

### 6. Web development view (Node/Express + React)

- **Node.js is single-threaded with an event loop.** `await db.query()` gives the thread back to the loop, which is why one Node process can serve thousands of requests. This is the same "there is no thread while waiting" idea.
- The trap is the same too: a CPU-heavy function (`JSON.parse` of 100 MB, bcrypt with a high cost factor, image resizing) **blocks the whole server**, so every user waits. The Node fix is a **worker thread** (`worker_threads`) or moving the job to a separate worker service with a queue (BullMQ + Redis).
- In **React**, the browser main thread is the UI thread. Heavy computation in a component freezes scrolling and clicks. The fix is a **Web Worker**, or splitting the work into small pieces (Chapter 18).
- Difference from ForenSight: we call **OS APIs** (read a disk, spawn a process) inside one process. A web app calls **remote servers** over the network. The rule is identical — don't hold a thread while waiting, and don't do heavy CPU work on the thread that must stay responsive — but in the web case the "waiting" is network latency, which is usually much longer than disk latency.

### 7. Alternatives we could have used

- **Create a dedicated thread per collector** (`new Thread(...)`). It works, but threads are expensive and the pool already manages them well. We use `TaskCreationOptions.LongRunning` (which gives a dedicated thread) only in one place where a job really runs for a long time.
- **Rewrite every collector to be truly async.** Most of their work is CPU parsing, so there is nothing to `await`. Wrapping in `Task.Run` is simpler and correct.

### 8. Remember this

> **Async is for waiting. Threads are for computing.** Never do heavy computing on the thread that must stay free: the UI thread, the event loop or a scheduler loop.

## Chapter 2 — Race conditions: "check, then act" is two steps

### 1. The problem in plain words

A **race condition** is a bug where the result depends on **timing**: which thread happens to run first. Every line of code can be correct on its own, and the program is still wrong because two threads interleave their steps in a bad order.

Keep two terms apart:

- A **data race**: two threads touch the same memory at the same time, at least one writes, and nothing synchronises them. Values can be lost or half-written.
- A **race condition**: a *logic* bug about ordering. It can happen even when every single access is thread-safe.

The classic shape is **check-then-act**:

1. **Check** a condition ("is the seat free?").
2. **Act** on it ("book the seat").

Between step 1 and step 2, another thread can change the world. The check is now out of date, but you act on it anyway. That gap is called the **race window**.

Another classic is the **lost update**: `count = count + 1` is really three steps (read, add, write). Two threads both read 5, both write 6, and one increment is lost.

### 2. Where you meet it in real development

- **Movie or flight seat booking.** Two users click "Book seat 14C" in the same second. Both requests check the database, both see "free", both insert a booking. Seat 14C is sold twice. Each request's logic was right; the timing made the outcome wrong.
- **Bank account withdrawal.** Balance is ₹1,000. Two ATM withdrawals of ₹800 run at the same moment. Both check "balance ≥ 800?" → yes. Both subtract. The balance becomes −₹600.
- **Coupon codes.** "First 100 users get 50% off". A counter reads 99 for five requests at once, and 104 people get the discount.
- **Username sign-up.** Two people register "priyanshu" at the same time. Both pass the "is it taken?" check.

### 3. The idea in pseudo-code

```
// BROKEN: check and act are separate steps
function bookSeat(seat, person) {
    if (seat is NOT in bookings) {      // A checks: free.   B checks: free.
        insert booking(seat, person)    // A inserts.         B inserts.
    }
}
// RESULT: two bookings for one seat.

// FIX 1: make check + act ONE indivisible step (a lock)
function bookSeat(seat, person) {
    lock (bookingGate) {                // only one thread inside at a time
        if (seat is NOT in bookings)
            insert booking(seat, person)
    }
}

// FIX 2: use an operation that checks and acts atomically
function bookSeat(seat, person) {
    added = bookings.tryAdd(seat, person)   // returns false if seat already there
    if (!added) tell person "sorry, taken"
}
// RESULT: exactly one booking, whatever the timing.
```

### 4. What happened in ForenSight

Collectors can send facts to the store in two ways: **live** during the scan (so the GUI's table fills up while you watch) and **all at once** when they finish. To avoid storing the same fact twice, the scan engine remembered which facts were already published, in a set called `publishedThisModule`. It compares facts **by reference** (the same object), never by value, because two genuinely different pieces of evidence can have identical fields, and deduplicating them would delete evidence.

When modules ran one at a time, there was **one set for the whole scan**, cleared after each module finished. That was correct, because only one module used it at a time. Then we ran modules in parallel:

```
Module A publishes a1..a100     → set = {a1..a100}
Module B publishes b1..b50      → set = {a1..a100, b1..b50}
Module A finishes → set.Clear() → set = {}            // wipes B's memory too!
Module B returns b1..b200       → "not yet published" = b1..b200
// RESULT: b1..b50 are stored TWICE.
```

Every line was protected by a lock. There was no data race. It was a **race condition in the protocol**: "clear when done" assumed nobody else was using the set.

**The fix:** make the state per-module. Each module now gets its own set and its own lock, created inside the method that runs that module, so no other module can even reach it. The "check and add" is a single atomic step: `HashSet.Add` returns `false` if the item is already there, and that call runs under the lock.

**The test** attacks it directly: two modules each publish 10,000 facts from many threads *and* return the same objects at the end. Exactly 20,000 must be stored. That test fails on the old shared set, which is what proves the fix.

### 5. System design view

At system scale, the race window grows because the "threads" are now **separate servers** that share a database. The standard tools:

- **Database constraints**: a `UNIQUE(show_id, seat_id)` constraint makes the database reject the second insert. This is the strongest fix because the database is the single source of truth.
- **Pessimistic locking**: `SELECT ... FOR UPDATE` locks the row while you decide.
- **Optimistic concurrency**: store a `version` column; update with `WHERE version = 7`. If someone else changed it first, zero rows update and you retry or tell the user.
- **Distributed locks** (Redis `SET key value NX PX 30000`, Redlock, ZooKeeper) when the shared thing isn't a single DB row.
- **Idempotency keys**: if the client retries "pay ₹500", the server sees the same key and doesn't charge twice.
- **Single-writer design**: route all requests for one seat or one account to the same partition (Kafka partition by `seat_id`), so they are processed one at a time.

### 6. Web development view (Node/Express + React)

A common myth: "Node is single-threaded, so it has no race conditions." Wrong. Node switches between requests at every `await`:

```
app.post("/book", async (req, res) => {
    existing = await db.findBooking(seat)   // request A pauses here...
                                            // ...request B runs and also finds nothing
    if (!existing)
        await db.insertBooking(seat, user)  // both insert
})
// RESULT: same double booking, with ONE thread. And in production you run
// several Node processes behind a load balancer anyway.
```

Fixes in a Node + Postgres stack:

- Add `UNIQUE (seat_id)` and catch the duplicate-key error (`23505`) → return HTTP 409 Conflict.
- Or do it in one statement: `INSERT ... ON CONFLICT DO NOTHING RETURNING id`.
- Or use a transaction with `SELECT ... FOR UPDATE`.
- For counters: `UPDATE coupons SET used = used + 1 WHERE id = $1 AND used < 100 RETURNING used` is atomic in the database. Never read-modify-write the count in JavaScript.
- In **React**, the client version is a stale-response race: the user types "ab", then "abc"; the "ab" response arrives last and overwrites the "abc" results. Fix it with an `AbortController` or by ignoring responses that aren't for the latest query.

### 7. Alternatives we could have used

- **Keep one shared set, but never clear it during the scan.** That works, but it grows for the whole scan and keeps a cross-module data structure alive, which is exactly what invites the next bug.
- **Use a `ConcurrentDictionary` as the shared set.** It would remove the data race, but **not** the protocol race: module A's "clear" would still wipe module B's entries. Thread-safe containers don't fix logic races.
- **Deduplicate by value equality.** Rejected outright: two real facts can have equal fields, and merging them would delete evidence.

### 8. Remember this

> **A thread-safe "check" plus a thread-safe "act" is not a thread-safe "check-and-act".** Make the pair atomic (lock, atomic API, DB constraint), or remove the sharing entirely.

## Chapter 3 — Shared state: give each worker its own copy

### 1. The problem in plain words

Most concurrency bugs come from **shared mutable state**: data that more than one thread can reach *and* change. There are only three ways to make shared state safe:

1. **Don't share it.** Give each worker its own copy (**isolation**), or keep the data inside one thread only (**confinement**).
2. **Make it immutable.** If nobody can change it, any number of threads can read it with no locks.
3. **Synchronise it.** Locks, atomic operations, thread-safe collections (Chapter 4).

Options 1 and 2 are cheaper and safer than option 3. Reach for a lock only when you truly need to share something that changes.

One C# detail matters here. A **record** with `with` makes a copy: `var b = a with { X = 1 }`. But it is a **shallow copy**. Fields you replace belong to the copy. Fields you don't replace still **point at the same object** as the original. Sometimes that's what you want (a shared cache). Sometimes it's a hidden shared-state bug.

```
a ──► { Target="C:", Progress=P0, Cache=M, Publish=F0 }
b ──► { Target="C:", Progress=P1, Cache=M, Publish=F1 }
                                   ▲ same object, shared by reference
```

### 2. Where you meet it in real development

- **Web request handling**: each HTTP request gets its own request object, its own DB transaction and its own user context. If you stored "current user" in a global variable, user A could see user B's data under load. This is a real class of security bug.
- **Game engines**: each physics worker gets its own slice of objects to update, then results are merged.
- **Spreadsheet recalculation**: each worker computes its own cells into its own output buffer.

### 3. The idea in pseudo-code

```
// BROKEN: one context object shared by every worker
context = { progress: null, publish: null }
for each module in parallel:
    context.progress = progressFor(module)    // A sets it... B overwrites it
    module.run(context)                        // A now reports progress as B
// RESULT: modules overwrite each other's settings.

// FIX: each worker gets its own copy; only the truly shared parts stay shared
baseContext = { target, outputFolder, sharedCache, sharedLog }
for each module in parallel:
    myContext = copy of baseContext with {
        progress: progressFor(module),         // private to this module
        publish:  publisherFor(module)         // private dedupe set + lock
    }                                          // sharedCache, sharedLog: still shared on purpose
    module.run(myContext)
```

### 4. What happened in ForenSight

Before going parallel, we listed **every piece of state** that more than one module could touch. The plan (`docs/PLAN-PARALLEL-SCAN.md`) recorded each one and decided: make it per-module, make it thread-safe, or prove it harmless. Some findings:

| Shared thing | What would break in parallel | Decision |
|---|---|---|
| One `CollectionContext` for all modules | Progress and publish callbacks overwritten | Per-module copy |
| One "skip" token | "Skip" would cancel whichever module started last | Keyed by module id |
| One progress phase/activity text | Last writer wins | Child progress object per module |
| Fact store returns insertion order | Modules interleaved in the output | Re-sort at the end (Chapter 7) |
| `ScanMemo` cache | — | Already safe (Chapter 5) |
| A few static caches | — | Audited, proven harmless, written down |

`CollectionContext` became a `sealed record`, and each module gets `baseContext with { PublishFacts = ..., Progress = ... }`. The fields we **want** shared — the `ScanMemo` cache (one `$MFT` index per scan), the footprint log (one timeline), the "already disclosed" set — are not replaced, so the copy points at the same objects. That sharing is intended, and a test (`Scan_memo_factory_runs_once_when_two_modules_race_for_it`) verifies it rather than assuming it.

**Confinement** shows up too. The scheduler keeps its "which tasks are running" list in a plain `Dictionary` with **no lock**. Only the scheduler's own loop ever touches it, so no lock is needed. Confining state to one logical thread is often the simplest synchronisation there is.

### 5. System design view

This is the **shared-nothing architecture**. Each service instance keeps no state that another instance needs; shared state lives in one place built for sharing (a database, Redis, an object store). That's what makes **horizontal scaling** possible: you can add or kill instances freely. The "copy per worker" idea is also how **stateless services** work: everything a request needs travels with the request (a JWT, a session id), not in server memory.

### 6. Web development view (Node/Express + React)

- **Express**: never keep per-request data in module-level variables. `let currentUser;` at the top of a file is shared by every concurrent request. Put it on `req` (`req.user`) or use `AsyncLocalStorage` for request-scoped context.
- **In-memory caches in Node** are per process. With 4 processes behind a load balancer you have 4 different caches. If they must agree, move the state to Redis.
- **React** is built on this idea: state is **immutable**. You never do `state.items.push(x)`; you do `setItems([...items, x])`, which creates a new array. React can then compare old vs new by reference. A shallow copy has the same trap as C# `with`: `{...user}` copies the top level, but `user.address` is still the same object, so mutating it changes both.

### 7. Alternatives we could have used

- **Lock the one shared context.** Every module would queue on one lock for every progress update, and the "last writer wins" problem would remain. Isolation removes the problem; a lock just serialises it.
- **Deep-copy the whole context per module.** That would also copy the cache and the log, which must be shared. The shallow `with` copy is exactly right: replace the private parts, share the rest.

### 8. Remember this

> **List every piece of state more than one worker can reach. For each one: make it private, make it immutable, or synchronise it — and write down which.**

## Chapter 4 — Locks, atomic operations and visibility

### 1. The problem in plain words

When you really must share changing data, you need synchronisation. The main tools:

- **Lock (mutex)**: `lock (gate) { ... }` lets one thread at a time into the block. It gives two guarantees: **mutual exclusion** (no interleaving) and **visibility** (the next thread to take the lock sees all writes made inside it).
- **Atomic operations**: `Interlocked.Increment(ref n)` does read-add-write as one CPU instruction. Perfect for counters, and much cheaper than a lock.
- **`volatile`**: makes sure other threads see the newest value of a field promptly.

Why is visibility a problem at all? CPUs and compilers **reorder and cache** memory operations for speed. Without synchronisation, one thread may keep seeing an old value of a field for a while. This is the **memory model**. On ARM CPUs (Apple Silicon, all our test VMs) reordering is more aggressive than on Intel, so bugs hidden on x86 can appear on ARM.

Lock rules of thumb:

- Lock on a **private** object, never on `this`.
- **Keep the locked section short.** No slow I/O, no `await` inside a lock.
- If you need two locks, **always take them in the same order**, or you risk a **deadlock** (A holds lock 1 and waits for lock 2; B holds lock 2 and waits for lock 1; both wait forever).
- Be careful calling unknown code (callbacks, events) while holding a lock. If that code tries to take the same lock from another thread, you deadlock.

A useful pattern is **double-checked locking**: check cheaply without the lock; only if it looks like you need to act, take the lock and **check again** before acting.

### 2. Where you meet it in real development

- **Page-view counters, rate limiters, metrics**: millions of increments per minute. Use atomic increments, not locks.
- **A connection pool**: a lock protects the list of free connections when threads borrow and return them.
- **Lazy singleton setup** (a config loaded once): double-checked locking, or better, a built-in "lazy" type.
- **A deadlock in a bank transfer**: transfer(A→B) locks A then B; transfer(B→A) locks B then A. Under load, both wait forever. Fix: always lock the lower account number first.

### 3. The idea in pseudo-code

```
// BROKEN: a counter updated by many threads
itemsProcessed = itemsProcessed + 1     // read 5... another thread reads 5... both write 6
// RESULT: lost updates, the counter is too low.

// FIX: atomic increment
atomically add 1 to itemsProcessed      // one indivisible CPU operation

// DOUBLE-CHECKED: only lock when something really changed
function onProgress(newPhase) {
    if (newPhase == lastPhase) return            // cheap check, no lock (may be slightly stale)
    lock (phaseGate) {
        if (newPhase == lastPhase) return        // check AGAIN under the lock: this one is authoritative
        lastPhase = newPhase
    }
    queue newPhase for the UI                    // rare: only real phase changes reach here
}
// RESULT: 100,000 events per scan, but the lock is taken only a handful of times.
```

### 4. What happened in ForenSight

**Progress counters.** `ProgressBroadcaster` counts items processed and hits from many collector threads at once. It uses `Interlocked.Add` to update and `Interlocked.Read` to read. `Interlocked.Read` matters for a 64-bit `long` on 32-bit platforms, where a normal 64-bit read can be "torn" into two halves from different moments.

**Phase text.** The current phase and activity strings are `volatile string` fields. Writing an object reference is always atomic in .NET (no torn references), and `volatile` makes the newest one visible quickly. A slightly stale phase on screen for one tick is harmless, so this is enough. No lock needed.

**The GUI's progress handler** uses the double-checked pattern above. The progress event fires about **100,000 times per scan**. The first check, outside the lock, filters out almost all of them for free. It may read a stale value, but that's harmless: a stale "different" read just falls through to the locked re-check, which makes the real decision.

**The fact store** uses one lock for everything, because a single SQLite connection is not thread-safe and an in-memory SQLite database can't be opened from a second connection. Chapter 17 shows how we kept that one lock from freezing the GUI.

**A deadlock we consciously accepted the risk of.** `ModuleSkipControl.RequestSkip` calls `cts.Cancel()` *while holding its lock*. `Cancel()` runs any registered callbacks on the spot. That is safe today only because no callback takes that lock. The course notes it as a known sharp edge: if a callback ever did, it would deadlock.

### 5. System design view

Locks exist at every level of a system:

- **Database row locks** and **transaction isolation levels** (Read Committed, Repeatable Read, Serializable) are the database's version of locks and visibility rules.
- **Distributed locks** (Redis, ZooKeeper, etcd) coordinate across machines. They need a **timeout/lease**, because a process holding a lock can crash. They also need **fencing tokens**: a lock holder that paused (GC, network) may wake up after its lease expired and must not overwrite the new holder's work.
- **Atomic counters at scale**: Redis `INCR` is atomic; for very hot counters you shard them (10 sub-counters, add them up when reading).
- **Visibility** at system scale is **consistency**: after a write to the primary database, a read from a replica may return the old value for a while (replication lag). That's the distributed version of "another thread may see a stale value".

### 6. Web development view (Node/Express + React)

- Node has no `lock` keyword because your JavaScript runs on one thread. **Between two `await`s, your code can't be interrupted.** So "read and update an in-memory object with no await in between" is atomic in Node. As soon as there's an `await` in the middle, it isn't.
- When you need a lock across awaits in one process, use an **async mutex** (`async-mutex` package). Across processes, use the database or Redis.
- **Counters**: `UPDATE stats SET views = views + 1` or Redis `INCR`, never `read → +1 → write` from JavaScript.
- **Deadlocks in Postgres**: two transactions updating rows in opposite orders. Postgres detects it and kills one (`deadlock detected`). The fix is the same as in C#: update rows in a consistent order (for example, sorted by id).
- **React**: `setCount(count + 1)` called twice in one event uses the same stale `count` and adds 1 instead of 2. The fix is the "atomic update" form: `setCount(c => c + 1)`.

### 7. Alternatives we could have used

- **A lock around every progress update.** Correct, but 100,000 lock acquisitions per scan for counters that `Interlocked` handles in one instruction.
- **`ReaderWriterLockSlim`** for the fact store (many readers, one writer). SQLite's single connection can't serve parallel readers anyway, so the extra complexity buys nothing.
- **Lock-free everything.** Lock-free code is hard to get right and hard to review. We used lock-free only where it's trivial (counters, reference swaps) and plain locks elsewhere.

### 8. Remember this

> **Counter → atomic. Single reference that may be a bit stale → volatile. Several fields that must change together → lock, kept short.** And always ask: "what happens if this lock's code calls back into something that wants the same lock?"

## Chapter 5 — Exactly-once work: compute it once, share the result

### 1. The problem in plain words

Sometimes many threads need the **same expensive result** at the same moment: a big index, a config file, a hash of a large file. You want the work done **once**, and every other thread should wait for that one result instead of starting its own copy.

This pattern has several names: **single-flight**, **request coalescing**, **memoization with in-flight sharing**, or "compute once per key".

The naive approach fails in a subtle way:

```
if (cache does NOT have key)        // 5 threads all see "missing"
    cache[key] = buildExpensiveThing()   // 5 threads all build it
```

That's check-then-act again (Chapter 2): five copies of a 90-second job.

In .NET, `ConcurrentDictionary.GetOrAdd(key, factory)` looks like the answer, but its documentation says the **factory can run more than once** under contention. Only one result is stored, but the work (and its side effects) can happen several times.

The standard fix is to store a **`Lazy<T>`** in the dictionary instead of the value:

- Several `Lazy` wrappers might be created (they're cheap and do nothing yet).
- Only one gets stored, and every thread gets that same one back.
- `Lazy<T>` in its default mode (`ExecutionAndPublication`) guarantees **only one thread runs the factory**. The others block and receive the same result.

### 2. Where you meet it in real development

- **Cache stampede (thundering herd).** A popular product page's cache entry expires. 5,000 requests arrive in the same second, all miss, and all query the database at once. The database falls over.
- **Loading a config or ML model** on first use in a server: a hundred requests arrive during startup, and you want one load, not a hundred.
- **Fetching the same user profile** from several components of a page at once: the frontend should make one network request, not five.

### 3. The idea in pseudo-code

```
// BROKEN: everyone who misses builds their own copy
function getIndex(volume) {
    if (cache has volume) return cache[volume]
    index = build full index of volume       // 90 seconds; 4 modules all do this at once
    cache[volume] = index
    return index
}
// RESULT: 4 × 90 seconds of disk reading for one answer.

// FIX: store a "promise of the result", and let exactly one caller fulfil it
function getIndex(volume) {
    slot = cache.getOrAdd(volume, () => new Lazy(() => build full index of volume))
    // getOrAdd may create 2 Lazy wrappers in a race, but only ONE is stored
    // and every caller receives that same one
    return slot.Value
    // the first caller to touch .Value builds it; the others WAIT and get the same index
}
// RESULT: one build, shared by all four modules.
```

### 4. What happened in ForenSight

**One `$MFT` index per scan.** On Windows, locked registry files are read straight off the raw disk. To find a file, the raw reader built an index of **every file record on the volume**. CI showed that **seven Windows modules each rebuilt that full index** to open one file each. Each build cost up to ~90 seconds.

The fix memoised it in `CollectionContext.ScanMemo`, a `ConcurrentDictionary<string, Lazy<object>>`, keyed by volume:

```
memo = ScanMemo.getOrAdd("mft-index:" + volume,
           () => new Lazy(() => { builtHere = true; return BuildIndexes() }))
index = memo.Value
if (!builtHere) log "reused this scan's $MFT index"   // honest disclosure
```

A neat detail: `builtHere` is a **local variable of each caller**, captured by that caller's lambda. Only the caller whose lambda actually ran sees `true`. So exactly one module logs "built" and the others log "reused". The code comments explain why the obvious `memo.IsValueCreated` check wouldn't work: in a race it can read `false` for both callers.

**Sidecar hashes once.** On the Mac, two analyzers each computed the SHA-256 of the same 2.33 GB NSRL hash database from the USB stick: **77 seconds of a 155-second scan**. `SidecarDigests` now stores `Lazy<Task<string>>`: the `Lazy` makes sure exactly one hashing **task** is started, and every caller `await`s that same task. Chapter 12 tells the full performance story.

### 5. System design view

- **Cache stampede protection**: when a cache entry is missing, one request takes a short lock (Redis `SET lock:key NX PX 5000`) and rebuilds it; the others wait briefly or serve the slightly stale value (**stale-while-revalidate**). Another option is **probabilistic early expiration**: refresh an entry a bit before it expires, at a random moment, so not every request hits the expiry at once.
- **Request coalescing at the edge**: CDNs and reverse proxies (Varnish, nginx `proxy_cache_lock`, Fastly) collapse many identical misses into one request to the origin.
- **Go's `singleflight` package** is this exact pattern as a library, and is widely used in Go backends.

### 6. Web development view (Node/Express + React)

In Node, the "Lazy" is simply **caching the Promise instead of the value**:

```
inFlight = new Map()
function getProfile(id) {
    if (!inFlight.has(id))
        inFlight.set(id, fetchFromDb(id).finally(() => inFlight.delete(id)))
    return inFlight.get(id)       // 50 concurrent callers share ONE DB query
}
```

This works without a lock because there's no `await` between the check and the set (Chapter 4).

On the **React** side, data libraries do this for you: **TanStack Query (React Query)** and **SWR** deduplicate identical requests made at the same time by several components. Our report's front-end uses the same "memoise the promise" idea for decoded data (Chapter 22).

### 7. Alternatives we could have used

- **Build the index up front** at scan start, whether or not anyone needs it. That wastes ~90 seconds on scans that never touch locked files. Lazy-on-first-use costs nothing when unused.
- **A plain lock around "check, build, store".** Correct, but it blocks callers who want *other* keys (another volume) behind one global lock. `Lazy` per key only blocks callers of the same key.
- **`LazyThreadSafetyMode.PublicationOnly`**: lets several threads build and keeps the first result. That's exactly the duplicated work we wanted to stop.
- **Keep the index for the whole app lifetime** instead of per scan: rejected for correctness reasons (see Chapter 12).

### 8. Remember this

> **Cache the promise, not the value.** `ConcurrentDictionary + Lazy` in C#, a `Map` of Promises in Node: one build, everyone waits for it.

## Chapter 6 — Bounded parallelism and resource-aware scheduling

### 1. The problem in plain words

"Run everything in parallel" sounds fast, but more parallel work is not always faster. Every resource has a limit:

- **CPU**: more threads than cores just adds switching overhead.
- **Disk**: an SSD handles many requests at once, but a spinning hard drive (HDD) has one read head. Two readers make it jump back and forth (**seek**), and two readers together can be **slower than one**.
- **Memory**: four heavy jobs that each need 2 GB on a 4 GB machine cause swapping, and everything crawls.
- **External limits**: database connections, API rate limits, child processes.

So you need **bounded parallelism**: a cap on how many things run at once. And sometimes certain jobs must **never overlap**, because they compete for the same exclusive resource. That's **resource-aware scheduling**.

### 2. Where you meet it in real development

- **Image upload service**: resize at most 8 images at once, or the server runs out of memory.
- **Web scraper or API client**: at most 5 requests at once per site, to respect rate limits and avoid getting banned.
- **Database migrations**: never run two at once.
- **CI pipelines**: two jobs that both deploy to staging must never overlap, while unit-test jobs can run in parallel freely.

### 3. The idea in pseudo-code

```
// BROKEN: start everything at once
for each module: start module          // 19 modules hammer one disk and fill memory
// RESULT: on a hard drive, slower than running them one by one.

// FIX: a cap plus "exclusive resource" rules
cap = isRotationalDisk(target) ? 1 : 4      // detect the disk type; HDD → one at a time
run RAM capture FIRST and ALONE             // most volatile evidence first, always

while (modules are pending or running) {
    inUse = exclusive resources held by running modules
    for each pending module, in registry order:
        if (running count == cap) break
        if (module needs a resource in inUse) skip it for now   // try a later, compatible one
        else start it; add its resources to inUse
    wait until ANY running module finishes   // then refill the free slot
}
```

### 4. What happened in ForenSight

The plan (`docs/PLAN-PARALLEL-SCAN.md`, Option A) defined **resource classes** that each module declares for each run:

| Class | Meaning | Rule |
|---|---|---|
| `VolumeScan` | Walks the whole disk (deleted files, carving, content extraction) | Two never overlap (memory + HDD seeks) |
| `BulkOutput` | Writes gigabytes to the output USB (RAM image, carved files) | Two never overlap (output stick contention; two free-space checks can't race) |
| `VolatileFirst` | Physical RAM capture | Runs **first and alone, at every cap** |

- **Default cap 4**, overridable with `--parallel-modules N`, and **cap 1 reproduces the old sequential loop exactly**.
- **Disk type is auto-detected, read-only, per OS**: on Linux `/sys/block/<disk>/queue/rotational`; on Windows a storage IOCTL asking "does this disk have a seek penalty?"; on macOS `diskutil info` → `SolidState`. Rotational → cap 1. Undetectable → 4. A probe that throws counts as "undetectable", **never** a failed scan. The chosen cap and the reason go into the report.
- **RAM goes first and alone at every cap**, including cap 1. Forensics has an **order of volatility**: memory changes every second, so it is captured before anything disturbs it. The operator decided this must not depend on the cap, because the HDD fallback lands on cap 1.
- The scheduler is **greedy list scheduling**: walk modules in registry order, skip any that conflict with what's running, start the next compatible one, and use `Task.WhenAny` to refill a slot the moment any module finishes.
- **Security detail**: the licence is re-checked for each module on the scheduler's own thread, never inside a collector's task, so a security check never runs concurrently with the code it gates.

Inside modules, the same idea appears at smaller scale: deleted-file hashing uses `MaxDegreeOfParallelism = 4`, and macOS `vmmap` runs at most 5 child processes at once.

### 5. System design view

- **Worker pools with concurrency limits**: a queue (SQS, RabbitMQ, Kafka) feeds N workers; N is your cap.
- **Bulkheads and semaphores**: a service gets at most 20 connections to the payments API, so a slow payments API can't eat every thread.
- **Exclusive resources = mutual-exclusion groups**: Kubernetes `Job` with `parallelism: 1`, CI "concurrency groups" (GitHub Actions `concurrency:`), leader election so only one instance runs the nightly job.
- **Backpressure**: when workers are full, the queue grows instead of the system crashing. Producers slow down or get HTTP 429 (Too Many Requests).
- **Adapting to hardware**: like our HDD detection, a good system tunes its parallelism to the real resource (DB connection pool size based on DB cores, for example).

### 6. Web development view (Node/Express + React)

- `Promise.all(10000 requests)` starts 10,000 requests at once: sockets run out, rate limits trigger, memory spikes. Use a limiter: `p-limit` (`const limit = pLimit(5)`), `p-queue`, or process in batches.
- **DB connection pools** (`pg.Pool({ max: 20 })`) are bounded parallelism built in: the 21st query waits for a free connection.
- **Job queues**: BullMQ workers have `concurrency: 4`; a "group" or a named lock stops two jobs for the same user overlapping.
- **Browser**: browsers already limit about 6 parallel HTTP/1.1 connections per domain. A React app that fires 50 requests on page load is queued by the browser anyway, so batch them or use a single aggregate endpoint (GraphQL, a BFF — "backend for frontend").

### 7. Alternatives we could have used

- **Unlimited parallelism** (`Task.WhenAll` over every module): worst on HDDs and small-RAM machines.
- **A plain semaphore with cap 4 and no resource classes**: simple, but it could run two whole-disk walks at once (memory blow-up, HDD thrashing) or two gigabyte writers on one USB stick.
- **A full DAG scheduler with dependencies and priorities**: more powerful, but our modules don't depend on each other's output. Greedy list scheduling with a few exclusive classes was the smallest thing that met the rules.
- **Benchmark-based dynamic tuning** (raise the cap while throughput improves): clever, but not deterministic, and hard to explain in an evidence report.

### 8. Remember this

> **Parallelism needs a cap and a rulebook.** Cap by the real bottleneck resource, mark the jobs that must never overlap, and fall back to safe sequential mode when you can't tell what the hardware is.

## Chapter 7 — Deterministic results from parallel work

### 1. The problem in plain words

Parallel work finishes in a **different order every run**. If your output follows completion order, the same input produces different output on different runs. That breaks tests, diffs, caching, and trust. For a forensic tool it is unacceptable: two runs on the same machine must produce the same report.

Two standard techniques:

1. **Slot by index**: create `results = new T[n]` up front; worker `i` writes only `results[i]`. The order is fixed by construction, and no lock is needed because no two workers write the same slot.
2. **Stable re-sort at the end**: sort by a key that doesn't depend on timing (registry order, id). A **stable sort** keeps equal items in their original relative order.

### 2. Where you meet it in real development

- **Search results** fetched from 5 shards in parallel: merge and sort by score, then by id, or the same query gives a different order on refresh.
- **Build systems**: compiling files in parallel must still produce byte-identical output (**reproducible builds**).
- **Batch reports** (invoices, payroll): processed in parallel, printed in customer-id order.
- **Event processing**: messages processed in parallel must still be applied in order per account.

### 3. The idea in pseudo-code

```
// BROKEN: append results as they finish
results = []
for each module in parallel:
    facts = module.run()
    lock { results.append(facts) }     // order = whoever finished first
// RESULT: facts.json changes order from run to run.

// FIX 1: slot by index
results = array of size n
for i in 0..n-1 in parallel:
    results[i] = modules[i].run()      // each worker owns exactly one slot

// FIX 2: stable sort by a timing-independent key
rank = { module id → its position in the registry }
output = stableSort(allFacts, by rank[fact.moduleId])   // EXACT id match only!
```

### 4. What happened in ForenSight

Facts land in the store in completion order. Before writing anything, the scan engine re-sorts them by module registry order with LINQ `OrderBy`, which is a stable sort, so each module's internal fact order is preserved. The list of modules run uses the slot-by-index trick.

**The bug code review caught.** The first version tried to be clever: a fact whose module id was a "sub-id" of another (like `x.y.z` under `x.y`) got the parent's rank, using a **string prefix check**:

```
if (id == moduleId || id startsWith (moduleId + "."))  → same rank
```

But `windows.artifacts.lab` **starts with** `windows.artifacts.`. So the Lab module and the Live module got the **same rank**. With equal keys, a stable sort keeps input order, and input order was completion order. Whenever the Lab tier finished first, its facts came out first. **Timing leaked back into `facts.json`**, the exact thing the sort exists to prevent.

Every test passed, because no test made a module and its dotted sibling finish in the "wrong" order. The fix was **exact match only**, plus a test that forces the adversarial order: the `.lab` module is made to finish first with a barrier, and the output must still list the parent first.

One deliberate exception: the **footprint log is not re-sorted**. It records what the tool did to the machine, in real time order. A "tidied" timeline would no longer be a true record.

### 5. System design view

- **Partitioned ordering**: Kafka guarantees order only *within* a partition. To keep all events for one account in order while still processing in parallel, partition by `account_id`.
- **Sequence numbers / logical clocks**: when events come from many machines, attach a sequence number or a Lamport/vector clock and sort by it, never by arrival time.
- **Deterministic merge**: map-reduce frameworks sort keys before the reduce step for this reason.

### 6. Web development view (Node/Express + React)

- `Promise.all([...])` **preserves input order** in its result array, even though the promises finish in any order. That's slot-by-index built in. Collecting results with `.push()` inside `.then()` does not.
- **SQL without `ORDER BY` has no guaranteed order.** It may look stable in development and change in production after a vacuum or a plan change. Always `ORDER BY created_at, id` (the `id` breaks ties).
- **Pagination needs a deterministic order** too: `ORDER BY created_at` alone can show the same row on two pages when timestamps tie. Add a unique tie-breaker.
- **React keys**: using the array index as a `key` in a list whose order changes causes wrong rows to keep the wrong state. Use a stable id.
- **The prefix bug in web code**: checking permissions with `path.startsWith("/admin")` also matches `/administrator-public`. Check segments, not raw string prefixes.

### 7. Alternatives we could have used

- **Insert facts into the store already in order** by buffering each module until all earlier modules finish. Memory grows, and the GUI's live table would stop filling during the scan.
- **Sort by timestamp.** Many facts have no timestamp, and facts within a module have a meaningful order of their own.
- **Keep the hierarchy rule but match segments** (split on `.` and compare whole parts). Still wrong: `x` and `x.lab` are distinct modules and must rank separately. Exact match was simply correct.

### 8. Remember this

> **Parallel inside, deterministic outside.** Slot by index or stable-sort by a timing-free key, and write the test that forces the worst finishing order. Never match hierarchical ids with a raw string prefix.

## Chapter 8 — Cancellation and structured concurrency

### 1. The problem in plain words

Users cancel things. Timeouts fire. When that happens, every piece of running work must stop **cleanly**: release files, kill child processes, and finish *before* you tell anyone "it's stopped".

.NET cancellation is **cooperative**: nothing is forcibly killed.

- A **`CancellationTokenSource` (CTS)** is the thing you cancel. Its **token** is handed to the work.
- The work checks the token, or passes it to APIs that throw `OperationCanceledException` when cancelled.
- **Linked tokens**: `CreateLinkedTokenSource(parent)` gives a child that fires when *either* the parent *or* the child is cancelled. Perfect for "cancel just this one, or everything".

**Structured concurrency** is the rule that **a block of code doesn't exit until every task it started has finished**. .NET doesn't enforce it, so you write it: when one task fails or the user cancels, wait for all the others to wind down *before* you continue.

Three traps:

1. `await Task.WhenAll(tasks)` throws on the first failure, but **the other tasks keep running**.
2. **Cancelling the wait doesn't stop a process.** If you cancel a token passed to `process.WaitForExitAsync`, you stop *waiting*. The child process keeps running.
3. **Cleanup must not be cancelled by the same token** that triggered it.

### 2. Where you meet it in real development

- **Search-as-you-type**: each keystroke cancels the previous search request.
- **File upload with a Cancel button**: stop the upload, delete the partial file on the server, release the storage reservation.
- **Server shutdown (graceful shutdown)**: stop taking new requests, let in-flight requests finish (with a deadline), close DB connections, *then* exit. Kubernetes sends SIGTERM and waits for this.
- **Video processing**: cancelling a job must kill the `ffmpeg` child process, or it keeps burning CPU for an hour.

### 3. The idea in pseudo-code

```
// BROKEN: report "cancelled" while siblings are still running
try {
    await all(running tasks)
} catch {
    write "SCAN CANCELLED" to the evidence log   // but tasks B and C are STILL reading the disk!
    throw
}
// RESULT: the log says "stopped" while work is still happening. The record is false.

// FIX: drain first, then report
try {
    await all(running tasks)
} catch {
    try { await all(running tasks) } catch { ignore }   // wait for EVERY sibling to stop
    throw                                               // only now does the "cancelled" note get written
}

// PER-ITEM SKIP with linked tokens
for each module:
    moduleToken = linked(scanToken)      // fires on Skip OR on Cancel-all
    skipTable[module.id] = moduleToken   // keyed by id, not "whatever is current"
on Skip click(id): skipTable[id]?.cancel()   // a click for a finished module does nothing

// CHILD PROCESSES: cancelling must KILL them
catch (cancelled) {
    log "killing pid 1234 and its children"   // record BEFORE acting
    kill process AND all its children
    wait up to 5 s for exit, using its OWN timeout (not the cancelled token)
}
```

### 4. What happened in ForenSight

**Drain before reporting.** When a scan is cancelled, the report writes a "SCAN CANCELLED BEFORE COMPLETION" note. If a sibling collector were still reading the target after that line, the evidence log would be false. So the scheduler's outer `catch` waits for every running task (`await Task.WhenAll(running)`, ignoring their results) and only then rethrows. The test proves it with a deliberately slow unwind: each fake collector waits 100 ms in its `finally` (using `CancellationToken.None`, so cleanup itself isn't cancelled) and then writes "stopped". All three "stopped" lines must appear *before* the termination line.

Two review fixes tightened it further: **no new module may start after a cancel** (`ThrowIfCancellationRequested()` at the start of `Start`), and the drain runs on **any** exception, not just a cancelled task.

**Per-module Skip.** The old code had one `_current` token: "skip whatever is running". With four modules running, that's ambiguous. `ModuleSkipControl` now keeps a dictionary of **id → linked token**. Clicking Skip on a module cancels only that module's token. Three details:

- The zero-argument "skip current" method was **deleted**, not kept for compatibility, so nobody can call the ambiguous version by accident.
- When a module ends, its entry is removed **only if it's still this run's token** (`ReferenceEquals`), so a late cleanup can't remove a newer entry.
- A click for a module that already finished returns `false` and does nothing. It can never "fall through" to the next module.

**The audit finding: orphaned child processes.** `ProcessRunner` starts every external tool (RAM acquirers, `vmmap`, tesseract). It killed its child **only on its own timeout**, never when the operator cancelled. The cause was an exception filter:

```
catch (OperationCanceledException) when (!callerCancelled)   // "only if the CALLER didn't cancel"
    kill the child
```

When the operator pressed Cancel, the filter was false, the catch was skipped, and the child was **never killed**. A cancelled RAM capture could leave an elevated acquirer running on the suspect's machine, writing gigabytes, after the report said the scan had stopped. The security audit rated it a forensic-integrity bug.

The fix: catch **every** cancellation, decide the *reason* inside the handler (operator cancel, timeout, output too large), write the footprint line **before** killing (the kill is itself an action on the machine), call `Kill(entireProcessTree: true)`, wait up to 5 s with its **own** token, then rethrow so the scheduler sees the right kind of cancellation.

The lesson: **an exception filter is a decision about what *not* to handle.** When the catch body is cleanup that must always run, a filter that skips it is a bug.

### 5. System design view

- **Graceful shutdown**: stop accepting → drain in-flight work with a deadline → close resources → exit. Load balancers use **connection draining** for the same reason.
- **Deadline propagation**: gRPC and well-designed microservices pass a deadline down the call chain. If the user's request has 2 s left, a downstream call shouldn't start a 10 s job.
- **Saga compensation**: when a multi-step distributed operation is cancelled halfway, run compensating actions (refund the payment, release the seat).
- **Orphan cleanup**: a supervisor (systemd, Kubernetes, a process manager) kills the whole process group, not just the parent.

### 6. Web development view (Node/Express + React)

- **`AbortController`** is JavaScript's CancellationToken. `fetch(url, { signal })` aborts the request; many Node APIs accept a `signal` (`fs.readFile`, `setTimeout` from `timers/promises`, `child_process.spawn`).
- **React**: in `useEffect`, create an `AbortController` and call `controller.abort()` in the cleanup function, so leaving a page cancels its requests and a late response can't update an unmounted component. React Query does this automatically.
- **Express**: listen for `req.on("close")` to stop expensive work when the client disconnects.
- **Child processes**: `child.kill()` kills only the direct child. To kill the whole tree, spawn with `detached: true` and kill the process group (`process.kill(-child.pid)`), or use a library like `tree-kill`.
- **Graceful shutdown in Node**: on `SIGTERM`, call `server.close()` (stop accepting), wait for in-flight requests, close the DB pool, then `process.exit()`.

### 7. Alternatives we could have used

- **Forcibly abort threads** (`Thread.Abort`). Removed from modern .NET because it can stop code in the middle of a lock or a half-written file.
- **Cancel only at module boundaries** (let a running module finish, then stop). Simple, but a full-disk walk can take minutes, and a RAM capture keeps writing gigabytes.
- **Run each collector in its own process** and kill it. Strong isolation, but expensive to start, harder to share the in-memory store, and harder to make deterministic.

### 8. Remember this

> **Don't announce "stopped" until everything has stopped.** Use linked tokens for per-item cancel, drain siblings before reporting, kill whole process trees, and never let cleanup be cancelled by the token that triggered it.

## Chapter 9 — Fault isolation: one failure stays one failure

### 1. The problem in plain words

When many independent jobs run together, one job crashing should not crash the others or lose their results. This is **fault isolation**, also called the **bulkhead pattern** (from ships: watertight compartments stop one leak from sinking the whole ship).

To do it well you need to tell apart different kinds of "stop":

- **"Stop everything"** (the user cancelled the whole scan): this should travel all the way up.
- **"Stop this one"** (the user skipped one module): contain it, record it, carry on.
- **"This one broke"** (a bug or bad input): contain it, record it, **keep its partial results**, carry on.

C# **exception filters** (`catch (X) when (condition)`) let you sort these without catching and rethrowing.

### 2. Where you meet it in real development

- **A dashboard with 10 widgets**: the "revenue" widget's API fails. The other 9 still load, and the broken one shows "couldn't load". (React **Error Boundaries** do exactly this.)
- **Batch email sending**: one bad address shouldn't stop the other 9,999 emails. Failed ones go to a retry list or a dead-letter queue.
- **Microservices**: the recommendations service is down, so the product page shows without recommendations instead of failing completely (**graceful degradation**).

### 3. The idea in pseudo-code

```
function runOneModule(module):
    try {
        return module.collect(moduleToken)
    }
    catch (cancelled) when (WHOLE SCAN was cancelled) {
        throw                                   // the only failure allowed to escape
    }
    catch (cancelled) when (THIS module was skipped) {
        log "skipped by operator"; keep facts already published
        return "incomplete: skipped"
    }
    catch (any other error) {
        log the error; keep facts already published   // partial evidence is still evidence
        return published > 0 ? "stopped early: <error>" : nothing
    }
    finally {
        unregister skip token; mark module finished in progress   // ALWAYS runs
    }
```

### 4. What happened in ForenSight

`CollectOneAsync` has exactly these three catch arms, and the **order and filters are the design**:

1. **Scan-wide cancel** is rethrown. It's the only exception allowed out of a collector.
2. **Per-module skip**: the module's linked token fired but the scan's token didn't. Contain it, disclose it, keep what was published, and mark the module "incomplete".
3. **Anything else**: the collector crashed (a parser hit a corrupt structure, a file vanished). Disclose it and **keep its partial evidence**. The code comment says facts it already published live "are already in the store, so the module MUST still be credited".

Because the first filter checks the **scan's** token, a skip (which only cancels the child token) can never be mistaken for a full cancel. The `finally` always cleans up, whichever arm ran. Analyzers use the same shape.

Test 9, *"A throwing module does not disturb a sibling publishing at the same time"*, proves the isolation under real concurrency: one fake module throws while another is mid-publish, and the sibling's facts must all arrive.

### 5. System design view

- **Bulkheads**: separate thread pools or connection pools per downstream dependency, so one slow dependency can't use up every thread.
- **Circuit breakers**: after N failures, stop calling a broken service for a while and fail fast (Hystrix, Resilience4j, Polly in .NET).
- **Dead-letter queues**: messages that keep failing are moved aside instead of blocking the queue.
- **Partial responses**: GraphQL returns `data` for the fields that worked and `errors` for the ones that didn't.
- **Cell-based architecture**: users are split into independent "cells", so an outage affects one cell, not everyone.

### 6. Web development view (Node/Express + React)

- **`Promise.allSettled`** instead of `Promise.all`: get every result, success or failure, instead of losing everything on the first rejection.
- **Express error middleware** catches a failing route and returns 500 for that request only. An *unhandled* promise rejection in Node can crash the whole process (the default since Node 15), so always handle errors in async routes.
- **React Error Boundaries** wrap a part of the UI; if a component throws while rendering, only that part shows a fallback. Wrap each independent widget, not just the whole app.
- **Telling cancels from failures**: `fetch` throws `AbortError` when aborted. Don't show a red error toast for that: check `err.name === "AbortError"` first, exactly like our first catch arm.

### 7. Alternatives we could have used

- **Let any failure stop the scan.** Simple, but one corrupt file on a suspect's disk would end an on-scene triage. Suspects can create corrupt files on purpose.
- **Catch everything in one `catch (Exception)`.** It would swallow the scan-wide cancel too, so Cancel would stop one module and the scan would carry on.
- **Discard a failed module's facts.** Rejected: partial evidence from a failed collector is still evidence, as long as the report says the module stopped early.

### 8. Remember this

> **Sort your failures: "stop everything", "stop this one", "this one broke". Only the first should travel up. Keep partial results and always say what failed.**

## Chapter 10 — Testing concurrent code without flaky tests

### 1. The problem in plain words

A **flaky test** passes sometimes and fails sometimes with no code change. Concurrency tests are the usual source, because they depend on timing, and timing changes with machine load. Flaky tests are poisonous: the team learns to ignore red builds, and then real failures slip through.

The causes are almost always:

- **Sleeping instead of signalling**: `sleep(100)` and hoping the other thread is done by then.
- **Unbounded waits**: a broken test hangs CI for hours instead of failing.
- **Waiting for the wrong event**: waiting for something that *usually* happens just before the thing you assert on.

The fixes:

- **Barriers**: a `TaskCompletionSource` (TCS) is a task *you* complete by hand. Module A says "I'm running" by completing its TCS, then waits for B's TCS. If both pass, they were provably running at the same time. A barrier **cannot pass by luck**.
- **Bounded waits**: every wait has a timeout (`WaitAsync(15 s)`), so a regression fails in 15 s with a clear message.
- **Test seams**: a small hook in production code that fires at an exact moment, so the test doesn't have to guess.
- **Signal on the event you assert on**, not on a step before it.
- **Mutation check**: break the fix on purpose and confirm the test fails. A test that passes on broken code proves nothing.

### 2. Where you meet it in real development

- **E2E tests** (Cypress, Playwright) that `wait(2000)` for a page instead of waiting for a specific element to appear.
- **Tests of a payment webhook** that assume the webhook arrives within 1 second.
- **Backend tests that share one database** and run in parallel: tests pass alone and fail together because they see each other's rows.

### 3. The idea in pseudo-code

```
// FLAKY: hope two modules overlap
start moduleA; start moduleB
sleep 100 ms
assert both were running at once        // fails on a busy CI machine

// SOLID: a barrier proves overlap
moduleA body: signal "A running";  wait for "B running" (max 15 s)
moduleB body: signal "B running";  wait for "A running" (max 15 s)
// If the scheduler ran them one after another, A waits for a B that never starts
// → clear failure after 15 s. It can never pass by accident.

// FLAKY: wait for something BEFORE the thing you check
moduleB body: signal "bDone"; return
test: wait for bDone; assert log shows "B finished" before "A finished"
// bDone means B's BODY is ending — not that the scheduler has LOGGED it yet.

// SOLID: wait for the exact thing you assert on
test: poll the log until "B finished" appears (deadline 15 s), then assert the order
```

### 4. What happened in ForenSight

Our concurrency test file states its rule at the top: *"with TaskCompletionSource barriers, never with timing; every wait is bounded"* (`Bound = 15 s`). Two real flaky tests taught us the rest.

**Flaky test 1: "a live poll is served while AddRange is still writing".** It must prove the fact store releases its lock between chunks (Chapter 17). Version 1 started a polling thread and counted how often it got in during a 60,000-fact insert. It failed on about **half of full-suite runs** and passed alone every time: under a busy parallel test run, the poller could be starved for the whole ~20 ms insert. The property was real; the measurement wasn't.

Version 2 added a **test seam** in production: `AfterChunkCommitted`, a hook that fires at each chunk boundary with the lock released. The test does a read from a **real second thread** at that exact moment. (A same-thread read would prove nothing, because .NET locks are re-entrant: the same thread can take a lock it already holds.) The assertions got *stronger*: no read may block 5 s, the lock must be released more than once, and some read must see a partial count. The commit records a mutation check: firing the seam only once after the whole batch makes it fail with "AddRange only released the gate 1 time(s)". It also states the trade-off honestly: *"a test seam in shipping code is a real if small cost; a test that is red half the time is a larger one."* (It is still occasionally flaky under full-suite load; the course records a hypothesis — thread-pool starvation delaying the reader — but no confirmed diagnosis.)

**Flaky test 2: failed only on the Windows CI runner, on release day.** The test checks that the footprint log shows `t.second` finishing before `t.first`. `t.first` waited for a signal `bDone` that `t.second` completed just before returning. But `bDone` meant "t.second's **body** is about to return", while the assertion was about the **scheduler recording** t.second's finish, which happens later. Both tasks could finish before the scheduler looked, and then either finish line could be logged first. macOS and Linux never lost that race; a loaded Windows runner did.

The fix waits for the exact event the test asserts on: poll the footprint until "Collector 'Fake t.second' finished" appears, with a 15 s deadline and a clear error. **The product was right the whole time; the test was racy.**

### 5. System design view

- **Deterministic simulation testing**: systems like FoundationDB and TigerBeetle run the whole distributed system in a simulator with a controlled clock and seeded randomness, so any failure can be replayed exactly.
- **Chaos testing**: inject delays, kill nodes, drop packets (Chaos Monkey, Toxiproxy) to find timing bugs before users do.
- **Contract and idempotency tests**: send the same message twice and assert one effect.

### 6. Web development view (Node/Express + React)

- **Playwright/Cypress**: never `waitForTimeout(2000)`. Use `await expect(page.getByText("Saved")).toBeVisible()`, which waits for the exact condition with a bounded timeout. Same rule: signal on the event you assert on.
- **Jest/Vitest**: use **fake timers** (`vi.useFakeTimers()`) to control time instead of sleeping; `await` the promise you care about instead of `setTimeout` in the test.
- **Testing race conditions in an API**: fire 50 concurrent `POST /book` requests with `Promise.all` and assert exactly one 201 and 49 409s. That's a barrier-style test for Chapter 2.
- **Database isolation**: wrap each test in a transaction that rolls back, or give each parallel worker its own schema.

### 7. Alternatives we could have used

- **Retry flaky tests automatically.** It hides the symptom and also hides real intermittent bugs. We fixed the cause instead.
- **Run concurrency tests serially, with long sleeps.** Slow, and still flaky on a slow enough machine.
- **No test seam; test only through public behaviour.** Cleaner production code, but the lock-release property can't be observed reliably from outside. We accepted one small hook.

### 8. Remember this

> **Never sleep in a test. Signal with barriers, bound every wait, wait for the exact event you assert on — and break the fix once to prove the test catches it.**


# Part II — Performance & I/O

On 27 September 2026 a quick scan of our Windows test VM took **3 minutes 3 seconds**. Two days later it took **63 seconds**. The change everybody expected to help most, running collectors in parallel, gave the *smallest* share of that win. Most of the time came back from reading the disk properly and not doing the same work twice. This Part teaches how.

## Chapter 11 — Measure first: profiling and the critical path

### 1. The problem in plain words

The most common performance mistake is **optimising what you *think* is slow**. Engineers guess, and they usually guess wrong. The discipline is simple:

1. **Measure** where the time actually goes.
2. Fix the **biggest measured cost**.
3. Measure again.

Some vocabulary:

- **Latency**: how long one operation takes (one request, one disk read).
- **Throughput**: how many operations or bytes finish per second.
- **Wall-clock time**: what the user actually waits for.
- **Critical path**: the longest chain of work that must happen in order. When things run in parallel, total time ≈ the critical path, not the sum.

Two laws tell you what parallelism can and can't do:

- **Amdahl's law**: if a fraction `p` of the job can run in parallel on `N` workers, the best speedup is `1 / ((1 − p) + p / N)`. If half the job is one indivisible step, **no number of cores can make it more than 2× faster**.
- **Gustafson's law**: with a *bigger* problem, the parallel part usually grows while the serial part stays the same, so parallelism pays more on big inputs.

And one checklist, the **USE method** (Brendan Gregg): for every resource (CPU, disk, memory, network), check **U**tilisation (how busy), **S**aturation (how much is queued) and **E**rrors.

### 2. Where you meet it in real development

- **"The API is slow"**: the team rewrites the JSON serialiser, but a trace shows 95% of the time is one database query missing an index.
- **"The page is slow"**: the team optimises React renders, but the waterfall shows a 2 MB unoptimised hero image and five sequential API calls.
- **"Let's add more servers"**: but every request waits on one shared lock in the database, so more servers change nothing (Amdahl).

### 3. The idea in pseudo-code

```
// WRONG: optimise by instinct
"the scan is slow because modules run one by one"
→ build a parallel scheduler (weeks of work)
// RESULT: 170 s → 120 s, because one 93-second step sits on the critical path.

// RIGHT: measure first
for each pair of consecutive log entries:
    gap = entry[i+1].time - entry[i].time
    if gap > 2 seconds: print gap and what entry[i] says
// OUTPUT: "66.5 s after: opened RAW volume handle"
// → now you know EXACTLY which step to fix.

// Make the code measure its own phases, permanently
walk:  t0 → read → t1 → parse → t2 → filter → t3 → hash → t4
log "read 3.1 s / parse 4.0 s / filter 0.9 s / hash 18.4 s"
// RESULT: hashing is 80% of the time; re-chunking reads won't help.
```

### 4. What happened in ForenSight

The plan for version 0.9.4 assumed the scan was slow because collectors ran one at a time. Measurement found three bigger causes:

| Host | Total | Where the time really went |
|---|---|---|
| macOS | 155 s | The same 2.33 GB hash database was SHA-256'd **twice = 77 s** |
| Windows VM | 183 s | One module spent **~90 s** indexing the entire disk to open 4 files, reading at **~5 MB/s** from a disk that can do ~394 MB/s |
| Linux VM | 65 s | Mostly a 3.7 GB RAM capture, limited by the USB write speed |

**Our free profiler: the footprint log.** Every run writes `footprint.json`, a timestamped list of everything the tool did. A long **gap** between two entries means a long silent operation right after the first one. A tiny script (`gaps.py`) prints every gap over 2 s. One line, *"66.5s after: opened RAW volume handle"*, pointed straight at the Windows problem. No profiler, no special build, and it works on a real evidence run.

**When gaps weren't enough: split lines.** A gap only appears if the slow code is silent. After the disk reads were fixed, the deleted-file walk still had a 29 s gap, and a gap can't say *what* inside is slow. So the collector now measures its own phases with cheap `Stopwatch.GetTimestamp()` differences and writes one permanent line: read / parse / filter / hash seconds. The line even tells the reader how to interpret it: *"If read is small relative to the total, the walk is CPU-bound, not I/O-bound — re-chunking the read further will not help."* That line revealed hashing was **18.43 s of a 23.26 s walk**.

**The order of fixes followed the theory**: first stop duplicate work, then stop indexing the whole disk for single files and read fast where the whole table is needed, and only *then* add parallel collectors. Final results:

| Fix | Speed-up |
|---|---|
| Directory walk instead of full index (osmetrics) | 97 s → ~20 s (**~4.9×**) |
| Same fix, one-file Document Text | 66 s → 12 s (**5.5×**) |
| Parallel `vmmap` (macOS) | 19 s → 2.5 s (**7.6×**) |
| **Parallel scheduler** (cap 1 → cap 4) | macOS **1.3×**, Windows **1.27×**, Linux **1.36×** |

**Parallelism was the smallest win.** That's Amdahl's law in practice.

**Declining an optimisation on evidence.** We considered `getattrlistbulk`, a faster macOS directory-listing system call. The walk took ~3 s and ran hidden behind a 14–19 s critical path, so the wall-clock gain would be **zero**, while the cost (native interop, a second code path to keep correct against hostile filenames) was real. Declined, with a written revisit condition: "only if a walk becomes the critical path, measured first."

Rules we relearned: **warm caches lie** (a second run reads from RAM and makes old code look fast — compare cold or not at all), **compare like with like** (same host, same flags), and **a stalled process still looks alive** (check I/O counters, not just "is the PID there").

### 5. System design view

- **Distributed tracing** (OpenTelemetry, Jaeger, Zipkin, Datadog APM) is the system-wide footprint log: every request gets a trace id, every service records timed spans, and you look at the waterfall for the long bar.
- **Golden signals / RED metrics**: Rate, Errors, Duration per endpoint; **p95/p99 latency**, not the average (the average hides the slow users).
- **Critical path in a request**: if a page calls 5 services one after another, total latency is the sum. Calling them in parallel makes it the slowest one. Caching the slowest one shortens the critical path itself.
- **Capacity planning** uses Amdahl's thinking: find the single serial component (one primary database, one global lock) before buying more machines.

### 6. Web development view (Node/Express + React)

- **Backend**: add timing middleware (`res.on("finish")` logs duration per route), use `EXPLAIN ANALYZE` on slow SQL, run `clinic.js` or `node --prof` for CPU profiles, and look for long gaps in your structured logs — exactly our `gaps.py` trick.
- **Frontend**: the browser DevTools **Performance** panel (long tasks over 50 ms), the **Network** waterfall (sequential requests, big files), **Lighthouse** and Core Web Vitals (LCP, INP, CLS). The React DevTools **Profiler** shows which components re-render and how long they take.
- **Server-Timing header**: the backend can send `Server-Timing: db;dur=53, render;dur=12` and the browser DevTools shows it: a permanent "split line" for every request.
- Difference: in ForenSight the slow parts were **disk I/O and CPU** on one machine. In web apps they are usually **network round-trips and database queries** across machines. The method is the same.

### 7. Alternatives we could have used

- **A sampling profiler** (dotnet-trace, PerfView). Powerful, but it needs to be attached on the target machine and doesn't ship with every run. The footprint log is always on, even on a customer's evidence run.
- **Build the scheduler first, as originally planned.** The plan itself predicted only ~170 s → ~120 s on Windows. Measuring first reordered the work and got to 63 s.

### 8. Remember this

> **Profile, fix the biggest measured cost, profile again.** Look at the critical path, not the total. Parallelism can't shorten one long bar — only fixing the bar can.

## Chapter 12 — Don't do the same work twice: memoization and cache scope

### 1. The problem in plain words

The cheapest work is work you don't do. **Memoization** means caching the result of an expensive computation so the next caller reuses it. Chapter 5 covered the *concurrency* side (one build even when many threads ask at once). This chapter is about the *design* side:

- **What to cache**: expensive, repeated, deterministic results.
- **Cache scope (lifetime)**: how long a cached value stays valid. Per request? Per session? Forever?
- **Invalidation**: when does the cached value become wrong? There's a famous line: *"There are only two hard things in computer science: cache invalidation and naming things."*

A cache with the wrong scope is not a performance feature; it is **a correctness bug wearing a disguise**.

A related trick: **overlap work that uses different resources**. If job A reads disk 1 and job B reads disk 2, running them at the same time is nearly free.

### 2. Where you meet it in real development

- **Per-request memoization**: a GraphQL resolver asks for the same user 30 times in one query → DataLoader batches and caches per request.
- **Session cache**: a user's permissions loaded once at login, refreshed on role change.
- **Global cache with TTL**: a product catalogue cached for 5 minutes.
- **Wrong scope bug**: caching "user's cart total" globally instead of per user → everyone sees the same total.

### 3. The idea in pseudo-code

```
// WASTE: two analyzers each hash the same 2.33 GB file
analyzerA: digest = sha256(read whole NSRL file)     // 38 s
analyzerB: digest = sha256(read whole NSRL file)     // another 38 s
// RESULT: 77 s of a 155 s scan.

// FIX: compute once per SCAN, start it EARLY, share it
on scan start:
    for each reference file on the USB stick:
        digests[file] = start hashing in background   // overlaps with collection
analyzerA: digest = await digests[NSRL]               // already done or nearly done
analyzerB: digest = await digests[NSRL]               // same task, no second read

// SCOPE: per scan, not per process
cache lifetime = one scan
// WHY: a GUI session runs several scans; a file may move on disk between them.
// Reusing an old disk index could point at clusters that now hold OTHER data.
```

### 4. What happened in ForenSight

**Sidecar hashes once.** On the operator's Mac, two analyzers each computed the SHA-256 of the same 2.33 GB NSRL index on the USB stick: **77 seconds** of a 155-second scan. The hash can't be skipped: it records exactly which reference data this run used, and goes into the report. `SidecarDigests` fixes it in three ways:

1. **Once**: a `ConcurrentDictionary<path, Lazy<Task<string>>>` so the hash runs exactly once (Chapter 5).
2. **Early**: hashing starts **when the scan starts**, on the thread pool, so it overlaps with collection. Collection reads the *suspect's disk*, hashing reads the *USB stick*: different devices, so the overlap is almost free. *"Overlapping work on different resources is the cheapest parallelism there is."*
3. **Per scan**: a GUI session can run several scans, and each must record its own input digests.

**One `$MFT` index per scan.** Seven Windows modules each rebuilt the full disk index (Chapter 5). The memo lives in `ScanMemo`, which belongs to one scan. Why not keep it for the whole app session? Because between two scans, files on a live disk move. An index kept across scans could name clusters a file has since moved off, and the tool would read **the wrong bytes** and present them as evidence. The scope is the correctness boundary.

**Release memory early.** A related detail in `ScanRunner`: right after storing a collector's results, the code sets `facts = null`. In an `async` method, local variables that live across an `await` become fields of a hidden state-machine object, and the garbage collector can't tell they're no longer needed. Without that line, a 310,000-fact (~760 MB) timeline would stay in memory while the next module ran. On a 4 GB VM that means swapping, and swapping means slow.

### 5. System design view

- **Cache layers**: browser cache → CDN → reverse proxy → application cache (Redis/Memcached) → database buffer pool. Each layer has its own scope and TTL.
- **Cache strategies**: **cache-aside** (app checks cache, falls back to DB, fills cache), **read-through**, **write-through** (write to cache and DB together), **write-behind** (write to cache, flush to DB later).
- **Invalidation**: TTL expiry, explicit delete on write, **versioned keys** (`product:42:v7`, bump the version on change), or event-driven invalidation (a change event clears the key).
- **Eviction**: LRU (least recently used), LFU, size limits — a cache without limits is a memory leak.
- **Content-addressed caching**: cache by a hash of the content (`app.3f9a1c.js`). The content can never be stale because new content gets a new key. Build tools and Docker layers work this way.

### 6. Web development view (Node/Express + React)

- **Express**: `node-cache` or an LRU (`lru-cache`) for per-process caching; Redis for shared caching across instances. Always set a TTL and a size limit.
- **Per-request scope**: **DataLoader** creates a new cache per request, which avoids leaking one user's data to another and avoids stale data across requests — the same "scope = correctness" idea as our per-scan memo.
- **HTTP caching**: `Cache-Control: max-age=31536000, immutable` for hashed static files; `ETag` + `If-None-Match` so the server can answer `304 Not Modified` without resending.
- **React**: `useMemo` caches a computed value until its dependencies change (scope = the component instance + dependency array). React Query caches server data with `staleTime` and invalidates it after a mutation (`queryClient.invalidateQueries(["cart"])`).
- **Overlap independent work**: start independent fetches together (`Promise.all([getUser(), getOrders()])`) instead of awaiting them one after another — the frontend version of hashing the USB stick while collecting from the disk.

### 7. Alternatives we could have used

- **Ship pre-computed digests next to each hash set.** Faster, but then the report would record what a file *claimed* its hash was, not what this run actually read. For evidence, we measure.
- **Cache digests across scans in the process.** Saves time in long GUI sessions, but the operator could swap the USB stick's contents between scans. Per scan is the honest scope.
- **Hash lazily when an analyzer first asks.** Correct, but then the hashing sits on the critical path at the end. Starting early hides it behind collection.

### 8. Remember this

> **Don't do work twice, start unavoidable work early, and give every cache a scope you can defend.** If the underlying data can change, the cache's lifetime must end before it does.

## Chapter 13 — Targeted lookup instead of a full scan

### 1. The problem in plain words

To find a few items, don't process everything. A **full scan** reads every record; a **targeted lookup** uses an index or structure to jump straight to what you need. In databases this is the difference between a **table scan** (read every row) and an **index seek** (walk a B-tree to the row).

A full scan is sometimes right (when you really need most of the data). The bug is doing a full scan to answer a question about 4 items.

Two important follow-ups:

- **Fallback safety**: a fast path that might not handle every case must **fall back** to the slow-but-complete path when unsure, not guess.
- **Stray calls**: once you have a cheap route, **find every caller of the expensive one**. One leftover call can undo the whole optimisation.

### 2. Where you meet it in real development

- **SQL without an index**: `SELECT * FROM orders WHERE email = ?` on 50 million rows does a full table scan for every login.
- **Loading all records into memory to filter**: `users = getAll(); users.find(u => u.id == 42)`.
- **Recomputing a whole report** to update one number, instead of updating incrementally.
- **Searching every file** for a config value instead of reading the known config path.

### 3. The idea in pseudo-code

```
// SLOW: index every file on a 118 GB disk to open 4 files
index = {}
for each of 353,000 file records on the volume:     // 66.5 s reading + 26.4 s parsing
    index[path of record] = record
open index["C:\Windows\System32\config\SOFTWARE"]
// RESULT: 93 seconds to answer 4 questions.

// FAST: walk the directory tree like "cd" does
record = root directory
for each part in "Windows\System32\config\SOFTWARE":
    record = look up part in record's directory index (a B+-tree)
// RESULT: a few dozen records read instead of 353,000.

// SAFE: three outcomes, not two
result = tryWalk(path)
if result is FOUND:              use it
if result is NOT FOUND:          trust it — the file really isn't there
if result is "I DON'T UNDERSTAND THIS STRUCTURE":
                                 fall back to the full index (slow but complete)
```

### 4. What happened in ForenSight

**The 93-second lookup.** The `osmetrics` module needs 3–4 Windows registry hives (`SYSTEM`, `SOFTWARE`, `NTUSER.DAT`). Windows keeps these files locked, so we read them straight off the raw disk. To find a file's record, the raw reader built a path index of **every record on the volume**: 66.5 s reading the `$MFT` (very slowly — see Chapter 14) plus 26.4 s parsing. All that to open four files.

**The fix** does what `dir` does: start at the root directory (record 5), read its `$I30` index (NTFS's B+-tree of file names), find the next path component, go down, repeat. Result: **osmetrics 97 s → 22 s**, one-file Document Text **66 s → 12 s**, identical facts.

**Safe by design.** The walk is strictly a speed change: *any structural doubt falls back to the old full index*. It has **three outcomes**: `Resolved`, `NotFound` (a clean, trustworthy miss) and `StructuralFailure` (a shape we don't parse → fall back). Hostile or corrupt disk data can make the walk throw; that also becomes a fallback, never a crash. And if a full index already exists for this scan, the reader uses that instead (a dictionary lookup beats a walk).

**The bug collapsing two outcomes caused.** A real-host test on the CI runners checks that the walk and the full index find the **same** record for several system files. On a busy CI runner, the `System32` directory's index had spilled into extension records (an `$ATTRIBUTE_LIST`), which a fresh VM never produced. The walk correctly fell back, but a debug hook reported the fallback as "not found", so the test couldn't tell a safe fallback from a wrong answer. The fix returned the full three-way outcome and taught the walk to follow attribute lists.

**The stray call.** With osmetrics fast, `windows.artifacts` became the slowest module. A footprint gap pointed at `PageHibernationFilesCollector`, which called `EntryIndex(...)` **up front "just to check index health"** before looking up 2–4 files in the root folder. That one call always built the full index, bypassing the walk: ~30 s on every run. Switching it to the walk-first lookup per file took **windows.artifacts 74 s → ~45 s**, and the whole Windows quick scan **110 s → 63 s**. *Once you have a cheap route, grep for every caller of the expensive one.*

### 5. System design view

- **Indexes are the core trade-off of data systems**: faster reads, slower writes, more storage. Choose them from your real query patterns.
- **Search systems** (Elasticsearch, OpenSearch) are giant inverted indexes, so "find documents containing X" never scans every document.
- **Partition pruning**: a table partitioned by month lets a query for "last week" skip every other partition.
- **Bloom filters**: a tiny structure that answers "definitely not here" quickly, so systems like Cassandra and RocksDB skip files that can't contain a key.
- **Graceful fallback**: a recommendation service with a fast cache path and a slow full-compute path — when the cache result looks incomplete, it falls back rather than returning wrong data.

### 6. Web development view (Node/Express + React)

- **Postgres**: run `EXPLAIN ANALYZE`. "Seq Scan" on a big table for a selective query means you need an index (`CREATE INDEX ON orders (email)`). For `WHERE status = 'open' AND created_at > ...` use a composite index in the right column order.
- **Don't fetch everything to filter in JavaScript**: push filters, limits and joins into the SQL query. ORMs make it easy to accidentally load whole tables, and to cause **N+1 queries** (one query per row in a loop) — use eager loading or a single join.
- **Frontend**: don't download the full product list to find one product; call `GET /products/42`. Don't filter 50,000 rows client-side if the server can.
- **The "stray expensive call"** in web code: an endpoint optimised with a cache, but a middleware still calls the slow `getAllPermissions()` on every request "just to check". Search for every caller.

### 7. Alternatives we could have used

- **Make the full index faster** instead of avoiding it. We did that too (Chapter 14), because Lab mode and deleted-file recovery really do need the whole table. But no full scan is as fast as reading a few dozen records.
- **Cache the full index on disk between runs.** Forbidden — the tool may not write to the suspect's machine — and also stale-prone (Chapter 12).
- **Use the Windows file API with backup privileges** to open locked files. It goes through the OS and can update access timestamps; raw reads are the forensically safe route.

### 8. Remember this

> **Don't scan everything to find a few things. Make the fast path fall back when unsure, keep "not found" and "don't know" as separate answers, and hunt down every remaining caller of the slow path.**

## Chapter 14 — Batching I/O: few big reads beat many small ones

### 1. The problem in plain words

Every I/O operation (disk read, network request, database query, system call) has a **fixed overhead** plus a cost per byte:

```
time for one read of B bytes  ≈  L (fixed overhead)  +  B / bandwidth
```

When `B` is small, the fixed overhead dominates and throughput collapses. The fix is **batching**: fewer, larger operations. But bigger isn't always better: past a certain size the gains flatten (or even drop), and memory use grows. You want the **knee of the curve**: the smallest size that's already in the fast zone.

A **buffer** is the usual tool: read one big block into memory, then serve many small reads from it.

### 2. Where you meet it in real development

- **N+1 queries**: 1,000 queries of one row each vs one query of 1,000 rows. Each query pays a network round-trip.
- **Bulk inserts**: inserting 100,000 rows one `INSERT` at a time vs a multi-row insert or `COPY`.
- **HTTP**: 200 tiny API calls on page load vs one batched call.
- **Logging**: writing each log line straight to disk vs buffering and flushing every few hundred milliseconds.
- **Kafka producers** batch messages (`linger.ms`, `batch.size`) for exactly this reason.

### 3. The idea in pseudo-code

```
// SLOW: one device read per 1 KiB record
for each of 887,000 records:
    seek to record position
    read 1 KiB                    // ~83 µs each, nearly all of it fixed overhead
// RESULT: about 12 MB/s, even reading in order. Add seeks → ~5 MB/s measured.

// FAST: read 4 MiB chunks, slice records out of memory
for each 4 MiB chunk of the table:
    read 4 MiB in one call         // ~10 ms, mostly real transfer
    for each 1 KiB slot in the chunk:
        parse it straight from the buffer   // no device call at all
// RESULT: 908 MB read in about 3 seconds.
```

### 4. What happened in ForenSight

We measured raw sequential reads of the Windows VM's disk (`\\.\C:`) at different sizes. This table is recorded right in the source code (`MftDeletedCollector.cs`):

| Read size | Throughput | Time per read |
|---|---|---|
| 1 KiB | 12.4 MB/s | ≈ 83 µs |
| 64 KiB | 193.7 MB/s | ≈ 338 µs |
| 1 MiB | 394.3 MB/s | ≈ 2.7 ms |
| 8 MiB | 308.1 MB/s | ≈ 27 ms |

Read the first row carefully: transferring 1 KiB at ~400 MB/s takes about 2.6 µs, yet the read took ~83 µs. That's roughly **30× overhead**. Any code that reads one 1 KiB record per call is capped near 12 MB/s.

Row four is interesting: **8 MiB was slower than 1 MiB**. The simple formula predicts a flat line, not a drop. We didn't investigate why (likely the virtual disk splitting big requests, or memory-copy costs). The engineering answer is the same either way: pick the knee, not the maximum. ForenSight uses **4 MiB chunks**: inside the fast zone, with bounded memory however big the disk is.

**The deleted-file walk** used to do one seek plus one 1 KiB read per record: **29 s** on a 353,000-record disk. Switching to 4 MiB chunks made the read **908 MB in ~3 s**. One subtle edge case: a record could straddle two chunks. In production it never does (1,024 and 4,096 both divide 4 MiB evenly), but the general carry-over code is what ships, so a test forces an odd chunk size to exercise it.

**Content hashing** had the same problem one level down: it read **one 4 KiB cluster per call**, with a fresh array each time. It now reads up to 4 MiB per call into a reused buffer (`ReadInto` with a caller-supplied `Span<byte>`, no allocation) — and Chapter 15 tells the regression that came with it.

**Queue depth.** For storage, `throughput ≈ requests in flight / latency` (Little's law). An SSD has many internal queues, so a few parallel readers help. An HDD has one head, so parallel readers force seeks and can be slower than one. That's why the scheduler checks for a spinning disk (Chapter 6) and hashing uses only **4** parallel workers.

### 5. System design view

- **Batching is everywhere in high-throughput systems**: Kafka producer batches, database group commit, TCP's Nagle algorithm, GPU batch inference, bulk APIs (`/batch` endpoints).
- **Batching trades latency for throughput**: waiting to fill a batch delays the first item. Systems use "send when the batch is full **or** after X ms, whichever comes first".
- **Chunk sizes for storage**: object stores (S3 multipart upload: 5 MB–5 GB parts), HDFS blocks (128 MB), database pages (8 KB in Postgres) are all chosen from this same overhead-vs-memory curve.
- **Read-ahead**: OSes and databases prefetch the next blocks when they detect sequential reads.

### 6. Web development view (Node/Express + React)

- **N+1 is the web's 1-KiB-read problem**: `for (order of orders) await db.getCustomer(order.customerId)` makes one round-trip per order. Use `WHERE id = ANY($1)` with all ids, a join, or DataLoader to batch.
- **Bulk writes**: `INSERT INTO t VALUES (...), (...), (...)` or `COPY` with `pg-copy-streams`; `insertMany` in MongoDB.
- **Streams in Node**: `fs.createReadStream(file, { highWaterMark: 1024 * 1024 })` sets the chunk size. The default is 64 KiB; for big sequential reads, bigger chunks can help — measure.
- **Frontend**: bundle many small JS files into a few chunks (Vite/Rollup), use HTTP/2 multiplexing, use image sprites or icon fonts, and batch analytics events instead of sending one request per click (`navigator.sendBeacon` with a queue).

### 7. Alternatives we could have used

- **Asynchronous overlapped I/O** (several reads in flight at once). Industrial `$MFT` tools do this. We reached 3 s for 908 MB with big synchronous chunks, so the extra complexity isn't justified yet. It's the documented next step if a huge server volume puts the read back on the critical path.
- **Read the whole table into memory at once.** Fast, but memory would grow with disk size; a multi-GB `$MFT` on a 4 GB machine would swap. Chunks keep memory bounded.
- **Pick the fastest measured size (1 MiB) exactly.** 4 MiB sits in the same fast plateau and divides cleanly by both record sizes, which keeps the chunk-boundary logic simple.

### 8. Remember this

> **Every I/O call has a fixed toll. Pay it fewer times.** Batch up to the knee of the curve, keep memory bounded, and measure the curve on real hardware instead of assuming "bigger is faster".

## Chapter 15 — Leaky abstractions: the short-read bug and the alignment regression

### 1. The problem in plain words

An **abstraction** hides details: "a stream of bytes", "a file", "an HTTP client". A **leaky abstraction** is when a hidden detail still affects you. Joel Spolsky's *Law of Leaky Abstractions*: "All non-trivial abstractions, to some degree, are leaky."

Two leaks bit us, and both are common:

1. **Short reads.** `Stream.Read(buffer, count)` is **allowed to return fewer bytes than you asked for**. That's legal, not an error. A buffering wrapper that gets a short read just accepts it. If the inner stream *always* returns short reads, the buffer never fills, and every small read turns back into a device read. **Nothing errors. It's just slow.**
2. **Alignment.** When you read a raw disk directly (bypassing the OS cache), the device works in **sectors** (512 or 4,096 bytes). Offsets and lengths must be **multiples of the sector size**. An unaligned read fails. Code can be aligned *by accident* for a long time, until a real file has an odd size.

The danger multiplies when the code **catches errors and degrades gracefully**: a systematic bug turns into silent missing data.

### 2. Where you meet it in real development

- **TCP sockets**: `socket.read(1000)` can return 300 bytes. Code that assumes one `read` = one message breaks under load or over slow networks. Every protocol needs framing (length prefix, delimiter).
- **`fs.read` in Node** can return fewer bytes than requested; code that ignores `bytesRead` reads garbage at the end of the buffer.
- **ORMs**: "just objects" until lazy loading silently fires 500 queries (N+1).
- **Floating point**: "just numbers" until `0.1 + 0.2 !== 0.3` breaks a money calculation.
- **Memory alignment** in C/Rust/SIMD code, and **page alignment** for `O_DIRECT` I/O on Linux.

### 3. The idea in pseudo-code

```
// SHORT-READ BUG: the inner stream stops at every fragment boundary
function read(buffer, count):
    find the fragment containing the current position
    return read min(count, bytes left in THIS fragment)   // stops at the boundary
// The 1 MiB buffer above asks for 1 MiB, gets one fragment (maybe 4 KiB),
// and comes back on the very next small read.
// RESULT: one device read per fragment instead of per MiB. Slow, no error.

// FIX: keep reading across fragments until the request is satisfied
function read(buffer, count):
    total = 0
    while total < count and not at end:
        n = read from current fragment (sector-aligned)
        total += n
    return total

// ALIGNMENT BUG: the last read of a file asks for an odd length
readLength = min(4 MiB, bytesRemaining)    // tail of an 80,787-byte file → odd length
read(offset, readLength)                    // raw device rejects it
catch error → return 0                      // "degrade gracefully"
// RESULT: the file silently gets NO hash. 2,648 of 5,270 files lost their hash.

// FIX: always read WHOLE clusters at cluster-aligned offsets, use only the bytes you need
readLength = wholeClusters × clusterSize            // always sector-aligned
got = read(clusterAlignedOffset, readLength)
if got < bytesTheFileNeeds: return "no hash"         // a real failure, counted
hash only the first bytesTheFileNeeds bytes          // slack after the file end never hashed
```

### 4. What happened in ForenSight

**The `RunStream` short-read bug.** The `$MFT` (the table of every file) is itself a file, and on a real disk it's **fragmented** into many pieces ("runs"). We read it through a 1 MiB `BufferedStream` wrapped around a `RunStream` that maps positions to the right run. The buffer was correct. The stream under it returned after the **first run boundary**, capping every read at one run's length — sometimes a single 4 KiB cluster. `BufferedStream` asked for 1 MiB, got 4 KiB, and had to go back to the device on the next read. Result: the ~5 MB/s `$MFT` read we measured.

How it was found matters: *"confirmed by instrumenting a counting Stream in place of the volume handle — a single-run synthetic `$MFT` already got clean 1 MiB reads."* A test fixture with an unfragmented table **could never show the bug**. Only the real, fragmented one did. The fix loops across runs inside one `Read` call. `windows.artifacts.lab` went **306 s → 173 s**.

**The alignment regression.** When we sped up content hashing (Chapter 14), the first real-VM run changed the hash tally from *"5,270 read back, 0 failed"* to **"2,622 read back, 2,648 failed"**. All unit tests had passed.

The cause: the read length was `min(chunk size, bytes remaining)`. For any file whose size isn't a multiple of 512, the **last read** asked for an unaligned length (for example, the tail of an 80,787-byte file). The raw device rejected it. `RawVolume.ReadInto`'s catch-and-degrade turned the error into "0 bytes read", and the file quietly got **no hash**. The old code had been aligned *by accident*, because it always read whole clusters.

The fix reads **whole clusters at cluster-aligned offsets** and hashes only the bytes the file actually owns, so the digest is unchanged. It returns "no hash" rather than a partial hash, because **a wrong hash is worse than none**: a partial digest would match nothing and look like a real answer.

**The test double that enforces the real contract.** `SectorAlignmentEnforcingStream` wraps a test volume and **throws on any unaligned offset or length**, exactly like a real raw device. The fix was reverted locally to confirm the new odd-size tests fail with the real-host symptom, then restored. That turned a bug only a real VM could reveal into one the unit suite catches.

**How it was caught**: by comparing a **tally** from the real host (5,270 vs 2,622). The symptom was silence — the catch-and-degrade design (right for hostile evidence) hid a systematic bug. Counts in the output are what made it visible.

### 5. System design view

- **Every network boundary is a leaky abstraction**: the "fallacies of distributed computing" (the network is reliable, latency is zero, bandwidth is infinite...) are a list of leaks. Design for partial failure, retries, timeouts and duplicates.
- **Silent degradation needs metrics**: if a service "gracefully" returns defaults on error, add a counter for how often it happens and alert on spikes. Our hash tally was that counter.
- **Contract tests**: when you depend on a service or device with strict rules, test against a fake that **enforces** those rules (Pact for API contracts, LocalStack for AWS behaviour), not a fake that accepts anything.

### 6. Web development view (Node/Express + React)

- **Streams**: when parsing a binary or line-based protocol in Node, never assume one `data` event = one message. Accumulate chunks and split on your delimiter (or use `readline`, or a length-prefixed parser).
- **`fs.read`**: always use the returned `bytesRead`, not the buffer length.
- **Silent `catch` blocks**: `try { ... } catch { return null }` in an API handler can turn a systematic bug (wrong config, expired key) into "some users see empty data". Log it with a counter, and alert when the rate jumps.
- **Mocks that are too forgiving**: a mocked API that never returns 429 or a 2-second delay will never reveal your retry bugs. Use MSW (Mock Service Worker) handlers that can return errors and delays like the real service.
- **Money**: never use floating point for currency in JavaScript; store integer paise/cents or use a decimal library.

### 7. Alternatives we could have used

- **Don't catch read errors; let them throw.** Then one bad sector on a suspect's disk could stop the scan. Catch-and-degrade is right for hostile media; it just needs a **tally** so a systematic failure is visible.
- **Read through the OS file cache instead of raw**: no alignment rules, but locked files can't be read and access timestamps can change.
- **Pad the tail read to the next sector and trim**: equivalent to reading whole clusters. Whole clusters were simpler because the cluster runs are already known.

### 8. Remember this

> **Read the fine print of every abstraction: "may return fewer bytes", "must be aligned", "may fail silently".** Test against a fake that enforces the real rules, and put counts in your output so silent degradation shows up as a number.

## Chapter 16 — Parallel parse, sequential apply (and stop allocating per item)

### 1. The problem in plain words

When a loop processes many items, part of the work is often **pure** (input in, output out, touches nothing shared) and part is **stateful** (updates shared data structures, where order matters). The pure part can run in parallel safely; the stateful part can't.

The pattern:

```
chunk of N items
   ├─ PARSE  (pure, independent per item)   → in parallel → results[i]
   └─ APPLY  (shared state, order matters)  → one by one over results[0..N)
```

Writing each result into its own slot `results[i]` gives parallel speed **and** deterministic order with no lock (Chapter 7). This is the same idea as **map then reduce**.

Two more performance rules ride along:

- **Parallel overhead is real**: splitting work, scheduling and joining all cost time. Parallelise **big chunks**, not tiny items. One item → don't use `Parallel.For` at all.
- **Allocation is a cost**: creating a new object per item (887,000 small arrays) puts pressure on the garbage collector. Slicing views into one big buffer (`Span<byte>` in C#, `subarray` in JavaScript) avoids it.
- **Each I/O worker needs its own handle**: a file stream has one position; two threads seeking and reading the same stream corrupt each other's reads.

### 2. Where you meet it in real development

- **Log processing**: parse 10 million log lines in parallel, then aggregate counts in one place.
- **Image thumbnails**: decode and resize in parallel, then update the database in order.
- **CSV import**: validate rows in parallel, then insert in a single ordered transaction.
- **Compilers**: parse source files in parallel, then link in order.

### 3. The idea in pseudo-code

```
// SLOW: one thread does everything, plus a new array per record
for each record slot in chunk:
    copy = new byte array of 1 KiB, copy slot into it   // 887,000 allocations
    rec = parse(copy)
    apply rec to directory map and fact list
// RESULT: disk is idle, one CPU core pegged (CPU-bound).

// FAST: parse in parallel from views into the chunk, apply in order
parsed = array of size N
parallel for i in 0..N-1:
    parsed[i] = parse(view of chunk at offset i × 1 KiB)   // pure, no copy, own slot
for i in 0..N-1:                                          // single thread, in order
    if parsed[i] exists: apply parsed[i] to shared state
if N == 1: just parse it directly                         // parallel overhead > the work

// PARALLEL I/O: each worker opens its own read-only stream
parallel for each pending file (max 4 at once):
    stream = this thread's own stream (opened on first use)
    results[i] = hash(file, stream)
dispose every stream afterwards
```

### 4. What happened in ForenSight

After the read fix (Chapter 14), the deleted-file walk read **908 MB in ~3 s**, but the walk still had a **29 s gap**. The split line (Chapter 11) showed why: the disk was now idle and **one core was pegged**. The bottleneck had moved from I/O to CPU. Two changes followed:

1. **No per-record allocation.** `ParseRecord` used to take a fresh `byte[]` copy of every slot — 887,000 allocations on the real host. It now takes a `Span<byte>` sliced from the chunk buffer.
2. **Parallel parse, sequential apply** (`ApplyChunkSlots`): `Parallel.For` writes `parsed[i]`, then a plain loop applies each record to the shared directory dictionary and fact list in order. `ParseRecord` is pure, which is the only reason this is safe. With `count == 1`, `Parallel.For` is skipped entirely, because scheduling one work item costs more than parsing one record. Parallelism is per 4 MiB chunk (4,096 records), which spreads the overhead.

Determinism is tested: three repeated runs over a 6,000-record multi-chunk volume produce identical, identically ordered facts, matching a single-threaded reference.

**Parallel hashing with per-worker streams.** Hashing deleted files' content was 80% of the walk. Now the walk only *queues* files to hash; afterwards they're hashed with `Parallel.For` at `MaxDegreeOfParallelism = 4`. A `ThreadLocal<Stream>` gives **each worker thread its own read-only stream** on the volume (sharing one would interleave seeks and hash the wrong bytes). `trackAllValues: true` lets the `finally` block dispose every stream the pool opened. Results go into `results[i]` and are applied back to each file's fact by index, so output order never depends on which hash finished first. **Hashing: 18.4 s → 3.7 s.**

**A corner cut on purpose, and labelled.** A 200,000-fact safety cap (against hostile input) is checked once per chunk, not per record, so a chunk can overshoot the cap by at most its own records. A `ponytail:` comment records the ceiling and the upgrade path. That's the right way to cut a corner: on purpose, with the limit written down.

**Concurrency as the whole fix (`vmmap`).** On macOS, the RAM module runs `vmmap` on the top 5 processes, 3–5 s each, one after another. Each is an independent wait on a separate child process, so they now run concurrently, writing into `slots[i]`: **19 s → 2.5 s**. Here concurrency helps a lot because the work is five independent *waits*, not five competitors for one disk.

### 5. System design view

- **MapReduce / Spark**: map (parallel, pure) → shuffle → reduce (aggregate). Exactly parse-then-apply at cluster scale.
- **Pipelines with stages**: a parallel "transform" stage feeding a single-writer "commit" stage is a common design for ingestion systems, because the database writer is the ordered, stateful part.
- **Embarrassingly parallel work** (independent items) scales nearly linearly across machines; work with shared state needs partitioning or a single writer.
- **Connection-per-worker**: each worker gets its own DB connection from a pool, just like our per-thread streams.

### 6. Web development view (Node/Express + React)

- **Node worker threads**: for CPU-heavy parsing (big CSV, image processing), use a pool such as `piscina`. Workers parse chunks and post results back; the main thread applies them in order. Transfer `ArrayBuffer`s instead of copying them for zero-copy hand-off.
- **Avoid per-item allocation in hot loops**: reuse buffers, use `Buffer.subarray()` (a view, not a copy) instead of `Buffer.slice` copies in older code, and avoid building huge intermediate arrays with chained `.map().filter().map()` on millions of items.
- **Browser**: parse a large file in a **Web Worker**, then send the parsed result to the main thread to render. The main thread is the "sequential apply" stage.
- **Async I/O fan-out**: `Promise.all` over independent API calls, with results kept in input order — the `vmmap` win.

### 7. Alternatives we could have used

- **Parallelise the whole loop, including apply, with locks.** The apply step updates a shared dictionary and an ordered list; locking every update would serialise it anyway and make order non-deterministic.
- **PLINQ (`AsParallel().AsOrdered()`)**: shorter to write, but less control over chunking and allocation in a hot path we were measuring.
- **Unbounded parallel hashing**: more threads would just queue on one disk. Four keeps the queue fed without thrashing.

### 8. Remember this

> **Split pure work from stateful work. Run the pure part in parallel into numbered slots, apply in order on one thread.** Parallelise big chunks, not tiny items, and give every I/O worker its own handle.

## Chapter 17 — Chunked transactions: throughput vs reader latency

### 1. The problem in plain words

When a writer holds a lock for a long time, every reader waits. If you insert 310,000 rows in **one** transaction under one lock, any reader (for example, a UI asking for live counts) is frozen until the whole insert finishes.

There's a trade-off:

- **Bigger batches** → higher **throughput** (fewer commits, less overhead).
- **Smaller batches** → lower **reader latency** (the lock is released more often, readers slip in between).

The answer is usually **chunking**: commit in medium-sized pieces and release the lock between them, so readers get a turn.

### 2. Where you meet it in real development

- **Big database migrations**: updating 50 million rows in one statement locks the table for an hour. Teams update in batches of 10,000 with short pauses.
- **Deleting old data**: `DELETE FROM logs WHERE created_at < ...` on millions of rows blocks other queries; batch it.
- **Bulk imports while the app is live**: import in chunks so users' queries aren't stuck behind it.
- **Game loops / UIs**: do heavy work in slices so each frame still renders on time.

### 3. The idea in pseudo-code

```
// FREEZES READERS: one giant locked transaction
lock (storeGate) {
    begin transaction
    insert all 310,000 facts          // several seconds
    commit
}
// Meanwhile the GUI polls "how many facts so far?" every 400 ms → blocked the whole time.
// RESULT: the live scan screen freezes during big inserts.

// FIX: chunks of 2,000 rows, release the lock between chunks
while more facts:
    lock (storeGate) {
        begin transaction
        insert up to 2,000 facts
        commit
    }                                 // lock released here → the GUI's poll can run
```

### 4. What happened in ForenSight

The fact store is an **in-memory SQLite database**. A single SQLite connection isn't thread-safe, and an in-memory database can't be opened from a second connection, so **every** statement goes through one lock. The GUI polls `GroupCounts()` about every 400 ms while collectors insert. The Windows `$MFT` timeline can deliver 310,000 rows at once.

`EphemeralFactStore.AddRange` therefore commits in **2,000-row chunks**: take the lock, open a transaction, prepare the insert statement once, insert up to 2,000 rows, commit, release the lock. Between chunks, the GUI's read gets in. It's a deliberate trade between throughput (bigger transactions) and reader latency (shorter lock hold times).

A `ponytail:` note in the plan records a known remaining cost: JSON serialisation of each fact happens inside the lock, which is contention that could be moved out "only if it shows up on the critical path". Measured first, as always.

Chapter 10 told how we *tested* this property: a test seam (`AfterChunkCommitted`) fires at each chunk boundary, and a read from a real second thread must succeed there.

### 5. System design view

- **Lock granularity**: table locks vs row locks vs MVCC (multi-version concurrency control). Postgres and MySQL InnoDB use MVCC so readers don't block writers at all: readers see a consistent snapshot while the writer works.
- **Online schema migrations**: tools like `gh-ost`, `pt-online-schema-change` and batched backfills exist to avoid long locks on production tables.
- **CQRS**: separate the write model from a read model (a replica or a projection), so heavy writes never block dashboards.
- **Batch size as a tuning knob**: Kafka consumers, ETL jobs and bulk APIs all expose "batch size" because the right value depends on the latency you can tolerate.

### 6. Web development view (Node/Express + React)

- **Batched backfills in Postgres**: loop `UPDATE ... WHERE id BETWEEN $1 AND $2` in chunks of a few thousand, committing each, instead of one giant `UPDATE`.
- **Node's event loop is a single "lock"**: a loop that processes 300,000 items synchronously blocks every other request. Process in chunks and yield between them with `await setImmediate()` (from `timers/promises`) so other requests get a turn — the same idea as releasing our lock every 2,000 rows.
- **Browser**: rendering 10,000 items in one synchronous pass freezes the page. Chunk with `requestIdleCallback`/`setTimeout`, or the newer `scheduler.yield()`. Chapter 23 shows how our report does it.
- **SQLite in Node** (`better-sqlite3`): wrap bulk inserts in a transaction for speed, but chunk them if other reads share the connection.

### 7. Alternatives we could have used

- **One transaction per fact**: no long lock, but tens of thousands of commits are very slow.
- **A second read-only connection**: an in-memory SQLite database can't be shared that way (a shared-cache or WAL file-based database could, but the store must stay ephemeral and off the target disk).
- **Readers skip the lock and read a cached count**: possible for counts, but the GUI also reads real rows for the live table. Chunking fixed both with one change.

### 8. Remember this

> **Long-held locks turn throughput into frozen readers. Commit in chunks and release between them** — pick the chunk size from the reader latency you can accept.


# Part III — Frontend & GUI Responsiveness

ForenSight has two front-ends: the **desktop GUI** (Avalonia, C#) that shows a live scan, and the **HTML report** (Vite, Tailwind, Chart.js) that the investigator reads afterwards. Both had lag problems: a GUI that beachballed for the entire scan, and a 177 MB report the browser offered to kill. This Part covers how we fixed them. Almost every idea here applies directly to React apps.

## Chapter 18 — Keep the UI thread free

### 1. The problem in plain words

Every UI framework — Avalonia, WPF, Android, iOS, and the browser — has **one UI thread** (the browser calls it the **main thread**). Everything visual happens there: layout, drawing, handling clicks and key presses. It runs a loop that takes one job at a time from a queue.

Two rules follow:

1. **Never do slow work on the UI thread.** While it's busy, nothing repaints and no click is handled. The app "freezes" (beachball on macOS, "Not Responding" on Windows, janky scrolling in the browser).
2. **Only the UI thread may touch UI objects.** Background threads must hand results back to the UI thread (**marshalling**: `Dispatcher.UIThread.Post` in Avalonia, `runOnUiThread` in Android, `postMessage` from a Web Worker).

A subtle third rule: when a background job finishes, **the world may have changed** while it ran (the user started a new scan, navigated away). Check that the result still applies before showing it. That's a **staleness guard**.

### 2. Where you meet it in real development

- **A desktop app** that exports a PDF on the button-click handler: the window freezes until the export is done.
- **A React page** that sorts 50,000 rows inside a component render: typing in the search box lags.
- **A mobile app** reading a large JSON file on the main thread: Android shows "App Not Responding".
- **Stale results**: the user opens profile A, then quickly profile B; A's slow request finishes last and shows A's data on B's page.

### 3. The idea in pseudo-code

```
// FROZEN: the scan runs on the UI thread
onStartClicked():
    runScan()                    // 2 minutes; window is dead the whole time

// RESPONSIVE: run off the UI thread, show results on it
onStartClicked():
    await runInBackground(runScan)    // UI thread stays free to repaint and handle clicks

// HEAVY READ + STALENESS GUARD
refreshCounts():
    storeAtStart = currentStore
    counts = await runInBackground(() => storeAtStart.groupCounts())
    postToUiThread(() => {
        if (currentStore != storeAtStart) return     // a new scan started meanwhile → drop it
        show counts
    })

// BROWSER: let the click paint BEFORE doing the heavy build
onNavigate(view):
    highlight the clicked item in the sidebar
    nextFrame(() => setTimeout(() => buildView(view), 0))   // build runs AFTER the paint
// RESULT: the click responds instantly; the content appears a moment later.
```

### 4. What happened in ForenSight

**GUI.** The live scan screen follows three rules (from `LiveScanViewModel.cs`):

1. **The scan runs off the UI thread**: `await Task.Run(() => ScanRunner.RunAsync(...))`.
2. **Progress is pulled, not pushed** (Chapter 19).
3. **Heavy reads go to the thread pool and come back.** `RefreshActivity` runs `store.GroupCounts()` in `Task.Run`, then posts the result to the UI thread with a staleness guard: if a new scan swapped in a new store meanwhile, the old result is dropped.

**Report.** In the browser, clicking a big module in the sidebar used to look like *nothing happened* for a moment, because the view was built synchronously in the click handler, before the browser could paint the new selection. The router now **paints first, builds second**. A `requestAnimationFrame` callback runs *before* the next paint, so the build is handed to a `setTimeout(…, 0)` from inside it, which lands *after* the paint. The code comment: *"An unbuilt view is briefly empty (one frame plus its build), which is far better than the click appearing to do nothing."* Rapid clicks cancel the previous pending frame and timer, and `ensureBuilt` is idempotent, so an already-built view does nothing.

### 5. System design view

The UI-thread rule is the same as **"never block the request path"** in backends:

- An API request shouldn't generate a 200-page PDF inline. It enqueues a job, returns `202 Accepted` with a job id, and the client polls or gets a webhook/WebSocket message when it's done.
- **Async processing with a queue** (SQS, RabbitMQ, BullMQ) moves heavy work to workers, keeping the request path fast.
- **Staleness** at system scale is handled with **versions/ETags**: a client update says "I'm editing version 7", and the server rejects it if the record is now version 8 (optimistic concurrency).

### 6. Web development view (Node/Express + React)

- **React**: never do heavy work directly in render. Memoise expensive derived data with `useMemo`; move truly heavy computation (parsing big files, complex filtering) into a **Web Worker** (Comlink makes this easy).
- **React 18 concurrent features**: `useTransition` marks an update as low-priority, so typing stays responsive while a big list re-renders; `useDeferredValue` lets the list lag slightly behind the input.
- **Staleness guard in React**: in `useEffect`, set `let cancelled = false`, check it before `setState`, and set it to `true` in the cleanup; or use an `AbortController`. React Query does this for you.
- **Paint before heavy work**: show a skeleton or spinner immediately, then load. `startTransition` or a `setTimeout(0)` after a state change gives the browser a chance to paint first.
- **Node**: the event loop is the backend's "UI thread". Long synchronous work (a big `JSON.stringify`, a sync crypto call, a giant loop) blocks every user. Use worker threads or a job queue.

### 7. Alternatives we could have used

- **`async` everywhere without `Task.Run`**: wouldn't help, because the scan's work is mostly CPU, which `async` alone doesn't move off the UI thread (Chapter 1).
- **A separate scanner process** talking to the GUI: maximum isolation, but it breaks the "GUI is a thin shell over the same code as the CLI" rule and adds an inter-process channel to secure.
- **Web Workers in the report** for building views: building a view means creating DOM nodes, which only the main thread can do. Workers only help for pure computation.

### 8. Remember this

> **The UI thread is for drawing and reacting, nothing else.** Do heavy work elsewhere, hand results back, drop results that went stale, and let the browser paint before you build.

## Chapter 19 — Push vs pull: taming a firehose of events

### 1. The problem in plain words

Background work often produces far more updates than a human can read. If every update sends a message to the UI thread (**push**), the UI's queue fills faster than it can be drained. The queue is FIFO: an important message ("scan finished!") waits behind thousands of stale counter updates.

There are two ways to get progress on screen:

- **Push**: every event posts a UI update. Low latency per event, but **the cost grows with the event rate**, which you don't control.
- **Pull (polling)**: workers update thread-safe counters; a UI timer reads a **snapshot** every N ms. **The cost is fixed** (1000/N updates per second) whatever the event rate, and the display is at most N ms out of date.

Humans can't read a number that changes more than a few times per second, so polling at 2–10 Hz loses nothing visible. Rare events that must not be lost (like phase changes) can still go through a queue drained on each tick.

Related techniques: **throttling** (at most once per X ms), **debouncing** (only after X ms of quiet), **coalescing** (merge many updates into one), and **capping** lists (keep only the last N entries).

### 2. Where you meet it in real development

- **Stock tickers / crypto prices**: thousands of price ticks per second; the UI redraws a few times per second with the latest value.
- **File upload progress**: the upload library fires an event per network chunk; the progress bar updates at most every 100 ms.
- **Live logs in a CI dashboard**: lines are batched and appended a few times per second; old lines are dropped beyond 10,000.
- **Search-as-you-type**: debounce 300 ms so you don't send a request on every keystroke.
- **Window resize / scroll handlers**: throttled, or the page stutters.

### 3. The idea in pseudo-code

```
// PUSH (BROKEN): one UI message per item processed
on every item processed (≈100,000 times per scan, from worker threads):
    postToUiThread(() => counter.text = itemsProcessed)
// RESULT: 100,000 queued callbacks. The app beachballs, the counter keeps climbing
// for minutes AFTER the scan ended, and "scan finished" is stuck behind the backlog.

// PULL (FIXED): workers only update counters; the UI reads on its own schedule
on every item processed (worker thread):
    atomically add 1 to itemsProcessed           // no UI work at all
    if phase really changed: enqueue phase        // rare, must not be lost

every 400 ms on the UI thread:
    snapshot = progress.snapshot()                // one cheap read
    show snapshot.itemsProcessed
    drain queued phase changes into the log
    update the activity table IN PLACE            // don't rebuild the whole list

// SMOOTHING: no jumpy counter
every 16 ms on the UI thread:
    displayedCount moves a step toward realCount  // eases big jumps, purely cosmetic
```

### 4. What happened in ForenSight

The first live-scan screen pushed a `Dispatcher.UIThread.Post` for every `ProgressBroadcaster.Updated` event, which fires once per item processed: **about 100,000 times in a real scan**. The code comment records what happened: the queued callbacks *"took minutes to drain: the app beachballed and became unscrollable for the whole scan, the artifact counter kept climbing long after the scan had actually finished and written its report, and completion never surfaced because `IsRunning = false` was queued behind that backlog."*

The replacement:

- `ProgressBroadcaster` keeps counters with `Interlocked` and exposes a `Snapshot` any thread can read.
- A **400 ms `DispatcherTimer`** (≈2.5 Hz) runs `PumpUi` on the UI thread: read the snapshot, drain queued phase transitions, refresh the "Running now" strip, and update the activity table **in place** (indexed by module and sub-artifact) instead of rebuilding the collection. Rebuilding would reset the scroll position and fire a storm of change notifications.
- Worker-thread event handlers do **no UI work**. They de-duplicate phase changes (cheap check, then lock only on a real change — Chapter 4) and enqueue the rare real transitions in a `ConcurrentQueue`.
- **The log is rationed**: activity lines at most every **3 s**, and the log list is capped at **500** lines, because it's bound to a non-virtualised list control that would slow down with thousands of items.
- **A 16 ms "odometer" timer** walks the *displayed* count toward the real one, so the counter doesn't jump in 400 ms blocks. It's cosmetic smoothing on the UI thread only, with no extra cross-thread traffic.

The same discipline applies to the **footprint log in the report** (Chapter 21): 27,155 of 32,647 entries were the same line repeated, so repeats are coalesced into first + last + a count.

### 5. System design view

- **Backpressure**: when consumers can't keep up, producers must slow down, drop, or batch. Reactive Streams, gRPC flow control and TCP windows all implement it.
- **Sampling and aggregation for metrics**: services don't send every event to the monitoring system; they aggregate counters and histograms and send them every 10–60 s (Prometheus scrapes on a schedule — that's pull).
- **Push vs pull at system scale**: Prometheus **pulls** metrics; StatsD **pushes**. WebSockets push to clients; polling pulls. Pull caps the load on the receiver; push gives lower latency.
- **Conflation**: market-data systems keep only the latest price per symbol in the outbound queue, so a slow client gets fresh data instead of a growing backlog of old ticks.

### 6. Web development view (Node/Express + React)

- **WebSocket/SSE progress**: don't emit a socket message per processed row. Throttle on the server (`lodash.throttle`, or emit on a 250 ms interval with the latest totals).
- **React re-renders**: calling `setState` 10,000 times per second will make React re-render constantly. Keep the fast-changing value in a `useRef` (no re-render), and copy it into state on a `setInterval` or `requestAnimationFrame` tick — exactly our snapshot + timer.
- **Debounce/throttle inputs**: debounce search (`useDebounce`), throttle scroll and resize handlers, or use `IntersectionObserver` instead of scroll handlers.
- **Cap lists**: a live log view should keep the last N lines (`setLines(l => [...l, ...newLines].slice(-500))`) or use a virtualised list.
- **Update in place, keep keys stable**: replacing the whole array with new objects every tick makes React re-create rows. Keep stable `key`s and only change the items that changed.
- **Animated counters**: animate the displayed value with `requestAnimationFrame` toward the real one, like our odometer.

### 7. Alternatives we could have used

- **Throttle the push** (post at most every 100 ms from the workers). Better than pushing everything, but it still crosses threads from many collectors and needs care to always deliver the last update. Pulling a snapshot is simpler and naturally "latest wins".
- **A virtualised log list** instead of capping at 500 lines. More complex, and the full log already lives in the footprint file; the on-screen log only needs recent lines.
- **Show only a spinner, no counters.** Simpler, but the operator needs proof the scan is moving. (The product rule is: no fake percentages, but real counters are good.)

### 8. Remember this

> **Don't let the event rate set your UI's workload. Workers update counters; the UI pulls a snapshot on a timer.** Queue only the rare events that must not be lost, cap lists, and update in place.

## Chapter 20 — Sampling loses short events: poll events too

### 1. The problem in plain words

Polling (Chapter 19) has a price: **it samples**. You only see the state at each tick. Anything that **starts and finishes between two ticks is never seen**. If your UI logic is "mark it done when I see it *leave* the running set", an item you never saw *in* the set never gets marked done.

The fix: alongside the **current state** ("what's running now"), keep an **append-only record of events** ("what has finished"). A set that only grows, or a counter, can't lose anything between polls.

A second, related bug: a **straggler** — a late message from something that already ended — must not bring it back to life.

### 2. Where you meet it in real development

- **Monitoring**: a CPU spike lasting 2 seconds between 60-second scrapes is invisible. That's why counters (total CPU time) beat gauges (current CPU %) for catching short events.
- **Job dashboards**: a job that runs for 50 ms never appears as "running" and stays "queued" on screen if the UI only diffs snapshots.
- **Online presence**: a user who connects and disconnects between two polls never shows as online.
- **Order status**: an order that goes "paid → shipped" between two polls skips "paid" in the UI; if the UI needed to see "paid" to trigger something, it never fires.

### 3. The idea in pseudo-code

```
// BROKEN: infer "finished" only from leaving the running set
every 400 ms:
    running = progress.runningModules()          // a snapshot
    for each module shown as Running:
        if module NOT in running: mark Complete
    for each module in running: mark Running
// A module that starts AND ends between two ticks is never in any snapshot
// RESULT: it stays "Pending" on screen for the rest of the scan.

// FIX: also keep an append-only "finished" set
when a module ends:  finished.add(module.id)     // never removed during the scan
every 400 ms:
    for each Pending module:
        if module in finished and not running: mark Complete   // catches the fast ones
    ... rest as before

// STRAGGLER GUARD
setActivity(module, text):
    if module NOT in running: ignore              // a late worker can't resurrect an ended module
```

### 4. What happened in ForenSight

When the scheduler went parallel, the live screen got a "Running now" strip built from `ProgressBroadcaster.RunningModules`, a snapshot polled every 400 ms. Code review of that change found the sampling bug: a module that **started and finished between two ticks** never appeared in any snapshot. `RefreshRunningModules` only flipped modules to Complete when it saw them *leave* the set, so a fast module stayed **Pending** until the end-of-scan reconciliation.

The fix (commit `1e74489`, "progress: finished-module set so fast modules reach Complete in the GUI"):

- `ProgressBroadcaster.EndModule` also records the id in a `_finished` set, exposed as `FinishedModules`.
- `RefreshRunningModules` first flips any `Pending` row whose id is in `FinishedModules` (and isn't running) straight to Complete.
- The regression test uses a module called `Instant` that returns immediately, and asserts it reaches Complete while another module is still running. Failure message: *"a module that finished between ticks stayed Pending"*.

The same commit added the **straggler guard**: `SetModuleActivity` returns early if the module is no longer running. A `Parallel.For` worker can still be finishing its last iteration after the module's `finally` ran; the comment says *"a straggling worker thread of a module that already ended must not resurrect it."*

One more design choice: **"Skipped" is decided only at the end**, against the run's real list of modules that ran. During the scan, a module blocked by licence or OS looks exactly like one that hasn't started yet, so the UI doesn't guess.

### 5. System design view

- **Event sourcing**: store the sequence of events (OrderPlaced, OrderPaid, OrderShipped), not just the latest state. Nothing is lost between reads, and state can be rebuilt.
- **Change data capture (CDC)**: Debezium reads the database's change log so consumers see every change, not just periodic snapshots.
- **Monotonic counters** in metrics (Prometheus counters, computed with `rate()`), so short bursts between scrapes still show up in the totals.
- **Idempotent, versioned updates**: a late message with an old version number is ignored — the system-level straggler guard.

### 6. Web development view (Node/Express + React)

- **Polling a job-status endpoint**: return a monotonic list of events or a `completedSteps` array, not just `currentStep`, so the client can't miss a step between polls. Or push events via SSE/WebSocket with a sequence number, and have the client ask for "events since #123" after reconnecting.
- **React state from a socket**: if you only store "the current status", a fast sequence of messages can be batched and an intermediate state never renders. If some UI must react to each transition, keep an event list or handle transitions in the message handler, not in render.
- **Stale message guard**: include a version or timestamp in each message and ignore anything older than what you've already applied.

### 7. Alternatives we could have used

- **Push "module finished" events to the UI.** Reliable, but it reintroduces cross-thread pushes, the thing Chapter 19 removed. A rare, append-only set that the timer reads gives the same guarantee with the pull design.
- **Poll faster** (every 50 ms). It shrinks the window but never closes it, and it costs CPU.
- **Wait for the end-of-scan reconciliation.** That was the behaviour of the bug: the screen was wrong for the whole scan.

### 8. Remember this

> **When you poll state, also poll events.** A snapshot of "what's running" loses short lives; an append-only "what finished" set can't. And never let a late message resurrect something that already ended.

## Chapter 21 — Shrinking the payload: compression, compact JSON and budgets

### 1. The problem in plain words

The bigger the data you send to a browser, the slower everything gets: transfer, `JSON.parse`, memory, rendering. Past a certain size, the browser simply gives up. Three tools shrink a payload:

1. **Compression** (gzip, Brotli): repeated text compresses extremely well, often 5–10× for JSON.
2. **Compact encoding**: remove pretty-printing whitespace; avoid repeating long field names; drop fields nobody uses.
3. **Budgets**: decide the **maximum** you'll ever send, and what to keep when you hit it. A budget is a **policy**, not just truncation: which rows matter most? Is the cut fair across sources? Do you tell the user what was left out?

And an important principle: **the user-facing view and the complete record can be two different things.** Send a bounded, useful exhibit to the browser; keep the complete data in a separate file or behind an API.

### 2. Where you meet it in real development

- **An admin dashboard** that ships the whole orders table as one JSON response: fine with 1,000 orders, dead with 1 million.
- **Mobile apps on slow networks**: a 3 MB JSON home feed is seconds of waiting.
- **Analytics exports**: a "download all" that tries to build a 2 GB JSON in memory.
- **Logs**: the same warning repeated 50,000 times hides the one error that matters.

### 3. The idea in pseudo-code

```
// BROKEN: put everything into the page
report.html = app shell + ALL 203,411 facts as pretty JSON
// RESULT: 177 MB page. The browser offers to kill it; headless Edge can't render it in 10 minutes.

// FIX 1: a budget per sub-artifact, spent in priority order
for each sub-artifact:
    slots = 5,000
    take findings first (Critical, then High, then Medium; newest first)
    split what's left FAIRLY across sources (Chrome, Brave, Safari each get a share)
    take noise-classified rows last
    record: "showing 5,000 of 16,356 — complete list in facts.json"
facts.json keeps EVERYTHING

// FIX 2: compact + compress
json = serialize(data, no indentation)          // 22.7% was whitespace
island = base64(gzip(json))                      // 96.9 MB → 15.9 MB

// FIX 3: collapse repeats in the log
for each group of identical log lines (same module, kind, template):
    if more than 50: keep first + last + "repeated N times"
```

### 4. What happened in ForenSight

**Incident rpt-7 (Windows VM, 2026-08-16).** A full scan produced **203,411 facts** and a **177 MB `report.html`**. The browser offered to kill the tab; headless Edge couldn't render it in ten minutes. **200,000** of those facts came from one source: the deleted-file walk. That produced the **report volume budget**: at most **5,000 facts per sub-artifact** in the HTML, while `facts.json` beside it stays complete.

**Where the bytes were** (a 93 MB macOS Lab report): the app shell (HTML, CSS, JS, fonts, Chart.js) was only **0.56%**. The data was **99.4%**. Two more findings:

- **The footprint log had no budget.** 27,155 of its 32,647 entries (83%) were one line repeated: *"OCR (tesseract): spawned '<path>' (pid <n>)"*. `FootprintBudget` now keeps first + last + a count-only summary per group past **50** repeats. On that log: **656 entries across 229 groups**.
- **Frontend laziness can't fix parse time.** Pagination already existed, but nothing helps until `JSON.parse` has finished a 97 MB string.

**Compression and compaction:**

- Compact JSON: **22.7%** of the old pretty-printed blob was whitespace nobody reads.
- Gzip + base64: the **96,860,877-byte** data became **15,898,572** bytes, a **6.09×** reduction. It's decoded in the browser with built-in APIs only (`atob` → `Blob.stream()` → `DecompressionStream("gzip")` → `Response.text()`), which work offline from a `file://` URL. No library.
- **`Optimal` vs `SmallestSize` compression**: `SmallestSize` was 2.2% smaller but took **2.8× longer** (2,658 ms vs 945 ms). `Optimal` won. Always measure the trade-off.
- Repeated field names were 12.6% of the facts, but gzip already collapses most repetition, so a columnar format was **declined** as not worth touching every reader.

**The budget is a policy.** Each rule came from a real failure:

1. **Findings first**: every Medium+ and Critical fact gets first claim, most severe and newest first. (After a real sweep showed an 8,102-row "PII Hit" table, the operator decided on 2026-09-13 that the cap applies to everything; findings just spend it first.)
2. **Fair share across sources**: one Browsing History table held Chrome (50 rows), Brave (6,306) and Safari (10,000), in that order. First-come-first-served gave all 5,000 slots to Chrome and Brave, and **every Safari row vanished** behind a banner that only said "5,000 of 16,356". `AllocateFairShare` now splits the budget by source and reports the split.
3. **Noise-classified rows last.**

**Honest counting**: each sub-artifact carries both `Count` (rows in this exhibit) and `CompleteCount` (rows actually collected). Summing `Count` once told an operator **51,270** facts on a scan that collected **345,803**.

**Print became three products.** Printing everything gave 1,324 dark pages for a 4,045-fact report, and ~1,700 pages for a full Linux sweep. Now there are three print modes: summary (default; cites `facts.json` by count and SHA-256 instead of reproducing it), current view, and complete (with a page estimate first). In the file's own words: *"An omission that is stated, counted and hash-anchored is evidentially sound; 1,500 pages that nobody reads is ceremony, not evidence."*

### 5. System design view

- **Separate the store from the view**: every serious forensic tool (and most data products) keeps a complete store (database, data lake, JSONL) and serves bounded views from it.
- **Pagination and limits at the API level**: never return unbounded lists. Every list endpoint has a max page size.
- **Compression at the edge**: CDNs and load balancers apply gzip/Brotli to text responses. Binary formats (Protobuf, Avro, MessagePack) shrink payloads further and remove field-name repetition.
- **Log sampling and deduplication**: logging pipelines (Vector, Fluent Bit) dedupe or sample repeated messages to control cost.
- **Fairness in quotas**: multi-tenant systems give each tenant a fair share of capacity, so one noisy tenant can't starve the others — the same idea as Safari getting its share.

### 6. Web development view (Node/Express + React)

- **Express**: add the `compression` middleware (or let nginx/CDN do Brotli). Don't pretty-print JSON in production (`app.set("json spaces", 0)` is the default; keep it).
- **Always paginate list APIs**: `GET /orders?limit=50&cursor=...` with a hard maximum. Use **cursor/keyset pagination** (`WHERE id > last_id ORDER BY id LIMIT 50`) for large tables; `OFFSET 100000` gets slower the deeper you go.
- **Select only the fields you need**: `SELECT id, name` rather than `SELECT *`; GraphQL lets the client ask for exact fields.
- **Show honest counts**: "Showing 50 of 12,431" — and make the total come from a real `COUNT` (or a clearly labelled estimate).
- **Big exports**: generate them as a background job that streams to a file (CSV/JSONL) and gives the user a download link, instead of building them in the request.
- **React**: don't keep a giant array in global state "just in case"; fetch the page you're displaying.

### 7. Alternatives we could have used

- **Per-module data islands** (one compressed block per module, decoded only when opened). We did this too — see Chapter 22.
- **A companion SQLite database next to the report.** Deferred: it would be a new artifact type needing its own design review. Its cheap part, making `facts.json` JSON Lines, was taken.
- **Virtualised tables to render more rows.** Rendering wasn't the bottleneck; parsing was (Chapter 23).
- **Columnar/dictionary encoding** (`columns[]` + `rows[][]`). Saves the 12.6% of key names, but gzip already removes most of it, and every reader would need to change.

### 8. Remember this

> **Send a bounded exhibit, keep the complete record elsewhere.** Compress, drop whitespace, collapse repeats — and make the budget a fair, prioritised, disclosed policy, not a silent cut.

## Chapter 22 — Lazy loading and caching decoded data

### 1. The problem in plain words

Even after shrinking (Chapter 21), decoding **everything at startup** is wasteful when the user looks at one section first. **Lazy loading** means: load or decode a piece only when it's first needed. Combined with a **cache**, each piece is decoded **at most once**.

Three details make this correct, not just fast:

1. **Cache the promise, not the value** (Chapter 5): if two parts of the page ask for the same module while it's still decoding, both must share one decode.
2. **Keep a synchronous copy of resolved values** for code that can't wait (an event handler that must finish immediately).
3. **Free memory you no longer need**: after decoding, the raw source text is dead weight.

### 2. Where you meet it in real development

- **Code splitting in React**: `React.lazy(() => import("./Settings"))` loads the Settings page's code only when the user opens it.
- **Images**: `loading="lazy"` on `<img>` defers off-screen images.
- **Tabs in a dashboard**: each tab fetches its data on first open and caches it.
- **Mobile apps**: decode a large asset only when the screen that needs it is shown.

### 3. The idea in pseudo-code

```
// EAGER (SLOW START): decode every module's data at page load
on page load:
    for each module: data[module] = gunzip + JSON.parse(island[module])
// RESULT: the user waits for ALL modules before seeing the dashboard.

// LAZY + CACHED
promises = new Map()            // module → Promise of its facts
resolved = new Map()            // module → facts, once decoded

function readModuleFacts(module):
    if not promises.has(module):
        islandId = manifest[module]
        p = islandId ? decode(islandId) : resolve([])   // no island = ran, found nothing
        p = p.then(facts => { resolved.set(module, facts); return facts })
        promises.set(module, p)                          // cached BEFORE it finishes
    return promises.get(module)

function moduleFactsNow(module): return resolved.get(module)   // synchronous; may be undefined

function decode(islandId):
    text = island.textContent
    facts = JSON.parse(gunzip(base64decode(text)))
    island.textContent = ""          // FREE the raw text: it's never read again
    return facts
```

### 4. What happened in ForenSight

**Per-module islands.** The report's data is split into a small **shell island** (case info, counts, the footprint log, and a manifest naming one island per module) plus **one compressed island per module**. Each module island is decoded only on first navigation. On a real macOS report with 9,756 facts, the shell is **17,888** base64 bytes against **264,144** for four module islands, and the Dashboard paints **26–38 ms** after navigation starts.

**Caching the promise was required for correctness, not just speed.** `readInjectedData` (the shell) and `readModuleFacts` (each module) store the **promise** in a `Map` before decoding finishes. The comment explains why: once the island's text is emptied (below), a second decode would find nothing and show the "no data injected" preview over a perfectly good report. Caching makes that memory release safe for every future caller.

**A synchronous view of resolved data.** `moduleFactsResolved` holds facts once decoded. Why? The `beforeprint` handler (which builds remaining views before printing) **cannot `await`** anything — the browser prints right after it returns. So it builds only views whose islands have already landed, via the synchronous `moduleFactsNow`.

**Freeing the raw text.** After decoding, the page held **two copies** of the data for its entire life: the parsed objects *and* the source string still sitting in the DOM. Nothing ever read the string again. Setting `node.textContent = ""` saved **18.8 MB of ~55 MB** on a real macOS report, and the saving grows with report size.

**Failure handling is asymmetric on purpose.** If the shell fails to decode, the report shows the "template preview — no data" state. If a **module** island fails, the error is rethrown and the view shows a red card: *"This view is NOT empty — it is unread."* An empty table that's really a decode failure would look exactly like "nothing found", which for evidence is a dangerous lie. And a module that ran but found nothing has **no island at all**, which is treated as an empty list, not an error.

**Background building, gently.** After the first view, other views are built during idle time with `requestIdleCallback`, **one build per idle slot**, and only after **400 ms of no navigation**. Both numbers came from measured problems: three builds per slot made "background" work block clicks, and without the quiet period an idle build started between two quick sidebar clicks.

### 5. System design view

- **Lazy loading = on-demand fetching** at every layer: CDNs fetch from origin on first request; databases load pages into the buffer pool on first read; microservices fetch related data only when the client expands it.
- **Prefetching** is the opposite trade-off: guess what the user needs next and load it during idle time (our idle builds, Next.js link prefetching, Netflix pre-buffering the next episode).
- **Cache warming** before peak traffic, so the first users don't pay the cold-start cost.
- **Memory pressure**: long-running services must release what they no longer need; caches need size limits and eviction.

### 6. Web development view (Node/Express + React)

- **Code splitting**: `const Reports = React.lazy(() => import("./Reports"))` inside `<Suspense fallback={<Spinner/>}>`. Vite and webpack create a separate chunk automatically.
- **Data per tab**: React Query with a key per tab (`useQuery(["module", id], fetchModule)`) fetches on first open, caches, and dedupes concurrent requests — the promise cache for free.
- **Prefetch on hover**: `queryClient.prefetchQuery(...)` when the user hovers a sidebar item, so the click feels instant.
- **Idle work**: `requestIdleCallback` (with a `setTimeout` fallback for Safari) for non-urgent work like warming caches or rendering hidden tabs.
- **Release memory**: don't keep large raw responses after you've transformed them; avoid caching huge objects in module-level variables forever.
- **Errors must look like errors**: an `ErrorBoundary` or an explicit error state — never render an empty table when the fetch failed.

### 7. Alternatives we could have used

- **One big island, decoded at start** (the old way). Simple, but the user waits for everything, and the page holds every module's objects in memory from the start.
- **Separate JSON files next to the report**, fetched on demand. Browsers block `fetch` of local files from a `file://` page, so the report must be one self-contained file.
- **Decode in a Web Worker.** Possible for the gunzip+parse, but transferring the parsed object graph back to the main thread costs a structured clone; with per-module islands, decode times were already small.

### 8. Remember this

> **Decode on first use, cache the promise, keep a synchronous copy for code that can't wait, and free the raw input once you've parsed it.** A failed load must look like a failure, never like "empty".

## Chapter 23 — Render only what's needed: pagination, lazy search and idle work

### 1. The problem in plain words

The DOM (the browser's tree of page elements) is expensive. Each element costs memory, layout and paint time, and each event listener costs memory too. Building 20,000 table rows takes seconds even if only 25 are visible.

Options, from simplest to most complex:

- **Pagination**: build only the current page of rows (for example 250).
- **Virtualisation (windowing)**: build only the rows visible in the scroll area, and recycle them as the user scrolls (react-window, TanStack Virtual).
- **Incremental rendering**: build in small slices during idle time.

The same "do less up front" rule applies to **derived data**, like a search index: don't precompute what might never be used.

And a classic trap: **hiding** elements with CSS (`display: none`) is not the same as **not building** them. Hidden rows still cost all of their construction time and memory.

### 2. Where you meet it in real development

- **Admin tables** with thousands of rows: paginate server-side, or virtualise.
- **Chat apps**: only the last ~50 messages are rendered; older ones load as you scroll up.
- **Infinite feeds** (Twitter/X, Instagram): virtualised lists recycle a few dozen DOM nodes.
- **Search over large text**: index only searchable short fields eagerly; search big bodies only when a query is typed.

### 3. The idea in pseudo-code

```
// SLOW: build every row, hide the ones off-page
for each of 10,000 facts:
    build <tr> + detail <tr> + cells + a click listener   // ~20,000 rows, 10,000 listeners
    if not on current page: add class "page-hidden"       // still fully built!
// RESULT: clicking a big module stalls before anything paints.

// FAST: build only the current page
PAGE_SIZE = 250
matched = facts that pass the current filters
for each fact in matched[page × 250 .. page × 250 + 249]:
    build its row
// RESULT: at most 250 rows exist at a time.

// LAZY SEARCH INDEX: skip huge fields until someone actually searches
for each fact:
    searchText = lowercase(join of all SHORT fields)       // fields under 500 chars
    longFields = names of fields over 500 chars            // e.g. extracted document text
on search(query):
    match = searchText contains query
         OR (query not empty AND any longField contains query)   // only paid when typing
```

### 4. What happened in ForenSight

**Pagination that was only a visibility trick.** The facts table used to build **every** row up front and hide off-page ones with a `.page-hidden` class. On a sub-artifact with 10,000 facts that meant **~20,000 `<tr>`** (row + detail row), tens of thousands of `<td>`, and **one click listener per fact**, all built synchronously the first time the view opened. Clicking a big module stalled before it painted. The code comment sums it up: *"Paging was only ever a visibility pass, so it capped what you could SEE, never what was built."* Now `facts-table.js` builds DOM only for the current **250-row page** (`PAGE_SIZE = 250`).

**A lazy search index.** Building a lowercase search string for every row was the real per-view cost, and long free-text fields dominated it: `text_content` (extracted document text) measured **22.4 MB across 5,000 rows**, about 4.4 KB per row. Fields over **500 characters** are now left out of the eager search string and matched lazily, only when the search box is non-empty. *"A table that just opened never pays to concatenate them."* Timestamps are indexed in **both** UTC and local spelling, so a date typed in local time still finds a row displayed in UTC.

**Virtualisation was considered and rejected.** The scale plan says it plainly: *"Pagination at 250 rows is enough; a virtualized/windowed table is not warranted."* With a 5,000-row cap per table and 250-row pages, the gain would be small, and virtualised tables make **printing, browser find-in-page (Ctrl+F) and accessibility** harder. If the cap is ever lifted, revisit.

**Idle building** (Chapter 22): one view per idle slot, after 400 ms of no navigation, and a `beforeprint` handler flushes whatever is left.

### 5. System design view

- **Server-side pagination** is the backend form of this: the server sends one page; the client never holds the whole set.
- **Lazy indexing / index-on-demand**: search systems often index metadata eagerly and full text asynchronously, or only for content likely to be searched.
- **Materialised views vs on-demand computation**: precompute what's queried often; compute rare queries on demand. Same trade-off as the eager short-field index vs lazy long-field search.

### 6. Web development view (Node/Express + React)

- **Paginate or virtualise big lists**: TanStack Table + TanStack Virtual, `react-window`, or MUI DataGrid's built-in virtualisation. For tables under a few thousand rows, simple pagination is often enough and keeps Ctrl+F and printing working.
- **Don't render hidden things**: `{isOpen && <HeavyPanel/>}` instead of always rendering and hiding with CSS. (For tabs whose state you want to keep, consider keeping them mounted but lazy-mounting on first open.)
- **Avoid a listener per row**: use **event delegation** — one listener on the table, then find the clicked row via `event.target.closest("tr")`.
- **Search**: precompute a lowercase string per row with `useMemo` for short fields; for big text, search on the server (Postgres full-text search, `pg_trgm`, Meilisearch, Elasticsearch).
- **Debounce the search input** when the filter is expensive (300 ms), or use `useDeferredValue` so typing stays smooth.

### 7. Alternatives we could have used

- **Virtualised tables**: smooth scrolling through all 5,000 rows, at the cost of print, find-in-page and accessibility. Rejected for now with a written revisit condition.
- **Index everything eagerly in a Web Worker**: keeps the main thread free, but still pays memory for 22 MB of lowercase text that most sessions never search.
- **Infinite scroll**: good for feeds, bad for evidence review, where investigators need stable page positions and printed exhibits.

### 8. Remember this

> **Hiding is not skipping.** Build only what's on screen, index only what's cheap until someone searches, and choose the simplest technique (pagination) that meets the real size before reaching for virtualisation.

## Chapter 24 — Memory leaks in long-lived UIs: release what's off-screen

### 1. The problem in plain words

Single-page apps live a long time. Every time the user opens a view, things get created: DOM nodes, chart objects, observers, timers, event listeners. If leaving the view doesn't **release** them, they pile up. The app gets **slower the more you click**, and eventually freezes. That's a **memory leak** (and often a CPU leak too, because the leftover observers and timers keep running).

The fix is a **lifecycle**: every view has an **enter** step (build) and an **exit** step (tear down), and everything a view creates is released on exit. Ideally one shared mechanism manages this, instead of each component inventing its own.

### 2. Where you meet it in real development

- **React**: a `useEffect` that adds a `window` listener or starts a `setInterval` without a cleanup function.
- **Charts**: creating a new Chart.js/ECharts instance every time a tab opens without destroying the old one.
- **WebSocket subscriptions** that are never unsubscribed when a component unmounts.
- **Mobile apps**: a screen that registers for location updates and never unregisters, draining the battery.

### 3. The idea in pseudo-code

```
// LEAKY: every component watches visibility on its own, and never releases anything
tableA: new MutationObserver(watch my view)    // never disconnected
chartB: new Chart(canvas)                       // never destroyed; keeps canvas memory + its ResizeObserver
kebabC: new IntersectionObserver(...)           // never disconnected
// RESULT: "gets slower the more you click, then freezes".

// FIXED: one lifecycle controller per view, with a real exit
onViewLifecycle(node, {
    enter: () => { chart = new Chart(canvas); buildTableRows() },
    exit:  () => { chart.destroy(); removeTableRows() }   // give memory back
})
// One observer per view section, shared by everything inside it.
// Guard: if a burst of clicks leaves and re-enters the same view, do nothing at all.
if (shownNow == shownBefore) return
```

### 4. What happened in ForenSight

Before `view-lifecycle.js`, two places (`facts-table.js`, `filter-search.js`) each watched a view's visibility with their **own** `MutationObserver`, and `kebab.js` watched with its own `IntersectionObserver`. None of them ever released anything. Everything a view had built stayed alive for the whole session: Chart.js instances with their canvas memory and per-chart `ResizeObserver`, a page of table rows per table, an `IntersectionObserver` per chart card. The code comment names the symptom: *"the 'gets slower the more you click, then freezes' behaviour."*

The fix: **one observer per view section**, shared by everything inside it, with an `exit` half that actually gives memory back. *"A view that is not on screen holds no chart, no canvas backing store, no observers and no table rows — only the descriptors needed to rebuild them."*

Two careful details:

- **Coalescing guard**: `MutationObserver` callbacks are microtasks and get batched. A burst of clicks that leaves and re-enters the same view in one task collapses to one check that sees **no net change** and does nothing (`if (shown === state.shown) return`).
- **Register after attaching**: `onViewLifecycle` finds its view by walking up the DOM, so callers must append their node first, then register. One module had to be reordered for exactly this.

State is kept in a `WeakMap` keyed by the view's DOM element, so if a section is ever removed, its bookkeeping can be garbage-collected too.

### 5. System design view

- **Resource lifecycles in services**: every connection, file handle, subscription and timer needs an owner who closes it. Leaked DB connections exhaust the pool; leaked goroutines/threads exhaust memory.
- **Supervision and restarts**: long-running services are often restarted periodically or on memory thresholds as a safety net, but that's a bandage, not a fix.
- **Observability for leaks**: track memory over time per instance; a slow upward line that resets on deploy is the classic leak signature.

### 6. Web development view (Node/Express + React)

- **React cleanup**: every `useEffect` that subscribes must return a cleanup: `return () => window.removeEventListener("resize", onResize)`; `return () => clearInterval(id)`; `return () => chart.destroy()`; `return () => socket.off("msg", handler)`.
- **Chart libraries in React**: create the chart in `useEffect` and destroy it in the cleanup, or use a wrapper (`react-chartjs-2`) that does it.
- **Find leaks**: Chrome DevTools **Memory** tab — take a heap snapshot, open and close a view 10 times, take another, compare "Detached DOM nodes" and object counts.
- **Node leaks**: unbounded in-memory caches, listeners added per request (`MaxListenersExceededWarning` is a hint), timers never cleared. Use heap snapshots (`node --inspect`) and watch RSS over time.
- **`WeakMap`/`WeakRef`** for metadata attached to objects you don't own, so it disappears when they do.

### 7. Alternatives we could have used

- **Keep everything alive, but pause charts when hidden.** Less rebuilding, but memory still grows with every view ever visited.
- **Each component cleans itself up with its own observer.** That's what we had, minus the cleanup. Three separate observers per view is more code and more chances to forget.
- **Reload the page between sections.** Kills all state, including filters and scroll position, and decoding would start over.

### 8. Remember this

> **Everything you create on enter, release on exit.** One shared lifecycle per view beats every component inventing its own — and "slower the more I click" is almost always a leak.

## Chapter 25 — Rendering cost: expensive visual effects and "check the build output"

### 1. The problem in plain words

Some visual effects are expensive to draw every frame:

- **Blur** (`backdrop-filter: blur()`, acrylic/glass effects): the renderer must draw what's behind the element, run a blur over it (cost grows with radius × area), and combine the result.
- **Large or animated shadows**: a blurred shadow is also a blur.
- **Animating layout properties** (width, height, top) forces layout on every frame.

On a static panel these costs happen once. On a panel whose content changes many times per second — a live log, a running counter — they happen **every frame**. The rule: **blur and heavy effects are for static chrome; live surfaces get solid fills.**

And a second lesson that hides in the build pipeline: **your build tools can change your output** (minifiers, prefixers, tree-shaking). The source code isn't the product; **the built output is**.

### 2. Where you meet it in real development

- **Glassmorphism dashboards** that stutter when a chart inside a blurred card updates.
- **Hover effects** with big animated shadows on a grid of 50 cards: scrolling and hovering feel janky.
- **Animating `height`** to open an accordion instead of `transform`/`opacity`, causing layout on every frame.
- **Build surprises**: a CSS property removed by a minifier, a polyfill missing for an old browser, a library tree-shaken away by mistake.

### 3. The idea in pseudo-code

```
// EXPENSIVE: blur behind a surface that updates 60 times a second
liveLogPanel.style = glass card with backdrop blur
every frame: append log line → re-blur the background under the whole panel
// RESULT: dropped frames while scanning.

// CHEAP: solid fill on live surfaces, blur only on static chrome
sidebar, header, modals    → glass + blur        (drawn once)
live log, counters, strip  → nearly opaque fill, no effect

// HOVER GLOW: halve the cost
before: two shadow layers (32 px + 56 px) animated over 0.35 s on a dozen cards
after:  one 32 px layer over 0.18 s
// The 56 px layer was "the expensive half and contributed almost nothing visually".

// BUILD OUTPUT CHECK
source CSS:  -webkit-backdrop-filter: blur(10px); backdrop-filter: blur(10px);
minifier (old default browser target) decides they're duplicates → keeps only the -webkit- one
modern Chrome & Firefox ignore -webkit-backdrop-filter
// RESULT: all 315 glass cards rendered flat, in every browser. Every test passed.
// FIX: tell the minifier the real target browsers; then CHECK the built page in a real browser.
```

### 4. What happened in ForenSight

**Live surfaces don't blur.** The design system (`UI.md`) says blur is for **static chrome only**. In the GUI, `Border.liveSurface` uses a nearly opaque fill (`rgba(30,41,59,0.92)`) and **no effect**. The "Running now" strip, the log stream and the live facts panel all use it. The report has no live-updating surfaces, so blur is fine on every report card.

**The hover glow.** The spec asked for a two-layer glow (32 px + 56 px) over 0.35 s. The GUI uses one 32 px layer over 0.18 s. The code comment: *"every frame of a BoxShadow transition re-rasterizes the blur, and the module list renders a dozen-plus of these cards at once — the old TWO-layer glow … was visibly janky on hover."*

**Avalonia's blur isn't CSS's blur.** Avalonia's `BlurEffect` blurs the element's **own content**, not what's behind it. Put it on a card and the text gets blurry. The workaround: a content-free `glassBlurLayer` stacked *behind* the card's real content, so only the semi-transparent fill is blurred, never the text.

**The day the glass died (commit `e4490ac`).** The report's CSS declared both `-webkit-backdrop-filter` and `backdrop-filter`. Vite's default CSS target is old enough that the minifier treated the pair as redundant and **kept only the prefixed one**. Modern Chromium no longer accepts the prefixed form, and Firefox never did. *"All 315 glass cards rendered flat, in every browser."* The fix names modern targets in `vite.config.js` (`cssTarget: ["chrome111", "edge111", "firefox121", "safari15"]`), and it was verified headlessly: *"79/79 blur on screen and 0 in print."*

Every test passed the whole time, because no test measured computed style in a real browser. **The build output is the product. Check the product, not the source.** (The same lesson applies to fonts: declaring a font without shipping it silently falls back to a system font. The report's un-injected template shows a sample line in each font, including the look-alike glyphs `0O1lI`, so opening it is itself the font check.)

**Print flattens everything.** `@media print` turns off blur and glow, switches to a light palette (a 4,045-fact report once printed as 1,324 *dark* pages), and darkens the cyan accent for contrast on white paper.

### 5. System design view

- **Performance budgets** are a design-system concern: decide which effects are allowed where, just like latency budgets per service.
- **"Test the artifact you ship"**: deploy pipelines test the built container image, not just the source; canary releases test the real build on real traffic. Our glass bug is the frontend version of "works on my machine".

### 6. Web development view (Node/Express + React)

- **Animate only `transform` and `opacity`**: they can run on the GPU compositor without layout or paint. Avoid animating `width`, `height`, `top`, `box-shadow` on many elements; for a glow, animate the `opacity` of a pre-rendered shadow layer instead.
- **Use `backdrop-filter` sparingly**: on headers, modals and sidebars, not on cards inside a frequently updating list. Check the DevTools **Rendering → Paint flashing** and the Performance panel for long paint times.
- **`will-change`** can promote an element to its own layer, but overusing it wastes GPU memory.
- **Set your browser targets** (`browserslist` in `package.json`, or Vite's `build.target`/`cssTarget`) to what you actually support, so Autoprefixer and the minifier produce the right CSS.
- **Visual and computed-style checks**: a small Playwright test that opens the built page and asserts `getComputedStyle(card).backdropFilter !== "none"`, checks fonts loaded (`document.fonts.check(...)`), and fails on console errors would have caught our bug. Visual regression tools (Chromatic, Percy, Playwright screenshots) catch the rest.

### 7. Alternatives we could have used

- **Drop glass entirely.** The cheapest option, but the design system is locked; restricting it to static chrome kept the look without the cost.
- **Keep the spec's two-layer glow and live with jank.** The measured visual difference was tiny and the cost was visible.
- **Only check source CSS in tests.** That's exactly what let the glass bug through.

### 8. Remember this

> **Expensive effects on static surfaces only; solid fills on anything that updates.** And always verify the built output in a real browser — the minifier is part of your code.


# Part IV — Robustness & Edge Cases

A forensic tool runs on a machine owned by someone who may *want* it to fail. File names, Wi-Fi names, archives and documents on that machine are all chosen by the suspect. That makes ForenSight a good teacher for robustness: every input is untrusted, every error must be handled, and every "nothing found" must be provably true. This Part covers the patterns that keep an app correct when the world is hostile or broken.

## Chapter 26 — Fail closed, not open

### 1. The problem in plain words

Every safety check can fail: the config is missing, the licence file can't be read, the auth server times out. What should happen then?

- **Fail open**: when the check can't decide, **allow** the action. ("Couldn't verify the licence, so run everything.")
- **Fail closed**: when the check can't decide, **deny** the action. ("Couldn't verify, so run nothing.")

For security controls, fail closed is almost always right. (For some safety systems the reverse is true — a fire door should unlock when the power fails — so decide per control.)

The sneaky version of fail-open is a **nullable default**: a function like `scan(..., gate = null)` where `null` means "no checking". Every future caller who forgets the argument gets an unprotected run, and nothing looks wrong. The fix: make "missing" a hard error, and give the legitimate "no checking" case (tests) an **explicit, ugly, searchable name**.

Two more principles:

- **Defence in depth**: check at more than one layer, so one bypass isn't enough.
- **Don't cache the decision in one place that can be flipped**: re-derive it where it matters.

### 2. Where you meet it in real development

- **Auth middleware**: if the JWT verification library throws, does the request continue as anonymous-but-allowed, or get rejected? A `try { verify() } catch { next() }` is fail-open.
- **Feature flags**: if the flag service is down, does "premium-only feature" default to on for everyone?
- **Payment fraud checks**: if the fraud service times out, do you approve the payment?
- **Firewall rules**: default-deny with explicit allows, not default-allow with explicit denies.

### 3. The idea in pseudo-code

```
// FAIL-OPEN BY DEFAULT PARAMETER
function scan(modules, licenseGate = null):
    if (licenseGate != null and not licenseGate.valid) refuse
    run all modules
// A new caller writes scan(modules) and forgets the gate.
// RESULT: a full, unlicensed run, with no error anywhere.

// FAIL CLOSED
function scan(modules, licenseGate):
    if (licenseGate == null)
        throw "a licence gate is required — a missing gate runs NOTHING"
    if (not licenseGate.valid)
        throw "invalid licence"            // BEFORE creating any output folder
    for each module:
        if (not licenseGate.reVerify(module)) skip it   // re-derived per module, no cached boolean
    ...

// The test-only bypass has a loud name and can't be created by accident
UnenforcedLicenseGate.Instance          // singleton, private constructor
// grep for it → you see every place that opted out
```

### 4. What happened in ForenSight

The licence gate (`ScanRunner.cs`) follows exactly this design. From the code comment: *"a missing gate is NOT 'no enforcement' — it is a refusal. A field caller that forgets the argument must run NOTHING, never everything unlicensed."*

- **`null` throws.** Forgetting the argument runs nothing.
- **The bypass is a singleton with a private constructor and a loud name**: `UnenforcedLicenseGate.Instance`, whose decision text literally says *"LICENCE ENFORCEMENT DISABLED — explicit in-process test-harness sentinel, never a field path."* You can't construct one by accident, and `grep UnenforcedLicenseGate` shows every opt-out. The project rules forbid adding a second way out.
- **Two independent sites.** The CLI refuses at launch, and `ScanRunner` refuses again *before* it creates the output folder, so an invalid licence doesn't even leave an empty folder behind.
- **Per-module re-verification.** At dispatch, each module's entitlement is re-derived (the key is re-derived and the encrypted entitlement blob decrypted again), so *"there is no cached 'isEntitled' boolean to patch"* in memory.

The same instinct appears in the GUI: the Licensing tab's "Generate request" button is disabled (`CanGenerateRequest = false`) until a **real** device fingerprint has been read, so a licence request can never bind to a placeholder value.

The product is honest about limits, too: the licensing docs state that clock rollback is detected, not prevented, and that a licensed attacker can memory-dump their own valid install. **Never describe a control as tamper-proof.**

### 5. System design view

- **Zero trust**: every request is authenticated and authorised at every service, not just at the edge. One compromised internal service shouldn't get free access to everything (defence in depth).
- **Default-deny policies**: IAM policies, Kubernetes NetworkPolicies and security groups start from "deny all".
- **Policy engines** (OPA, Cedar) return explicit allow/deny; an error or timeout is treated as deny.
- **Circuit breakers for security dependencies** must fail closed: if the auth service is down, the API returns 503, not anonymous access.

### 6. Web development view (Node/Express + React)

- **Express auth middleware**: on any verification error, `return res.status(401)`. Never `catch → next()`. Put the auth middleware globally and **opt routes out explicitly** (a `publicRoutes` list) rather than opting each route in — forgetting to add it to a new route then fails closed.
- **Authorisation per resource**: check that `order.userId === req.user.id` on every request (missing this is **IDOR**, "insecure direct object reference", one of the most common web bugs).
- **Never trust the frontend**: hiding a button in React is UX, not security. The server must re-check every permission — the web version of our "two independent sites".
- **Config defaults**: `if (process.env.DISABLE_AUTH === "true")` is a fail-open switch waiting to leak into production. If you need a test bypass, make it impossible to enable in production builds and give it an unmistakable name.

### 7. Alternatives we could have used

- **A free degraded tier when the licence fails** (run a few modules). Rejected by design: there is no silent default that runs modules.
- **Check the licence once at startup and store `isLicensed = true`.** Simple, but one patched boolean in memory bypasses everything. Re-deriving per module raises the cost of tampering.
- **An optional gate parameter with a warning log.** Warnings get ignored; a refusal can't be.

### 8. Remember this

> **When a safety check can't decide, deny.** Make "missing" an error, give any bypass a loud searchable name, and check at more than one layer.

## Chapter 27 — Degrade gracefully, but never silently

### 1. The problem in plain words

Robust software doesn't crash on every error: it **degrades gracefully**, returning partial results. But there's a trap. If a broken component quietly returns "nothing", then **a broken result and a genuinely empty result look identical**. No exception, no failed test, just "nothing found".

So graceful degradation needs three companions:

1. **Distinguish outcomes**: "found nothing" ≠ "couldn't look" ≠ "looked, but the data was in a shape I don't understand".
2. **Disclose with counts**: "skipped 3 directories", "2,648 hashes failed". A rule that silently stopped working then shows up as a number.
3. **Prefer no answer over a wrong answer**: a partial or guessed result that looks real is worse than an honest "unknown".

### 2. Where you meet it in real development

- **Search results page** shows "No results" when the search service actually timed out. Users conclude the product doesn't exist.
- **A dashboard widget** shows ₹0 revenue because the API failed and the code defaulted to 0.
- **Background sync** silently skips files it can't read; the user discovers months later that half their photos never backed up.
- **A recommendation API** returns an empty list on error, and nobody notices for weeks because "empty" is a valid response.

### 3. The idea in pseudo-code

```
// SILENT DEGRADATION
function findEvidence(path):
    try { return parse(path) }
    catch { return [] }                 // broken and empty now look the same
// RESULT: a collector reading a path that doesn't exist on modern macOS
// returned zero facts on every Mac for a week. All tests passed.

// HONEST DEGRADATION: three outcomes
result = tryWalk(path)
FOUND      → use it
NOT_FOUND  → "the file is not there" (a trustworthy answer)
UNKNOWN    → fall back to the slow path, and log why

// DISCLOSE WITH COUNTS
log "did not enter 3 directories inside this run's own output folder"   // zero → print nothing
log "hashes: 5,270 read back, 0 failed"                                  // a drop is visible

// NO ANSWER BEATS A WRONG ANSWER
if (bytesRead < bytesTheFileNeeds) return "no hash"   // never a partial hash that looks real

// UI: a failed load must not look empty
if (moduleData failed to decode):
    show red card "This view is NOT empty — it is unread."
```

### 4. What happened in ForenSight

**The bug that made this a project rule.** `FsEventsCollector` read `/.fseventsd`, a path that **doesn't exist** on any modern Mac (since macOS Catalina the store lives on a separate Data volume). It returned **zero facts on every modern Mac for a week**, silently, having passed testing, code review and a security audit. The synthetic tests built their own folders, so they never touched the real OS path. The project's **Real-Host Verification Gate** came from this: every OS-specific collector must be run on a real machine, must prove it reached real data, and a collector whose candidate paths *all* fail to exist is treated as broken, not empty.

**Three outcomes, not two.** The fast directory walk (Chapter 13) returns `Resolved`, `NotFound` or `StructuralFailure`. Collapsing the last two once made a safe fallback look like a wrong answer.

**No hash beats a wrong hash.** The hashing fix (Chapter 15) returns `null` if it read less than the file needs, and the failure is **counted**. The hash tally is exactly what exposed the alignment regression: 5,270 → 2,622.

**Disclosure with counts everywhere.** Some examples from the footprint log:

- Skipping our own output folder: *"did not enter N director(ies) at or inside this run's own --output folder"* — zero prints nothing, a non-zero count proves the rule fired.
- Linux opens files with `O_NOATIME` (so reading doesn't change access times). When the kernel refuses (`EPERM`), the code falls back to a normal open, which *may* change access time, so the fallbacks are **counted** and the count goes into the report.
- A skipped archive says *"This is a SKIPPED READ, not a finding that the archive is empty."*
- Removed noise rows are disclosed per sub-artifact, with counts. A rule that removes zero rows on a real sweep must be visible as such.

**In the report UI**: a module island that fails to decode shows a red card — *"This view is NOT empty — it is unread"* — while a module that ran and found nothing simply has no island and shows an empty, normal state.

### 5. System design view

- **Explicit error states in APIs**: return a status that distinguishes "no data" (200 with `[]`) from "couldn't get data" (503, or a partial response with an `errors` field).
- **Health checks that check reality**: a health endpoint that returns 200 because the process is up, while the database connection is dead, is silent degradation. Deep health checks test dependencies.
- **Data quality monitoring**: alert when a pipeline's row count drops sharply compared with yesterday — the system-level hash tally.
- **Synthetic monitoring / canaries**: run a known query against production regularly and check it returns the known answer; a "zero results" there is an alert.

### 6. Web development view (Node/Express + React)

- **Backend**: don't `catch → return []`. Return a proper error status, or a response like `{ items: [], partial: true, errors: ["search timed out"] }`. Log with a metric (`search_fallback_total`) and alert on spikes.
- **Frontend**: model three states, not two — `loading`, `error`, `success` (and `success` with zero items is its own "empty state" UI). React Query gives you `isError` vs `data.length === 0`; render them differently.
- **Never default money or counts to 0 on error**; show "—" or "unavailable".
- **Test against reality**: an E2E test against a staging environment with real data catches the "path doesn't exist in production" class of bug that unit tests with mocks can't.

### 7. Alternatives we could have used

- **Throw on every problem.** Then one corrupt file on a suspect's machine ends the scan. For hostile input, degrading is right — as long as it's disclosed.
- **Log errors to a debug log nobody reads.** The disclosure must be in the report the investigator actually reads, with counts.
- **Trust synthetic tests.** They pass for a broken collector and a correct one alike, which is the whole problem. Only a real-host run tells them apart.

### 8. Remember this

> **Graceful degradation must be loud degradation.** Keep "empty", "unknown" and "failed" as different answers, put counts in the output, and never present a guess as a fact.

## Chapter 28 — Never let data become code: injection

### 1. The problem in plain words

**Injection** happens when untrusted **data** ends up being interpreted as **code or commands**. Every injection bug has the same shape: a program builds a command, query or page by **gluing strings together**, and one of the strings contains special syntax.

- **Command injection**: a shell command built with string concatenation.
- **SQL injection**: a query built with string concatenation.
- **XSS (cross-site scripting)**: untrusted text inserted into HTML as markup.
- **CSV/formula injection**: a cell starting with `=` becomes a formula when opened in Excel.

**Escaping is fragile** (every shell, database and context has different rules). The robust fix is **structural separation** of code and data:

- Commands: **argument arrays**, no shell.
- SQL: **parameterised queries**.
- HTML: **text nodes / auto-escaping templates**, never `innerHTML` with data.

And a related idea: route all output through **one chokepoint** that is safe by construction, then test that nothing bypasses it.

### 2. Where you meet it in real development

- **A file-conversion service** running `exec("convert " + filename + " out.png")`. A user uploads a file named `x.png; rm -rf /`.
- **A login form** with `"SELECT * FROM users WHERE name = '" + name + "'"`. Input `' OR '1'='1` logs in as anyone.
- **A comment section** that renders comments with `innerHTML`. A comment containing `<img src=x onerror=stealCookies()>` runs in every visitor's browser.
- **An admin "export to CSV"** where a customer named their company `=HYPERLINK("http://evil", "click")`.

### 3. The idea in pseudo-code

```
// COMMAND INJECTION
run shell("networksetup -getairportnetwork " + wifiName)
// The suspect named their Wi-Fi:  x; rm -rf ~
// RESULT: the shell runs TWO commands.

// FIX: argument array, no shell — each element is exactly one argument
run program("networksetup", ["-getairportnetwork", wifiName])
// "x; rm -rf ~" is now just a weird Wi-Fi name, passed as one argument.

// XSS
cell.innerHTML = fact.value          // value = "</script><img src=x onerror=alert(1)>"
// RESULT: the browser runs the attacker's script.

// FIX: one chokepoint that only ever creates TEXT nodes
el("td", {}, [fact.value])           // inside el(): document.createTextNode(value)
// on* attributes accepted ONLY as functions; an "onclick" STRING is silently dropped

// CSV FORMULA INJECTION
if cell starts with = + - @ tab or CR: prefix it with '      // Excel shows it as text
if cell contains " , or newline: wrap in quotes, double the inner quotes
```

### 4. What happened in ForenSight

**Argument arrays for every process.** Every child process (system tools, RAM acquirers, tesseract, PowerShell) is started through `ProcessRunner` with `ProcessStartInfo.ArgumentList` and `UseShellExecute = false`. Each list element reaches the child as exactly one argument; on Unix no shell is involved at all. It's a project rule: *no shell string concatenation for process invocation.* On a forensic tool the threat is sharp, because **the attacker chooses your inputs in advance** — file names, SSIDs, user names on a seized machine — and may know which tools investigators run.

Argument arrays stop *command* injection but not *argument* injection (a value starting with `-` could be read as an option). The safest route is not passing untrusted values at all. The licence gate's PowerShell call does exactly that: the `-Command` string is a **compile-time constant**, and all the data-dependent choices (which disk, which partition) happen in C#, where they can be unit-tested.

**XSS in the report, defended twice.** The report contains thousands of strings from the suspect's machine: file names, browser titles, document text. Two independent defences ("belts"):

1. **Injection-time belt**: the data is serialised with an encoder that escapes `<`, then gzipped and **base64-encoded**. The base64 alphabet `[A-Za-z0-9+/=]` cannot contain `<`, `>`, `&`, `'` or `"`, so data can never close the `<script>` tag it lives in.
2. **Render-time belt**: every piece of UI goes through one function, `el()` in `dom.js`. Strings become **text nodes**, never markup. An `on*` attribute is accepted only as a **function**; an `on*` key with a string value is silently dropped.

**Tests that check the built output.** `Embedded_template_contains_no_innerHtml_style_sinks` greps the **built** template and fails if `innerHTML`, `outerHTML`, `insertAdjacentHTML` or `document.write` appears anywhere — including in third-party code. A breakout test puts `</script><img src=x onerror="alert('<canary>')">` into a fact and asserts the canary appears **nowhere** in the raw bytes of `report.html`, then decodes the data and checks the value round-trips unchanged (the report redacts nothing). Each belt is tested separately, so removing either one fails a test.

**CSV export.** `csvCell` applies RFC 4180 quoting plus OWASP's formula-injection defence (a leading apostrophe for cells starting with `= + - @`, tab or carriage return). Exports also mask credential-shaped fields; the on-screen report masks nothing, by design, because the examiner must see every value.

**A known gap, written down.** The report has no Content Security Policy yet. The course lists a strict CSP (`default-src 'none'; img-src data:; ...`) as the most valuable hardening still missing: it would turn "we make no network requests" from a promise into a browser-enforced rule.

### 5. System design view

- **Input validation at the edge, output encoding at the sink**: validate shape when data enters, and encode for the specific context (HTML, SQL, shell, URL) when it leaves.
- **Least privilege**: even if injection happens, the database user can't drop tables and the process can't write outside its folder.
- **CSP and sandboxing** limit the damage of any XSS that slips through.
- **Safe-by-default libraries**: ORMs with parameterised queries, templating engines with auto-escaping, `execFile` instead of `exec` — make the safe way the easy way.

### 6. Web development view (Node/Express + React)

- **Commands**: use `child_process.execFile("convert", [input, "out.png"])` or `spawn` with an args array. Never `exec()` with template strings.
- **SQL**: `pool.query("SELECT * FROM users WHERE email = $1", [email])`. ORMs (Prisma, Sequelize) parameterise for you — until you use their raw-query escape hatches with string interpolation.
- **React escapes by default**: `{userText}` renders as text. The danger is `dangerouslySetInnerHTML`, `href={userUrl}` (a `javascript:` URL runs code — validate the scheme), and server-side templates that skip escaping. If you must render user HTML, sanitise it with **DOMPurify**.
- **CSP header**: use `helmet` in Express to set `Content-Security-Policy`, so even injected script tags won't run.
- **CSV exports**: prefix dangerous leading characters and quote properly — libraries like `csv-stringify` handle quoting, but formula injection usually needs your own prefix rule.
- Difference from ForenSight: in a web app the attacker usually sends input through **your API**; in ForenSight the input is **already sitting on the disk** before the tool even arrives. Both mean the same thing: never trust it.

### 7. Alternatives we could have used

- **Escape strings for the shell.** Every shell has different rules (`cmd.exe`'s are notoriously irregular). Argument arrays remove the shell entirely.
- **Sanitise HTML with a library** in the report. Unnecessary: the report never needs to render user HTML, so text nodes are simpler and stronger.
- **Mask or redact suspicious strings.** For evidence, values must round-trip unchanged; the fix is to make them inert, not to alter them.

### 8. Remember this

> **Never build commands, queries or markup by gluing strings.** Use argument arrays, parameters and text nodes; route output through one safe chokepoint; and test the built artifact for anything that bypasses it.

## Chapter 29 — Hostile input: bounds, caps, bombs and timeouts

### 1. The problem in plain words

When you parse data from someone who might be an attacker, they can try to:

- **Crash you**: a corrupt length field sends an index out of bounds.
- **Exhaust your resources**: a 42 KB zip that expands to petabytes (**zip bomb**), an archive claiming 100 million entries, an image claiming to be 60,000 × 60,000 pixels, a regex that takes forever on a crafted string (**ReDoS**).
- **Mislead you**: a structure that parses "successfully" into the **wrong answer**. For a forensic tool this is the most dangerous kind.
- **Make you fetch or read things**: XML external entities (**XXE**) that make a parser read local files or call URLs.

The defences every hardened parser uses:

1. **Bounds-check every length and offset before using it**, and stop (don't clamp and continue).
2. **Cap everything the attacker can inflate**: input size, output size, entry count, recursion depth, pages, time.
3. **Trust measured bytes, not declared sizes**: a file's header saying "I'm 1 KB uncompressed" is attacker data.
4. **Check before you allocate**: some libraries allocate for every declared record before your loop's cap can apply.
5. **Never silently truncate**: squeezing a big number into a smaller type can quietly point at the wrong thing.
6. **Time-box** regexes and child processes.
7. **Isolate faults** so one bad file is one disclosed partial result (Chapter 9).

### 2. Where you meet it in real development

- **File upload endpoints**: zip bombs, huge images ("decompression bombs"), SVGs with embedded scripts, PDFs with a billion pages.
- **JSON APIs**: a 2 GB request body, or JSON nested 100,000 levels deep that blows the parser's stack.
- **Regex validation** of emails or URLs with nested quantifiers like `(a+)+$`: one crafted string pins a CPU core for minutes. (Cloudflare had a global outage in 2019 from one regex.)
- **XML parsers** with external entities enabled (XXE) reading `/etc/passwd` or calling internal URLs (SSRF).
- **Image processing** services that decode whatever dimensions a file claims.

### 3. The idea in pseudo-code

```
// TRUSTING DECLARED SIZES
archive = openZip(file)                   // the library allocates one object PER declared entry
for each entry (up to 5,000):             // our cap applies too late
    ...
// A crafted zip declares 100 million entries → memory exhausted before the loop starts.

// FIX: count first, without allocating; refuse beyond a hard ceiling
count = walk central directory records without creating objects
if count > 100,000: skip the archive, and log "SKIPPED READ, not a finding that it's empty"

// DECOMPRESSION: bound what you READ, not what the header claims
read entry bytes up to (20,000 chars × 8)  // never trust entry.declaredLength
keep at most 20,000 characters of text per file

// XML: switch off entity tricks
xmlParser(dtdProcessing = PROHIBIT, externalResolver = NONE)

// BOUNDS BEFORE USE
while pos + 16 <= end:
    length = read uint16 at pos + 8
    if length < 16 or pos + length > end: stop scanning this node   // don't read garbage

// NEVER SILENTLY TRUNCATE
if fileReference has bits 32–47 set: report "structural failure" and fall back
// casting it to 32 bits would silently point at the WRONG file

// IMAGES: check the header before decoding
if fileSize > 25 MB or width × height > 40,000,000 pixels: refuse
decode first frame only → resize to ≤ 200 px → re-encode (never embed original bytes)

// TIME AND OUTPUT
regex with matchTimeout
child process with a timeout AND a cap on captured output → kill the tree when exceeded
```

### 4. What happened in ForenSight

**Zip central-directory bomb** (`ZipEntryScanner.cs`): caps of 500 archives per scan, 200 MB per archive, 5,000 entries listed per archive, 512-char names, and a **100,000-record hard ceiling**. The key insight is in the disclosure text: .NET's `ZipArchive` creates an object for every central-directory record *before* your loop sees the first entry, so a per-entry cap inside the loop is too late. The records are **counted first without allocating**, and an archive over the ceiling is skipped whole — with a disclosure that it's a skipped read, not an empty archive. The path is sanitised before it goes into the report, because the attacker chose it.

**Decompression bombs in documents** (`ContentExtraction.cs`): extracted text is capped at **20,000 characters per file** (*"bounds what we ever keep, not just what we accept in"*), and the bytes **read** from each zip entry are capped, never trusting `ZipArchiveEntry.Length`. XML is parsed with `DtdProcessing.Prohibit` and `XmlResolver = null`, which shuts off XXE and "billion laughs" entity expansion. Further caps: recursion depth 2 (archives inside archives), 50 attachments per container, 200 PDF pages, 200 MiB input.

**Bounds before use, and no silent truncation** (`WindowsRawVolumeReader.cs`): the directory walker checks that 16 bytes are available before reading an entry, and stops if an entry's length is too short or runs past the node. An NTFS file reference has a 48-bit record number; a real one never sets bits 32–47 in this reader's world, so a set bit there is reported as a **structural failure** (and the walk falls back) instead of being cast to 32 bits and silently resolving the *wrong file*. The same file explains why the sequence number must match exactly: the deleted-files collector once *"reported 387 Windows Update files inside ForenSight's own deployment folder, confidently and wrongly"*, because a reused record inherited a deleted directory's number. Misleading output is the worst failure mode.

**Thumbnails** (`ThumbnailStage.cs`): refuse sources over **25 MB** before decoding, read the header and refuse canvases over **40,000,000 pixels** (a few-KB PNG can declare 60000×60000), decode only the first frame, resize to **≤200 px**, and **re-encode** — the report never embeds the suspect's original bytes. Total thumbnails are capped at **64 MB** per scan, degrading to badge-only rows (disclosed) once exhausted.

**Regex timeouts**: log parsers on macOS and Linux use `matchTimeout` as a backstop against crafted lines (*"S5 hardening: matchTimeout bounds worst-case regex time on an attacker-crafted line"*).

**Child processes**: `ProcessRunner` has a timeout and a **cap on captured stdout/stderr**; exceeding either kills the whole process tree (Chapter 8). Symlink resolution stops at **depth 32**, so a link loop can't hang the scan. A **200,000-fact cap** in the deleted-file walk is a backstop against hostile `$MFT` data.

ForenSight's hostile-input tests are **hand-written adversarial cases** (truncations, overlong lengths, cycles). The course notes that coverage-guided **fuzzing** (AFL++, libFuzzer, SharpFuzz for .NET) is the next level up.

### 5. System design view

- **Limits at every layer**: request size limits at the load balancer, body size limits in the app, timeouts on every outbound call, max rows per query, max items per batch.
- **Isolation for risky processing**: run file conversion / image processing in a separate sandboxed worker (container, gVisor, Lambda) with CPU, memory and time limits, so a bomb kills a disposable worker, not your API.
- **Rate limiting and quotas** stop resource exhaustion through volume.
- **Timeouts everywhere**: every network call needs a timeout; a missing one is how one slow dependency takes down a whole system.

### 6. Web development view (Node/Express + React)

- **Body limits**: `express.json({ limit: "1mb" })`; upload limits in `multer` (`limits: { fileSize, files }`).
- **Zip/image handling**: check decompressed size as you stream (stop past a limit), use `sharp` with `limitInputPixels`, and re-encode user images instead of serving originals (this also strips metadata and hidden payloads).
- **ReDoS**: avoid nested quantifiers; use `safe-regex`/`recheck` in CI to detect dangerous patterns, or use the `re2` package (linear-time regex engine) for user-supplied patterns. Node's built-in regex has no timeout, so the pattern itself must be safe.
- **XML**: most Node XML parsers don't resolve external entities by default — keep it that way (`libxmljs` with `noent: false`).
- **JSON depth**: deeply nested JSON can blow the stack in recursive processing; validate structure with a schema (Zod, Ajv) with size limits.
- **Timeouts**: set them on `fetch` (`AbortSignal.timeout(5000)`), database queries (`statement_timeout`), and HTTP servers (`server.requestTimeout`).

### 7. Alternatives we could have used

- **Rely on library defaults.** `ZipArchive` and many XML parsers are not safe against hostile input by default; you have to add the caps.
- **Clamp bad lengths and keep going.** Clamping turns corruption into plausible-looking wrong data. Stopping and disclosing is safer.
- **Embed original images in the report.** Simpler, but it would put the suspect's raw bytes (and any payload or metadata) into the evidence document. Re-encoding a small thumbnail is safer and smaller.

### 8. Remember this

> **Every number in untrusted input is a lie until checked.** Bound it, cap it, count before you allocate, never truncate silently, and give everything a timeout.

## Chapter 30 — Validate at every boundary: paths, traversal and "never overwrite"

### 1. The problem in plain words

**Path traversal** (CWE-22) happens when user input becomes part of a file path and contains `..` or separators, letting it escape the intended folder: `../../etc/cron.d/x`. Related path traps:

- **Prefix checks without a separator**: `"/cases/output-old".startsWith("/cases/out")` is **true**. "Is this inside my folder?" must compare whole path segments.
- **Symlinks**: a path that looks inside your folder may point outside it (and symlink loops can hang you).
- **OS differences**: Windows paths are case-insensitive, Linux paths are case-sensitive; Windows silently strips a trailing dot; names like `CON`, `NUL`, `COM1` open devices, not files.

The general rule: **validate at every trust boundary**, not just the outermost one. If an inner function can be called from somewhere new (tests, another feature, a future API), it must protect itself.

A related robustness rule: **never overwrite something valuable by accident** — make writes idempotent or create a new version.

### 2. Where you meet it in real development

- **File download endpoints**: `GET /download?file=../../.env` leaks your secrets.
- **Zip extraction ("Zip Slip")**: an archive entry named `../../app/server.js` overwrites your code when extracted.
- **Upload storage**: a user uploads a file named `../index.html`.
- **Multi-tenant storage**: checking `path.startsWith("/data/tenant1")` also allows `/data/tenant10`.
- **Report or backup jobs** that write to the same file name every run and silently overwrite yesterday's output.

### 3. The idea in pseudo-code

```
// TRAVERSAL
outputFolder = baseDir + "/" + caseNumber       // caseNumber = "../../Windows/System32"
write report into outputFolder
// RESULT: the report is written OUTSIDE the intended folder.

// FIX: allow-shape, deny-escape validation
validate(caseNumber):
    if empty                         → "required"
    if has / \ : * ? " < > | or control chars → reject
    if it is only dots ("." / "..")  → reject
    if it ends with "."              → reject (Windows strips it silently)
    if it is CON / NUL / COM1 / ...  → reject (Windows device names)
// Validate in the CLI, in the GUI, AND again inside the scan engine itself.

// PREFIX BUG
isInside(path, root): return path.startsWith(root)          // "/cases/output-old" is "inside" "/cases/out"
isInside(path, root): return path == root or path.startsWith(root + separator)   // FIX

// SYMLINKS: compare real paths too, and bound the resolution depth
roots = [givenPath, realPath(givenPath)]    // check both forms
realPath stops after 32 link hops            // a link loop can't hang the scan

// NEVER OVERWRITE
if outputFolder already holds a finished report:
    outputFolder = outputFolder + "/run-<UTC timestamp>"     // and say so in the log
```

### 4. What happened in ForenSight

**The case number names the output folder.** It's typed by a human and maybe pasted from a document, so `CaseNumber.Validate` is an **allow-shape, deny-escape** validator: separators and control characters are rejected outright, `.` and `..` can't climb, a trailing dot is rejected because Windows silently strips it, and `CON`/`NUL`/`COM1`-style names are rejected because on Windows they open a device, not a folder.

**Validate at every boundary.** The CLI and the GUI both validate. `ScanRunner` validates **again**, because it *"is also called in-process by tests and must not be talked into a '../' path segment"*.

**Never overwrite a finished exhibit.** If the case folder already holds a completed report, a second scan for the same case nests under `run-<UTC stamp>` and says so in the footprint log.

**"Is this path ours?"** (`OwnRunPaths.cs`). The tool must never read its own output back as evidence (for example, hashing a growing RAM image it's writing). The check:

- **Appends the separator before `StartsWith`**, so `/cases/out` doesn't "contain" `/cases/output-old`.
- Keeps **both** the given path and the real (symlink-resolved) path, because a directory walker might report either form.
- Uses **ordinal comparison on Linux and case-insensitive comparison on Windows and macOS**, matching each OS's file system.
- Bounds symlink resolution at **depth 32**.
- Prunes at the **directory** level, so its own folders are never entered at all (cheaper, and no file-access side effects).
- Discloses counts: *"did not enter N director(ies) at or inside this run's own --output folder"*.

The same prefix lesson showed up in Chapter 7 (`windows.artifacts.lab` "starting with" `windows.artifacts.`). **String prefix checks on hierarchical names are a recurring bug.** Compare whole segments.

### 5. System design view

- **Object storage instead of file paths**: in S3/GCS, keys are generated by the server (`tenantId/uuid`), never from raw user file names, which removes traversal by design.
- **Tenant isolation at the storage layer**: per-tenant buckets/prefixes with IAM policies, not just an application-level check.
- **Defence in depth for boundaries**: the gateway validates, the service validates, the database has constraints. Each layer assumes the one above might be bypassed.
- **Immutable, versioned outputs**: backups, reports and artifacts are written to new versioned keys (object versioning, content-addressed names), so a bug can't destroy previous results.

### 6. Web development view (Node/Express + React)

- **Safe file serving in Node**: resolve and check containment —
  `full = path.resolve(baseDir, userPath); if (!full.startsWith(baseDir + path.sep)) return 403`. Better still, don't use user input as a path at all: map an id to a stored file record.
- **Express**: `res.sendFile(name, { root: baseDir })` blocks `..` for you; `express.static` is safe for its folder.
- **Uploads**: generate your own file names (`crypto.randomUUID()` + a validated extension); store the original name only as metadata.
- **Zip extraction**: libraries like `yauzl` give you entry names — check each resolved path is inside the target folder (Zip Slip).
- **Validate on the server even if the React form validates**: the client check is UX; the server check is security. Use the same schema (Zod) on both sides, but never rely on the client's.
- **Don't overwrite**: write exports and reports to unique names (`report-2026-10-08T10-42Z.pdf`), and use `fs.open` with the `wx` flag (fail if exists) when overwriting would be a bug.

### 7. Alternatives we could have used

- **Sanitise the case number** (strip bad characters) instead of rejecting it. Silent changes to an evidence identifier are dangerous: two different case numbers could map to the same folder. Rejecting with a clear message is safer.
- **Validate only at the UI.** Tests and future callers would bypass it.
- **Overwrite and warn.** A finished exhibit is evidence; it must never be destroyed by a re-run.

### 8. Remember this

> **Every boundary validates for itself.** Reject escapes instead of "cleaning" them, compare paths by whole segments (and real paths), match each OS's rules — and never let a re-run overwrite a finished result.

# Appendix — Cheat sheet

## All 30 concepts on one page

| # | Concept | The problem | Our fix in ForenSight | Web / Node + React equivalent |
|---|---|---|---|---|
| 1 | Threads vs async | "Async" collector blocked the scheduler | `Task.Run` per collector | Worker threads / Web Workers for CPU work |
| 2 | Race conditions | Shared dedupe set cleared by another module | Per-module set; `HashSet.Add` under a lock | `UNIQUE` constraint, `ON CONFLICT`, `FOR UPDATE` |
| 3 | Shared state | One context overwritten by parallel modules | Record + `with` copy per module | Per-request `req` / `AsyncLocalStorage`; immutable React state |
| 4 | Locks & atomics | 100k progress events, counters | `Interlocked`, `volatile`, double-checked lock | Atomic SQL updates, Redis `INCR`, `setX(x => x+1)` |
| 5 | Exactly-once | 7 modules each built a 90 s index | `ConcurrentDictionary` + `Lazy` | Cache the Promise; React Query dedupe; single-flight |
| 6 | Bounded parallelism | Parallel walks thrash HDD / memory | Cap 4, resource classes, HDD → cap 1 | `p-limit`, pool `max`, BullMQ concurrency |
| 7 | Determinism | Completion order leaked via prefix match | Slot by index, stable sort, exact ids | `Promise.all` order, `ORDER BY ..., id` |
| 8 | Cancellation | Cancel left a RAM acquirer running | Linked tokens, drain, kill process tree | `AbortController`, graceful shutdown, kill process group |
| 9 | Fault isolation | One crash shouldn't end the scan | Three filtered catch arms, keep partial facts | `Promise.allSettled`, Error Boundaries |
| 10 | Testing concurrency | Flaky tests on busy CI | TCS barriers, bounded waits, test seams | Playwright `expect(...).toBeVisible()`, fake timers |
| 11 | Measure first | Optimising by instinct | Footprint gaps, split lines | Tracing, `Server-Timing`, DevTools Performance |
| 12 | Memoization & scope | Same 2.33 GB file hashed twice | Hash once per scan, start early | Redis/LRU with TTL, DataLoader per request |
| 13 | Targeted lookup | Whole-disk index to open 4 files | `$I30` walk with 3-outcome fallback | DB indexes, `EXPLAIN ANALYZE`, avoid N+1 |
| 14 | Batching I/O | 1 KiB reads at 12 MB/s | 4 MiB chunks (knee of the curve) | Batch queries/inserts, bigger stream chunks |
| 15 | Leaky abstractions | Short reads; unaligned tail reads | Loop across runs; whole-cluster reads; enforcing test fake | Stream framing, `bytesRead`, strict mocks |
| 16 | Parallel parse, ordered apply | CPU-bound single-threaded walk | `Parallel.For` into slots, sequential apply, `Span` | Worker pool (`piscina`), main thread applies |
| 17 | Chunked transactions | Long insert froze GUI reads | 2,000-row chunks, lock released between | Batched backfills, yield with `setImmediate` |
| 18 | UI thread | Heavy work freezes UI | `Task.Run` + marshal back + staleness guard; paint first | Web Workers, `useTransition`, abort stale fetches |
| 19 | Push vs pull | Dispatcher flood, beachball | 400 ms snapshot timer, capped log, odometer | `useRef` + interval, throttled sockets |
| 20 | Sampling gaps | Fast modules stayed Pending | Append-only finished set; straggler guard | Event logs / sequence numbers, not just status |
| 21 | Payload size | 177 MB report | Budget, fair share, gzip 6×, log coalescing | `compression`, paginated APIs, honest totals |
| 22 | Lazy load + cache | Decode everything at start | Per-module islands, promise cache, free raw text | `React.lazy`, React Query, prefetch on hover |
| 23 | Render less | 20,000 hidden rows built | 250-row pages, lazy long-field search | Pagination/virtualisation, event delegation |
| 24 | Memory leaks | "Slower the more you click" | One lifecycle per view, release on exit | `useEffect` cleanup, destroy charts |
| 25 | Rendering cost | Blur on live surfaces; flat glass | Solid live surfaces; `cssTarget`; check built output | Animate `transform`/`opacity`, browserslist, Playwright style checks |
| 26 | Fail closed | Null gate = no enforcement | Null throws, loud sentinel, two sites | Auth middleware default-deny, server re-checks |
| 27 | Loud degradation | Collector empty for a week | 3 outcomes, counts, "NOT empty — unread" | Distinct error/empty states, fallback metrics |
| 28 | Injection | Suspect-chosen strings | Argument arrays, `el()` chokepoint, base64 islands | `execFile`, parameterised SQL, React escaping, CSP |
| 29 | Hostile input | Bombs, bad lengths, ReDoS | Count-before-allocate, caps, timeouts, re-encode | Body limits, `sharp` pixel limits, `re2`, timeouts |
| 30 | Boundaries & paths | `../` and prefix bugs | Validate everywhere, separator-aware checks, `run-<stamp>` | `path.resolve` containment, generated file names |

## Ten rules that came up again and again

1. **Measure before you optimise**, and re-measure after.
2. **Shared mutable state is the root of concurrency bugs**: isolate it, make it immutable, or synchronise it — and write down which.
3. **Cache the promise, not the value**, and give every cache a scope you can defend.
4. **Fewer, bigger operations** beat many small ones — up to the knee of the curve.
5. **The UI thread only draws.** Pull snapshots on a timer; never let the event rate set the UI's workload.
6. **Build only what's on screen, release what's off it.**
7. **Don't announce "stopped" until everything has stopped.**
8. **When a safety check can't decide, deny.**
9. **Graceful degradation must be loud**: separate "empty", "unknown" and "failed", and put counts in the output.
10. **Test the real thing**: the real host, the built artifact, the worst finishing order — and break your fix once to prove the test catches it.
