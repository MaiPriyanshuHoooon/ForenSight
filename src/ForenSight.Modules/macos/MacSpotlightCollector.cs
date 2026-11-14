using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// Spotlight store sub-collector for Gateway #22 (docs/gateways/spotlight-store.md): reads the
/// per-volume metadata index at <c>&lt;volume&gt;/.Spotlight-V100/Store-V2/&lt;uuid&gt;/</c> and
/// emits one fact per decoded record that carries at least one property — including
/// <c>_kMDItemFileName</c>, <c>kMDItemWhereFroms</c> (download provenance), and records whose file
/// no longer exists on the volume (the index outlives deletion; see gateway §5).
///
/// Store discovery deliberately mirrors <see cref="FsEventsCollector.CandidateDirectories"/>'s fixed-
/// location approach rather than <c>MacDeletedCollector.ResolveTargetAsync</c>'s <c>stat</c>/<c>
/// diskutil</c> resolution: this module is Gateway #15-family (macOS Lab tier) and is barred from
/// spawning a child process at all (<c>OsArtifactsCliIntegrityTests
/// .No_gateway15_module_spawns_a_child_process</c>), so the boot volume's Data-volume split location
/// is named explicitly rather than resolved.
///
/// The container/table format (header, block walk incl. the real volume store's variable block
/// sizes, LZ4 'bv41' decompression, the attribute and category map tables, and the record's own
/// uint32-length-prefix framing) is proven correct against TWO real stores — see
/// <see cref="SpotlightStoreParser"/>'s class doc for the full byte-level trace. Property-VALUE
/// decode is proven solid on the per-user CoreSpotlight store (thousands of clean, coherent
/// multi-property records) AND on the real volume store: 37,480 of 38,127 records (98.3%) decode a
/// clean _kMDItemFileName, and kMDItemWhereFroms yields real download URLs. An earlier build read
/// 95 of 38,127 because the prefix field before the timestamp was consumed as a fixed 1 byte; it is
/// a varint that happens to be a single 0x00 on the per-user store, so one store "verified" it and
/// the other desynced every property after it. Records that do not decode to exactly their declared
/// length are counted and dropped, never emitted as plausible-looking text.
/// </summary>
internal static class MacSpotlightCollector
{
    private const string Sub = "Spotlight Store";
    private const int MaxVolumes = 64; // defensive cap on the mounted-volumes enumeration, mirrors FsEventsCollector
    private const int MaxStoreDirsPerVolume = 16; // real hosts have exactly one Store-V2/<uuid>; generous headroom only
    private const long MaxStoreFileBytes = 256L * 1024 * 1024; // per-file read cap; only the prefix up to this is parsed, disclosed if hit
    /// <summary>
    /// Records RETAINED with a full property list per store file. It is a retention cap, not a walk cap:
    /// path reconstruction needs the (item, parent, name) of EVERY record, so the parser keeps walking
    /// past this number in name-only mode and the ancestor map is built from all of them. At the old
    /// 50,000 and again at 400,000 the walk itself stopped, and every directory above the stop was
    /// missing from the map (path_complete True on 2 of 221,681 rows). System-owned records are
    /// discarded as they are decoded and do not count against this.
    /// </summary>
    private const int MaxRecordsPerFile = 400_000;
    private static readonly TimeSpan ParseBudget = TimeSpan.FromMinutes(2);

    /// <summary>
    /// §10.7: 25 keys dropped from <c>other_properties</c> — reasoned per-key (§2b), not a blanket
    /// rule. Confirmed present with these EXACT names on the real baseline host (192.3MB across
    /// this one column, 100,874 rows) before being named here.
    ///  - The 16-key calendar-decomposition family: derived arithmetic on the ONE already-useful
    ///    kMDItemContentCreationDate/kMDItemContentModificationDate timestamp (which are NOT in
    ///    this set — only their decompositions are), kept by Spotlight for its own internal
    ///    search-ranking buckets. Answers no triage question a decoded date doesn't already answer.
    ///  - kMDItemContentCreationDate_Ranking / kMDItemInterestingDate_Ranking: Spotlight relevance-
    ///    ranking internals.
    ///  - _kMDItemCreatorCode / _kMDItemTypeCode: 99.9% constant "0" — legacy Classic Mac OS
    ///    four-char codes; the small nonzero tail needs an OSType lookup table this round doesn't
    ///    build (§10.12, declined).
    ///  - _kMDItemDisplayNameWithExtensions: redundant with the already-promoted file_name.
    ///  - _kMDItemIsExtensionHidden: 99.94% constant "0".
    ///  - _kMDItemPrescanCandidate / _kMDItemNodeCount / kMDItemDocumentIdentifier: internal indexer
    ///    bookkeeping.
    /// Dropping only removes a DISPLAY fact — the underlying bytes are still on disk and still
    /// re-parsed on the next scan (Windows Podman-image-baseline precedent, §8.4).
    /// </summary>
    private static readonly HashSet<string> DroppedOtherPropertyKeys = new(StringComparer.Ordinal)
    {
        "_kMDItemContentCreationDateDay", "_kMDItemContentCreationDateHour", "_kMDItemContentCreationDateMonth",
        "_kMDItemContentCreationDateWeekOfMonth", "_kMDItemContentCreationDateWeekOfYear",
        "_kMDItemContentCreationDateWeekday", "_kMDItemContentCreationDateWeekdayOrdinal",
        "_kMDItemContentCreationDateYear",
        "_kMDItemContentModificationDateDay", "_kMDItemContentModificationDateHour",
        "_kMDItemContentModificationDateMonth", "_kMDItemContentModificationDateWeekOfMonth",
        "_kMDItemContentModificationDateWeekOfYear", "_kMDItemContentModificationDateWeekday",
        "_kMDItemContentModificationDateWeekdayOrdinal", "_kMDItemContentModificationDateYear",
        "kMDItemContentCreationDate_Ranking", "kMDItemInterestingDate_Ranking",
        "_kMDItemCreatorCode", "_kMDItemTypeCode",
        "_kMDItemDisplayNameWithExtensions",
        "_kMDItemIsExtensionHidden",
        "_kMDItemPrescanCandidate", "_kMDItemNodeCount", "kMDItemDocumentIdentifier",

        // M2-5, measured on the 671 rows that survive M2-4 in the M0-R exhibit. Every key below was
        // counted on that sweep before being named, and each is dropped for a stated reason (§2b),
        // not because it looked internal.
        //
        // The 16-key START/END date decomposition: the exact same derived-arithmetic family already
        // dropped above for ContentCreation/ContentModification, which simply never extended to the
        // calendar-event pair. 204 rows each; kMDItemStartDate and kMDItemEndDate themselves are
        // KEPT, and M2-5 promotes them to event_start_utc/event_end_utc.
        "_kMDItemStartDateDay", "_kMDItemStartDateHour", "_kMDItemStartDateMonth",
        "_kMDItemStartDateWeekday", "_kMDItemStartDateWeekdayOrdinal", "_kMDItemStartDateWeekOfMonth",
        "_kMDItemStartDateWeekOfYear", "_kMDItemStartDateYear",
        "_kMDItemEndDateDay", "_kMDItemEndDateHour", "_kMDItemEndDateMonth",
        "_kMDItemEndDateWeekday", "_kMDItemEndDateWeekdayOrdinal", "_kMDItemEndDateWeekOfMonth",
        "_kMDItemEndDateWeekOfYear", "_kMDItemEndDateYear",

        // §4C empty or constant, measured: kMDItemRole is present on 353 rows and EMPTY on all 353;
        // _kMDItemAppEntityPriority is "0" on all 577.
        "kMDItemRole", "_kMDItemAppEntityPriority",

        // §4C redundant, measured as an EXACT duplicate of a column that survives — and measured on
        // the UNION, not just the intersection, which is what makes this one safe:
        // kMDItemRelatedUniqueIdentifier == com_apple_mobilecal_calendarItemIdentifier on 204/204
        // rows carrying both, and there are ZERO rows carrying it WITHOUT that key. Nothing is lost.
        //
        // TWO PAIRS THAT LOOKED THE SAME AND ARE NOT DROPPED HERE:
        //  - kMDItemAppEntityTitle == kMDItemDisplayName on 359/359 rows carrying both, so dropping it
        //    looked correct. It is present on 218 further rows where kMDItemDisplayName is ABSENT —
        //    but those carry kMDItemTitle, which is promoted anyway, so measured on the real exhibit
        //    it is the ONLY title on exactly ONE row ("Mentos Zindagi"). One row, and a fallback in
        //    PromotedOtherProperties costs nothing, so it is a fallback rather than a drop: absorbed
        //    where it duplicates, promoted where it is all there is.
        //  - _kMDItemExternalID vs _kMDItemAppEntityInstanceIdentifier match on only 354 of 577 (61%),
        //    so both stay.
        "kMDItemRelatedUniqueIdentifier",

        // Indexer state about the index itself — whether text was indexed, at what schema version,
        // when the updater last ran. Answers a question about Spotlight, never about the user.
        "_kMDItemTextContentIndexExists", "_kMDItemTextContentLength", "_kMDItemContentIndexVersion",
        "_kMDItemUpdaterVersion", "_kMDItemUpdaterRequestedCount", "_kMDItemUpdaterLastRequested",

        // On-device ML bookkeeping: embedding/keyphrase schema versions and serials, and the
        // photo-analysis eligibility flag. §1a machinery — it would all exist had nobody touched
        // the Mac.
        "kMDItemEmbeddingVersion", "_kMDItemEmbeddingsSN", "_kMDItemNeedsEmbeddings",
        "kMDItemKeyphraseVersion", "_kMDItemKeyphrasesSN", "_kMDItemEligibleForPhotosProcessing",

        // Thumbnail/preview render state — §2 names icon and thumbnail caches as system noise, and
        // kind/content_type already answer "what app owns this" better than a thumbnail provider id.
        // §12.7, each measured: _kMDItemInterestingDate equals kMDItemContentModificationDate on every row that has it; the
        // _Ranking keys are day-truncated copies; the others are indexer bookkeeping or an allocation size that file_size answers.
        "_kMDItemInterestingDate", "kMDItemDateAdded_Ranking", "kMDItemContentModificationDate_Ranking",
        "_kMDItemGroupId", "_kMDItemFromImporter", "kMDItemPhysicalSize",

        "_kMDItemThumbnailDataExists", "_kMDItemThumbnailSymbolName", "MDItemThumbnailBundleID",
        "MDItemCachedViewData",
    };

    /// <summary>M2-5 (§4B, "intelligence over raw dumps"): the human-meaningful properties promoted
    /// out of <c>other_properties</c> into named columns, mapped from Apple's raw kMDItem* names to
    /// plain-language ones (§4A). Several sources may feed one column — the FIRST match in this
    /// order wins; a later source is claimed (dropped from other_properties) only when its value EQUALS the column's, otherwise it stays visible in other_properties.
    ///
    /// WHY THESE and not the three the M2-5 proposal named: measured on the M0-R exhibit, 83% of the
    /// rows that survive M2-4 are the user's own contacts (353) and calendar events (204), and their
    /// entire evidentiary payload — a person's name, phone number, nickname, an appointment's start,
    /// end and calendar — was sitting inside a 1,210-character key=value dump. Promoting only
    /// title/displayName/keywords would have left every phone number and every appointment buried.
    /// Populated rows, measured PER ROW over the 671 that survive M2-4: title 613 (91%) ·
    /// content_created_utc 373 · contact_alternate_names 353 · contact_phone_numbers 345 ·
    /// event_start/end/calendar 204 each · description 38 · keywords 6 · contact_organizations 3 ·
    /// contact_email_addresses 1.
    ///
    /// kMDItemAccountHandles is deliberately NOT promoted: measured, its values are a mix of real
    /// phone numbers and localized UI strings ("datos de contactoes"), so it has no single meaning
    /// to name a column after. It stays visible in other_properties, undecoded and unclaimed.
    ///
    /// An EMPTY value never claims a column, and that is not a tidiness rule — it was a measured
    /// recall loss. kMDItemDescription is present but empty on a row whose _kMDItemSnippet holds real
    /// text, so first-match-wins took the empty one and dropped the populated one. The guard fixes
    /// that for every source here, not just the pair it was found on.</summary>
    private static readonly (string Source, string Column)[] PromotedOtherProperties =
    {
        ("kMDItemDisplayName", "title"), ("kMDItemTitle", "title"), ("kMDItemAppEntityTitle", "title"),
        ("kMDItemDescription", "description"), ("_kMDItemSnippet", "description"),
        ("kMDItemContentCreationDate", "content_created_utc"),
        ("_kMDItemCreationDate", "content_created_utc"), // §12.7: the only creation date on a few rows
        ("kMDItemLastUsedDate", "last_opened_utc"),
        ("kMDItemUseCount", "open_count"),
        ("kMDItemDateAdded", "added_to_folder_utc"),
        ("kMDItemDownloadedDate", "downloaded_utc"),
        ("kMDItemContentModificationDate", "content_modified_utc"),
        ("_kMDItemContentChangeDate", "content_modified_utc"), // equal to the line above on 221,531 of 221,560; the only modification date on 121
        ("kMDItemLogicalSize", "file_size"),
        ("kMDItemUserTags", "user_tags"),
        ("kMDItemComment", "finder_comment"),
        ("kMDItemUserSharedSentTransport", "shared_via"),
        ("kMDItemUserSharedSentRecipient", "shared_with"),
        ("kMDItemUserSharedSentSender", "shared_from"),
        ("kMDItemUserSharedSentSenderHandle", "shared_from_handle"),
        ("kMDItemKeywords", "keywords"),
        ("kMDItemPhoneNumbers", "contact_phone_numbers"),
        ("kMDItemEmailAddresses", "contact_email_addresses"),
        ("kMDItemAlternateNames", "contact_alternate_names"),
        ("kMDItemOrganizations", "contact_organizations"),
        ("kMDItemStartDate", "event_start_utc"),
        ("kMDItemEndDate", "event_end_utc"),
        ("kMDItemContainerDisplayName", "event_calendar"),
    };

    /// <summary>§10.7: decodes a handful of UNIVERSAL, host-independent POSIX/macOS uid conventions
    /// — never a guessed username. uid 0 is root on every Unix; uid 99 is the fixed "nobody" account;
    /// UID 501+ is the documented Apple convention for the first human-created account on a Mac
    /// (System Settings has assigned new local users starting at 501 since early Mac OS X). Anything
    /// else (the low system/daemon range) is left undescribed — this pass has no confident mapping
    /// for it, and inventing one would be exactly the "guess dressed as a fact" this codebase's own
    /// gate exists to prevent.</summary>
    internal static string? DescribeOwnerUid(string? rawUid) =>
        rawUid switch
        {
            "0" => "root (system)",
            "99" => "nobody (no owner)",
            _ when int.TryParse(rawUid, out var uid) && uid >= 500 =>
                "non-system user account (macOS assigns UID 501+ to human-created accounts, by convention)",
            _ => null,
        };

    /// <summary>§10.7: Finder's documented label-index enum (0 = none, 1-7 = a fixed color order) —
    /// the same convention AppleScript's own "label index" and Finder's Info panel both use. Returns
    /// null — undecoded, not guessed — for anything outside 0-7 (see the CAUTION at this method's
    /// one call site: the baseline host's only two nonzero values are out of this range).</summary>
    internal static string? DecodeFinderLabel(string? raw) =>
        raw switch
        {
            "0" => "None", "1" => "Gray", "2" => "Green", "3" => "Purple", "4" => "Blue",
            "5" => "Yellow", "6" => "Red", "7" => "Orange",
            _ => null,
        };

    public static Task<IReadOnlyList<Fact>> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.MacOS)
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        var facts = new List<Fact>();
        bool anyStoreDirFound = false;

        foreach (var spotlightRoot in CandidateSpotlightRoots(moduleId, context))
        {
            // No Directory.Exists(spotlightRoot) pre-check here either, for the same reason as the
            // storeV2 check below: if spotlightRoot itself is what's inaccessible, resolving storeV2
            // underneath it fails the exact same way and is disclosed correctly either way.
            var storeV2 = Path.Combine(spotlightRoot, "Store-V2");
            IReadOnlyList<string> storeDirs;
            try
            {
                // Deliberately NOT gated behind Directory.Exists(storeV2) first: verified on this real
                // host that Directory.Exists — like File.Exists — swallows EACCES and returns false,
                // indistinguishable from genuine absence. The real volume store sits at
                // '.Spotlight-V100' with mode drwx--x--- (owner root, group _mds_stores only), so an
                // unprivileged run cannot even traverse INTO it to resolve 'Store-V2' — Directory.Exists
                // on that child path silently reports "not present" for what is actually a permission
                // denial. This is the exact fabrication class the FsEventsCollector bug already taught
                // this codebase: only Directory.EnumerateDirectories itself distinguishes
                // DirectoryNotFoundException (genuinely absent) from UnauthorizedAccessException
                // (denied) — so that's the ONLY call allowed to decide which disclosure fires.
                storeDirs = Directory.EnumerateDirectories(storeV2).Take(MaxStoreDirsPerVolume).ToList();
            }
            catch (UnauthorizedAccessException)
            {
                // Gateway §8 ceiling #1: unelevated, the volume store is unreadable. Disclosed as
                // DENIED, never silently folded into "nothing found" — a denial and an empty index
                // are different forensic facts and must not look the same in the report.
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: listing '{storeV2}' was DENIED (Permission denied) — this run is unelevated. " +
                    "The volume Spotlight store requires elevation to read; this is a denial, not an empty result.");
                continue;
            }
            catch (DirectoryNotFoundException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    // Wording matched by report mac-volumes.js fillerMount — keep in sync.
                    $"{Sub}: '{storeV2}' not present — skipped.");
                continue;
            }
            catch (IOException ex)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: listing '{storeV2}' failed ({ex.GetType().Name}) — skipped, other volumes unaffected.");
                continue;
            }

            // A successful listing that returns nothing used to produce NO entry at all for that
            // volume, so a store directory that exists but is empty was indistinguishable from a
            // candidate the run never reached. Found on the 2026-09-13 elevated sweep, where the boot
            // volume's own store yielded zero facts and the footprint could not say why.
            if (storeDirs.Count == 0)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: '{storeV2}' EXISTS and was listed successfully but holds no store directory — " +
                    "this volume has no Spotlight index right now (indexing disabled with 'mdutil -i off', " +
                    "or the index erased with 'mdutil -E' and not yet rebuilt). Not a denial and not a read " +
                    "failure: there is nothing on disk here to parse.");

            foreach (var storeDir in storeDirs)
            {
                anyStoreDirFound = true;
                CollectOneStoreDir(moduleId, context, spotlightRoot, storeDir, facts);
            }
        }

        // M-FINDING-3 (2026-09-21). The PER-USER CoreSpotlight store was never collected by anything.
        // This class's own doc cites it as one of the two stores the decoder is proven against
        // ("thousands of clean, coherent multi-property records"), and FsEventsCollector hard-excludes
        // 'Library/Metadata/CoreSpotlight/' on the written grounds that "the Spotlight index THIS SAME
        // MODULE parses properly as its own Spotlight Store sub-artifact" — but no code path ever
        // opened it, so that justification was false and those rows were dropped for nothing.
        // Measured on the M0 sweep: the volume stores yielded ONE fact while 60 MB of readable
        // per-user index sat untouched, and FSEvents deleted 15,416 rows pointing at it.
        // Layout differs from the volume store and that is why it needs its own walk: there is no
        // 'Store-V2/<uuid>' level — 'index.spotlightV3' IS the store directory. It is also owned by
        // the user (mode 0700), so unlike the volume store it needs no elevation.
        foreach (var storeDir in PerUserStoreDirs(moduleId, context))
        {
            anyStoreDirFound = true;
            CollectOneStoreDir(moduleId, context, Path.GetDirectoryName(storeDir) ?? storeDir, storeDir, facts, perUser: true);
        }

        if (!anyStoreDirFound)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: no 'Store-V2/<uuid>' directory was found on any candidate volume this run — " +
                "either every candidate volume path was absent/denied (see entries above) or none has " +
                "an active Spotlight index (e.g. 'mdutil -i off', or the index was erased with 'mdutil -E' " +
                "— gateway ceiling #2: the store is a cache, not a durable log).");

        context.Progress.ReportItems(facts.Count);
        return Task.FromResult<IReadOnlyList<Fact>>(facts);
    }

    /// <summary>Every per-user CoreSpotlight store directory, across all user homes:
    /// <c>~/Library/Metadata/CoreSpotlight/&lt;domain&gt;/index.spotlightV3</c>. The domain level is
    /// enumerated rather than named — a real host carries several ('Priority',
    /// 'NSFileProtectionCompleteUntilFirstUserAuthentication', and more appear with OS releases), and
    /// hardcoding the ones this Mac happens to have is how the FsEvents '/.fseventsd' bug shipped.
    /// Like the volume walk above, EnumerateDirectories is the ONLY call allowed to decide absent vs
    /// denied, because Directory.Exists swallows EACCES and would report a denial as absence.</summary>
    internal static IReadOnlyList<string> PerUserStoreDirs(string moduleId, CollectionContext context)
    {
        var storeDirs = new List<string>();
        foreach (var home in BrowserHomes.ResolveHomeDirectories(moduleId, context))
        {
            var coreSpotlight = Path.Combine(home, "Library", "Metadata", "CoreSpotlight");
            IReadOnlyList<string> domains;
            try
            {
                domains = Directory.EnumerateDirectories(coreSpotlight).Take(MaxVolumes).ToList();
            }
            catch (UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: listing '{coreSpotlight}' was DENIED (Permission denied) — this user's " +
                    "per-user Spotlight index could not be reached. A denial, not an empty index.");
                continue;
            }
            catch (DirectoryNotFoundException) { continue; }
            catch (IOException ex)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: listing '{coreSpotlight}' failed ({ex.GetType().Name}) — skipped, other homes unaffected.");
                continue;
            }

            foreach (var domain in domains)
            {
                var candidate = Path.Combine(domain, "index.spotlightV3");
                // A store directory is identified by the file the parser actually needs, not by the
                // directory existing: several CoreSpotlight domains are present but hold no index.
                try
                {
                    if (File.Exists(Path.Combine(candidate, "store.db"))
                        || File.Exists(Path.Combine(candidate, ".store.db")))
                        storeDirs.Add(candidate);
                }
                catch (IOException) { /* unreadable domain, other domains unaffected */ }
                catch (UnauthorizedAccessException) { /* ditto */ }
            }
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            storeDirs.Count == 0
                ? $"{Sub}: no per-user CoreSpotlight store (~/Library/Metadata/CoreSpotlight/<domain>/" +
                  "index.spotlightV3) was found in any home this run."
                : $"{Sub}: {storeDirs.Count:N0} per-user CoreSpotlight store(s) found and parsed — " +
                  string.Join(", ", storeDirs));
        return storeDirs;
    }

    /// <summary>Every candidate location for <c>.Spotlight-V100</c>: the pre-Catalina/non-split root,
    /// the Catalina+ boot volume's real Data-volume split location (named explicitly — this module
    /// cannot shell out to <c>diskutil</c> to resolve it, see class doc), and every other locally-
    /// mounted fixed volume's own <c>.Spotlight-V100</c>. Mirrors
    /// <see cref="FsEventsCollector.CandidateDirectories"/> exactly (same verified DriveInfo caveats).</summary>
    internal static IReadOnlyList<string> CandidateSpotlightRoots(string moduleId, CollectionContext context)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var dirs = new List<string>();
        void AddCandidate(string dir) { if (seen.Add(dir)) dirs.Add(dir); }

        AddCandidate("/.Spotlight-V100"); // pre-Catalina / non-split hosts
        // Catalina+ System/Data split: verified on a real host (Gateway #22 §1) that the real store
        // lives here and is NOT firmlinked to /. A fixed OS location, not a user path.
        AddCandidate("/System/Volumes/Data/.Spotlight-V100");

        DriveInfo[] drives;
        try
        {
            drives = DriveInfo.GetDrives();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: enumerating mounted volumes failed ({ex.GetType().Name}) — only the two fixed candidates were checked.");
            return dirs;
        }

        // Exempt from the volume boundary (operator, 2026-11-13): a fixed-path, OS-kept record of acts made while a drive was attached; never a tree walk. Disclosed below.
        var mountedFixed = drives.Where(d => d.DriveType == DriveType.Fixed).Take(MaxVolumes).Select(d => d.Name).ToList();
        foreach (var root in mountedFixed)
            AddCandidate(Path.Combine(root, ".Spotlight-V100"));
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: read the fixed-path '.Spotlight-V100' of {mountedFixed.Count:N0} mounted volume(s) ({string.Join(", ", mountedFixed)}) — an OS-maintained record of what was done while each was attached, not a scan of the drive; no other path on those volumes was opened.");

        return dirs;
    }

    private static void CollectOneStoreDir(
        string moduleId, CollectionContext context, string spotlightRoot, string storeDir, List<Fact> facts, bool perUser = false)
    {
        var diag = new SpotlightStoreParser.TableDiagnostics();
        IReadOnlyDictionary<long, SpotlightStoreParser.AttributeInfo> attrTable;
        IReadOnlyDictionary<long, string> catTable;
        SpotlightStoreParser.IndexTables? indexes;
        try
        {
            var attrOffsets = ReadCapped(Path.Combine(storeDir, "dbStr-1.map.offsets"), moduleId, context);
            var attrData = ReadCapped(Path.Combine(storeDir, "dbStr-1.map.data"), moduleId, context);
            var catOffsets = ReadCapped(Path.Combine(storeDir, "dbStr-2.map.offsets"), moduleId, context);
            var catData = ReadCapped(Path.Combine(storeDir, "dbStr-2.map.data"), moduleId, context);
            if (attrOffsets is null || attrData is null || catOffsets is null || catData is null)
                return; // already disclosed by ReadCapped
            attrTable = SpotlightStoreParser.ParseAttributeTable(attrOffsets, attrData, diag);
            catTable = SpotlightStoreParser.ParseCategoryTable(catOffsets, catData, diag);
            // dbStr-4 (content-type tree) and dbStr-5 (Kind) are optional: a store without them still parses, but Kind and the type tree cannot be resolved and that is disclosed below.
            var tree = TryReadIndexTable(storeDir, 4, false, moduleId, context, diag);
            var kind = TryReadIndexTable(storeDir, 5, true, moduleId, context, diag);
            if (tree is null)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: '{storeDir}' has no readable dbStr-4 index table, so the content-type tree cannot be resolved for this store and is left out rather than guessed.");
            if (kind is null)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: '{storeDir}' has no readable dbStr-5 index table, so Kind cannot be resolved for this store and is left out rather than guessed.");
            indexes = tree is null && kind is null ? null : new SpotlightStoreParser.IndexTables(tree, kind);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: reading the attribute/category tables under '{storeDir}' failed ({ex.GetType().Name}) — this store directory skipped.");
            return;
        }

        if (diag.Any)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{storeDir}' lookup tables were cut to stay bounded — {diag.ListsCapped:N0} id list(s) over the per-list cap, " +
                $"{diag.StringsCapped:N0} string(s) over the length cap" + (diag.IdBudgetHit ? ", the table-wide id budget was reached" : "") +
                (diag.StringBudgetHit ? ", the table-wide string budget was reached" : "") + ". Affected Kind, content-type and attribute names may be truncated or missing; this is a hostile or corrupt store signature.");
        if (attrTable.Count == 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{storeDir}' attribute table decoded to zero entries — not a recognizable Spotlight store, skipped.");
            return;
        }

        // §10.2: store.db and .store.db are two on-disk GENERATIONS of the SAME index (confirmed on
        // a real host: identical file sizes, different mtimes). Parse both fully first, THEN merge
        // on ItemId — emitting one fact per generation independently counted every real item twice.
        var generations = new List<(string Generation, IReadOnlyList<SpotlightStoreParser.SpotlightRecord> Records)>();
        // ONE map for the store directory, filled in precedence order (store.db first, first writer wins) so a renamed directory keeps its live name.
        var ancestors = new Dictionary<long, (long ParentId, string Name)>();
        var untrusted = new HashSet<long>();
        var systemOwnedIds = new HashSet<long>(); // items store.db says are system-owned: a stale .store.db copy must not resurrect them
        var discardNotes = new List<string>();
        foreach (var (fileName, generation) in new[] { ("store.db", "store.db"), (".store.db", ".store.db") })
        {
            var records = ParseOneGeneration(moduleId, context, storeDir, fileName, generation, attrTable, catTable, indexes, ancestors, untrusted, systemOwnedIds, discardNotes);
            if (records is not null)
                generations.Add((generation, records));
        }
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: path-map entries from a generation whose parse aborted part-way are kept (the sibling generation and the entries already read stand). " +
            "The liveness check (is the indexed file still on disk) walks each path component without following symlinks or network/automount points, but a live process could swap a directory for a link between two components; that race is not closed.");
        var before = facts.Count;
        facts.AddRange(MergeGenerationsIntoFacts(moduleId, spotlightRoot, storeDir, generations, ancestors, untrusted, volumeRooted: !perUser));
        if (facts.Skip(before).Any(f => f.Fields.ContainsKey("where_froms")))
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: where_froms is download provenance decoded from the Spotlight metadata store. It is recorded by the OS " +
                "at index time; it is not proof the user performed the download, and the store is a cache whose entries are evicted over time.");
        if (OsCatalogueSkipped + ThirdPartyToolkitToolsKept > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {OsCatalogueSkipped:N0} record(s) were hard-excluded as OS CATALOGUE — the indexed " +
                "object is one the operating system lists for itself rather than anything a person did: a " +
                "System Settings pane (com.apple.systempreference.prefpane) or a Siri/Spotlight suggested-action " +
                "entry written by com.apple.duetexpertd (public.item, whose payload is an application menu-item " +
                "id). They are in NEITHER facts.json NOR report.html. The filter is on the record's CONTENT " +
                "TYPE — what the indexed object IS — and deliberately NOT on its bundle id: every row in the " +
                "per-user CoreSpotlight index carries a com.apple.* bundle id, so a bundle-id rule would also " +
                "have removed the user's own contacts, calendar events and notes, which Apple daemons write. " +
                "Contacts, calendar events, notes, reminders and window tabs are kept in full. Per content type " +
                $"(zero shown): {string.Join("; ", OsCatalogueSkippedByType.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key}={kv.Value}"))}. " +
                "com.apple.help.topic (Apple Help articles) and com.apple.toolkit.tool (the stock Shortcuts/App Intents action list) were added 2026-11-14; neither carried an interaction attribute on the measured host. " +
                "com.apple.toolkit.tool is dropped ONLY when its action id (kMDItemIdentifier, else _kMDItemExternalID) starts with com.apple. or is.workflow.; " +
                $"a third-party app's App Intents action of the same type is kept ({ThirdPartyToolkitToolsKept:N0} kept this run).");

        if (NonHumanOwnedSkipped + discardNotes.Count > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: records were hard-excluded as SYSTEM-OWNED " +
                $"(set aside while parsing, per generation: {(discardNotes.Count == 0 ? "none" : string.Join("; ", discardNotes))}; " +
                $"further {NonHumanOwnedSkipped:N0} merged item(s) excluded at the merge) — the indexed " +
                "file belongs to root or to a daemon account (_kMDItemOwnerUserID below 500, or the " +
                "unset/nobody sentinel), so the record traces the OS indexing its own files rather than " +
                "anything a person did (CLAUDE.md §1a). They are in NEITHER facts.json NOR report.html. " +
                "Records owned by a human account (UID 500+) and records carrying no owner field at all " +
                "are kept. These records still serve as PATH ANCESTORS for the user files beneath them, " +
                "so excluding them costs no location evidence.");
    }

    /// <summary>Reads <c>dbStr-N.map.{offsets,data}</c> as an id-list table, or null when either file is absent or unreadable (the caller discloses the loss).</summary>
    private static IReadOnlyDictionary<long, int[]>? TryReadIndexTable(
        string storeDir, int n, bool extraByte, string moduleId, CollectionContext context, SpotlightStoreParser.TableDiagnostics diag)
    {
        try
        {
            var offsets = ReadCapped(Path.Combine(storeDir, $"dbStr-{n}.map.offsets"), moduleId, context);
            var data = ReadCapped(Path.Combine(storeDir, $"dbStr-{n}.map.data"), moduleId, context);
            return offsets is null || data is null ? null : SpotlightStoreParser.ParseIndexTable(offsets, data, extraByte, diag);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>The OS's own ownership record: a file owned by root or a daemon account (uid below 500, or the unset/nobody sentinel). A record with no owner at all is NOT system-owned: an absent field is not evidence, and guessing against the suspect is the one direction never to guess.</summary>
    internal static bool IsSystemOwned(IReadOnlyDictionary<string, string> props) =>
        props.TryGetValue("_kMDItemOwnerUserID", out var ownerRaw)
        && long.TryParse(ownerRaw, out var uid) && (uid < 500 || uid >= 4294967294L);

    /// <summary>Reads and parses ONE generation file, firing every disclosure this used to fire
    /// inline before the §10.2 merge existed (parse stats, size cap, malformed store, zero-property
    /// store) — only the fact-building step moved out, into <see cref="MergeGenerationsIntoFacts"/>.
    /// Returns null when the file is absent/denied/unreadable/malformed (already disclosed by
    /// <see cref="ReadCapped"/> or the catch block below).</summary>
    private static IReadOnlyList<SpotlightStoreParser.SpotlightRecord>? ParseOneGeneration(
        string moduleId, CollectionContext context, string storeDir, string fileName, string generation,
        IReadOnlyDictionary<long, SpotlightStoreParser.AttributeInfo> attrTable,
        IReadOnlyDictionary<long, string> catTable, SpotlightStoreParser.IndexTables? indexes,
        Dictionary<long, (long ParentId, string Name)> ancestors, HashSet<long> untrusted, HashSet<long> systemOwnedIds, List<string> discardNotes)
    {
        var path = Path.Combine(storeDir, fileName);
        var bytes = ReadCapped(path, moduleId, context);
        if (bytes is null) return null; // already disclosed by ReadCapped (absent/denied/failed)

        SpotlightStoreParser.ParseStats stats;
        IReadOnlyList<SpotlightStoreParser.SpotlightRecord> records;
        try
        {
            records = SpotlightStoreParser.ParseStore(bytes, attrTable, catTable, out stats, MaxRecordsPerFile, ParseBudget,
                indexes, ancestors, IsSystemOwned, untrusted, systemOwnedIds);
        }
        catch (Exception ex)
        {
            // Fault isolation (gateway §3): this ONE generation's parse aborted — the sibling
            // generation and every other store directory are unaffected.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: parsing '{path}' aborted on a malformed/hostile store ({ex.GetType().Name}) — isolated; other sources unaffected.");
            return null;
        }

        // The live generation's ownership verdict stands: an item it calls system-owned is not re-emitted from the stale copy.
        var shadowSkipped = 0;
        if (generation != "store.db" && systemOwnedIds.Count > 0)
        {
            var kept = records.Where(r => !systemOwnedIds.Contains(r.ItemId)).ToList();
            shadowSkipped = records.Count - kept.Count;
            records = kept;
        }
        if (stats.RecordsDiscarded + shadowSkipped > 0)
            discardNotes.Add($"{generation} {stats.RecordsDiscarded:N0}" + (shadowSkipped > 0 ? $" + {shadowSkipped:N0} skipped because store.db marks them system-owned" : ""));

        var causes = stats.TruncationCauses is { Count: > 0 } c
            ? " Stopped at: " + string.Join("; ", c.OrderByDescending(k => k.Value).Take(5).Select(k => $"{k.Key} x{k.Value:N0}")) + "."
            : "";
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: parsed '{path}' — {stats.BlocksDecoded:N0}/{stats.BlocksTotal:N0} data blocks decompressed " +
            $"({stats.BlocksFailedDecompress:N0} failed, {stats.BlocksUnrecognizedMagic:N0} non-data blocks skipped). " +
            $"{stats.RecordsWalked:N0} record headers were walked and {stats.AncestorsRecorded:N0} (item, parent, name) triples fed the path map; " +
            $"{stats.RecordsParsed:N0} records were kept with a full property list ({stats.RecordsDiscarded:N0} more were decoded and set aside as system-owned), " +
            $"{stats.RecordsMalformedSkipped:N0} malformed/skipped, and {stats.RecordsPropertyLoopTruncated:N0} were dropped because their property list " +
            "could not be decoded to its declared length (those contribute only their header and file name to the path map, never a fact; a name decoded after other properties marks every path through it as not reconstructed)." + causes +
            $" {stats.PropertiesDecoded:N0} property values decoded." +
            (stats.BlocksCutShort > 0 ? $" {stats.BlocksCutShort:N0} block walk(s) ended on a zero or oversized record length, so the remainder of those blocks was NOT walked." : "") +
            (stats.RecordCapHit ? $" TRUNCATED: the {MaxRecordsPerFile:N0}-record retention cap was reached; {stats.RecordsPastCap:N0} further records reached past the cap and were read for names only: they were NOT evaluated for ownership or emitted ({stats.PastCapTruncated:N0} of them could not even yield a name). " +
                "A name read this way is trusted only when it is the record's first property; any other is marked unproven, so paths through it are reported as not reconstructed." +
                (!stats.TimeBudgetHit && stats.BlocksCutShort == 0 && !stats.AncestorCapHit ? " Every record was still walked for the path map." : "") : "") +
            (stats.AncestorCapHit ? " TRUNCATED: the path map reached its hard entry cap, so later records are missing from it and their paths are reported as not reconstructed." : "") +
            (stats.TimeBudgetHit ? $" TRUNCATED: hit the {ParseBudget.TotalMinutes:N0}-minute parse budget for this file, so records after that point are in NEITHER the facts NOR the path map." : ""));

        if (bytes.LongLength >= MaxStoreFileBytes)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{path}' is at least {MaxStoreFileBytes / (1024 * 1024):N0}MB — only that much of the file " +
                "was read and parsed (per-file size cap); records past that point in the file are NOT represented.");

        if (records.Count > 0 && !records.Any(r => r.Properties.Count > 0))
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{path}' decoded {records.Count:N0} record(s) but none carried any recognizable " +
                "property (every property loop stopped on its very first entry) — no facts emitted from this file.");

        return records;
    }

    /// <summary>
    /// §10.2: merges every generation's property-bearing records on ItemId into ONE fact per item —
    /// CLAUDE.md §2c's own "one act, one row" rule applied to a macOS-specific shape (the same item
    /// indexed twice, once per on-disk generation, is one act of indexing). An item present in only
    /// ONE generation is kept as its own single-generation row (empty on this measured host — the
    /// multiplicity histogram has no "1:" bucket — but NOT assumed away): the shadow (.store.db)
    /// generation can hold an item already evicted from the live one, which is deleted-file evidence
    /// and the evidentially interesting half of a divergence, never silently required to pair up.
    /// Pure/no I/O — unit-testable directly against synthetic <see cref="SpotlightStoreParser.SpotlightRecord"/>
    /// values, no real store fixture needed.
    /// </summary>
    /// <summary>How many records the last <see cref="MergeGenerationsIntoFacts"/> call hard-excluded as
    /// system-owned, so the collector can disclose the count rather than absorb it silently.</summary>
    internal static int NonHumanOwnedSkipped { get; private set; }

    /// <summary>M2-4 count — OS-catalogue rows dropped by content type. Surfaced for the footprint
    /// disclosure and asserted by the tests, never inferred from a total.</summary>
    internal static int OsCatalogueSkipped { get; private set; }

    /// <summary>
    /// Content types that are the operating system's own catalogue rather than anything a person
    /// did, measured on the whole-disk macOS sweep of 2026-09-22:
    ///
    ///   com.apple.systempreference.prefpane  715 rows — the stock System Settings pane list.
    ///   public.item                          598 rows — Siri/Spotlight "suggested action" entries
    ///                                        written by com.apple.duetexpertd, whose payload is a
    ///                                        menu-item domain id (…menuitemcom.apple.Terminal).
    ///
    /// Both fail CLAUDE.md §1a's test outright: had the person been asleep, the OS would still
    /// index its own settings panes and its own menu bars.
    ///
    /// KEYED ON THE CONTENT TYPE, NOT THE BUNDLE ID, AND THAT IS THE WHOLE POINT. Every row in the
    /// per-user CoreSpotlight index carries a com.apple.* bundle id — contacts are written by
    /// com.apple.contactsd, calendar events by com.apple.CalendarUI — so a bundle-id rule would have
    /// deleted 353 contacts, 204 calendar events and 35 notes/shortcuts rows: the user's own address
    /// book, filed under Apple's name because an Apple daemon is what wrote the index. §1b in one
    /// line — the bundle id names the WRITER, the content type names the OBJECT.
    ///
    /// public.item was checked for exclusivity before being listed: all 598 rows belong to
    /// duetexpertd and none to any other producer. A generic UTI shared with a user-facing producer
    /// would not be safe here.
    /// </summary>
    internal static readonly HashSet<string> OsCatalogueContentTypes = new(StringComparer.Ordinal)
    {
        "com.apple.systempreference.prefpane",
        "public.item",
        "com.apple.help.topic", // S11: Apple Help articles, 4,014 rows measured, none with an interaction attribute
    };

    // S11: toolkit.tool is gated on the action id (the OBJECT), not the type: only Apple's stock catalogue drops.
    internal const string ToolkitToolType = "com.apple.toolkit.tool";

    // Stock Shortcuts/App Intents action: kMDItemIdentifier (fallback _kMDItemExternalID) under com.apple. or is.workflow.; absent id = keep.
    internal static bool IsStockToolkitTool(IReadOnlyDictionary<string, string> props)
    {
        if (!props.TryGetValue("kMDItemIdentifier", out var id) || id.Length == 0) props.TryGetValue("_kMDItemExternalID", out id);
        return id is { Length: > 0 } && (id.StartsWith("com.apple.", StringComparison.Ordinal) || id.StartsWith("is.workflow.", StringComparison.Ordinal));
    }

    /// <summary>S11 count of toolkit.tool rows kept because their action id is not Apple's (third-party App Intents).</summary>
    internal static int ThirdPartyToolkitToolsKept { get; private set; }

    /// <summary>S11 per-type counts of the last merge, so the footprint prints every type including zero.</summary>
    internal static Dictionary<string, int> OsCatalogueSkippedByType { get; private set; } = new();

    internal static IReadOnlyList<Fact> MergeGenerationsIntoFacts(
        string moduleId, string spotlightRoot, string storeDir,
        IReadOnlyList<(string Generation, IReadOnlyList<SpotlightStoreParser.SpotlightRecord> Records)> generations,
        IReadOnlyDictionary<long, (long ParentId, string Name)>? ancestors = null,
        ISet<long>? untrustedNames = null, bool volumeRooted = true)
    {
        var facts = new List<Fact>();

        // Path reconstruction (gateway §4) draws from the parser's ONE precedence-ordered map: every record the walk reached, system-owned ones included
        // (LOAD-BEARING: /Users itself is root-owned, so dropping them would sever the chain of every user file beneath it).
        // Called without a map (pure use in tests), it is built here from the records in the same precedence order, first writer wins.
        IReadOnlyDictionary<long, (long ParentId, string Name)> byItem;
        if (ancestors is not null) byItem = ancestors;
        else
        {
            var built = new Dictionary<long, (long ParentId, string Name)>();
            foreach (var (_, records) in generations.OrderBy(g => g.Generation == "store.db" ? 0 : 1))
                foreach (var r in records)
                    if (r.Properties.TryGetValue("_kMDItemFileName", out var fn) && fn.Length > 0)
                        built.TryAdd(r.ItemId, (r.ParentId, fn));
            byItem = built;
        }

        // Group every property-bearing record (§ same "nothing recoverable" skip as before merge
        // existed) across ALL generations by item id.
        var byItemId = new Dictionary<long, List<(string Generation, SpotlightStoreParser.SpotlightRecord Record)>>();
        foreach (var (generation, records) in generations)
            foreach (var r in records)
            {
                if (r.Properties.Count == 0) continue; // nothing recoverable — not worth a fact
                if (!byItemId.TryGetValue(r.ItemId, out var list))
                    byItemId[r.ItemId] = list = new List<(string, SpotlightStoreParser.SpotlightRecord)>();
                list.Add((generation, r));
            }

        // store.db is the LIVE generation; its values win when both generations disagree on a
        // property for the same item — an explicit, disclosed precedence rather than "whichever the
        // dictionary iterated last". .store.db's own values are never lost: the item still carries
        // BOTH generation names and the true record_count either way.
        static int GenerationRank(string g) => g == "store.db" ? 0 : 1;

        var nonHumanOwned = 0;
        var osCatalogue = 0;
        var osCatalogueByType = OsCatalogueContentTypes.Append(ToolkitToolType).ToDictionary(t => t, _ => 0, StringComparer.Ordinal);
        var thirdPartyTools = 0;

        foreach (var (itemId, entries) in byItemId)
        {
            var canonical = entries.OrderBy(e => GenerationRank(e.Generation)).First().Record;

            // §1a HARD-EXCLUDE, on the OS's own ownership record rather than on a path or a content
            // type (§2b: prefer a native signal). A Spotlight record for a file owned by root or by a
            // system daemon is the OS indexing its own furniture — it is not a trace of anything a
            // person did, and no suspect can make root own a file without already being root, so
            // there is nothing to hide behind it. Measured on the real boot volume: 32,351 of 49,992
            // rows (65%) are UID 0, and they SUBSUME the entire Xcode-toolchain question (all 24,287
            // public.c-header / mig-source / iig-source rows are inside that set), which is the
            // §10.4 filter this programme was blocked on for two rounds.
            //
            // Checked for evidence loss: the only root-owned rows under a user home are 61 vendor
            // installer directories (Spitfire Audio's crash-report tree). The survivors are Dropbox
            // 4,685, Desktop 2,872, Downloads 683 — the user's own material.
            //
            // 500 is the boundary DescribeOwnerUid already documents; 4294967294+ is the unset/nobody
            // sentinel. A record carrying NO owner at all is KEPT — an absent field is not evidence of
            // system ownership, and guessing against the suspect is the one direction never to guess.
            if (IsSystemOwned(canonical.Properties))
            {
                nonHumanOwned++;
                continue;
            }

            // M2-4. The per-user CoreSpotlight index (~/Library/Metadata/CoreSpotlight) holds the
            // OS's own catalogues alongside the user's records. 100% of its rows carry a com.apple.*
            // bundle id, so the obvious rule — drop on the bundle id — deletes the user's contacts,
            // calendar and notes. That field names the DAEMON THAT WROTE the record (contactsd,
            // CalendarUI), which CLAUDE.md §1b says can never carry a filter. The CONTENT TYPE names
            // the OBJECT, so that is what is keyed on here.
            if (canonical.Properties.TryGetValue("kMDItemContentType", out var catalogueType)
                && OsCatalogueContentTypes.Contains(catalogueType))
            {
                osCatalogue++;
                osCatalogueByType[catalogueType]++;
                continue;
            }
            if (catalogueType == ToolkitToolType)
            {
                if (IsStockToolkitTool(canonical.Properties)) { osCatalogue++; osCatalogueByType[ToolkitToolType]++; continue; }
                thirdPartyTools++;
            }

            var sourceGenerations = entries.Select(e => e.Generation).Distinct().OrderBy(GenerationRank);

            var fields = new Dictionary<string, string?>
            {
                // Both are volume inode numbers in the SAME namespace, rendered in the same base so a
                // reader can join the two columns by eye: parent_id names the directory whose own row
                // carries that value as item_id. Decimal, not hex — the old "0x" prefix on item_id
                // implied an address/hash it structurally is not.
                ["item_id"] = itemId.ToString(),
                ["parent_id"] = canonical.ParentId.ToString(),
                ["last_updated_utc"] = canonical.LastUpdatedUtc?.ToString("O"),
                ["source_generation"] = string.Join(", ", sourceGenerations),
                ["record_count"] = entries.Count.ToString(),
                ["source_store_dir"] = storeDir,
                ["volume"] = spotlightRoot,
            };

            if (canonical.Properties.TryGetValue("_kMDItemFileName", out var fileNameVal))
                fields["file_name"] = fileNameVal;
            if (canonical.Properties.TryGetValue("kMDItemContentType", out var contentType) && contentType.Length > 0)
                fields["content_type"] = contentType;
            if (canonical.Properties.TryGetValue("kMDItemWhereFroms", out var whereFroms))
            {
                fields["where_froms"] = whereFroms; // the provenance caveat is one footprint line, not a paragraph on every row
            }

            // §10.7: promoted out of other_properties — a plainer Finder-facing signal than the raw
            // UTI (kind), and genuine "User Context" per §4B that instantly separates the human
            // account's own files from system/container noise (owner_uid/owner_gid).
            if (canonical.Properties.TryGetValue("kMDItemKind", out var kind) && kind.Length > 0)
                fields["kind"] = kind;
            if (canonical.Properties.TryGetValue("_kMDItemOwnerUserID", out var ownerUid))
            {
                fields["owner_uid"] = ownerUid;
                fields["owner_uid_note"] = DescribeOwnerUid(ownerUid);
            }
            if (canonical.Properties.TryGetValue("_kMDItemOwnerGroupID", out var ownerGid))
                fields["owner_gid"] = ownerGid;
            // §10.7 CAUTION: promote the field so a genuine label is visible when the value IS in
            // the documented 0-7 range, but do NOT trust the two anomalous non-zero values measured
            // on the baseline host ("222545473", not a valid Finder label index) as a real color —
            // the same undecoded-bitfield posture kMDItemWhereFroms's own class doc already
            // discloses. The raw value is always kept even when undecoded.
            // "0" is no label at all: 221,680 rows said "None", which answers nothing (§4C). A real label still shows.
            if (canonical.Properties.TryGetValue("_kMDItemFinderLabel", out var finderLabelRaw) && finderLabelRaw != "0")
            {
                fields["finder_label_raw"] = finderLabelRaw;
                fields["finder_label"] = DecodeFinderLabel(finderLabelRaw) ??
                    "Unrecognised value — not in Finder's documented 0-7 label range; reported raw, not interpreted";
            }

            // Per-user CoreSpotlight rows are not volume-rooted (parent 0 means "no parent", not "the volume root"), so no path, liveness or absence claim is made for them.
            if (volumeRooted && byItem.ContainsKey(itemId))
            {
                var (path2, complete) = BuildItemPath(itemId, byItem, untrustedNames);
                fields["path_complete"] = complete.ToString();
                // Only emitted when the chain actually resolved. An unresolved chain yields "/name", which
                // reads as "this file sat at the volume root" — a claim about where evidence lived that the
                // data does not support, so it stays unasserted.
                if (!complete)
                    fields["path_fidelity"] = "NOT RECONSTRUCTED — the parent chain did not resolve, so no path " +
                        "is claimed for this record. The file name is reported on its own; where the file lived " +
                        "is unknown from this artifact alone.";
                else
                {
                    fields["reconstructed_path"] = path2;
                    // Resolved against the volume the store was FOUND on, not the boot volume: a store under
                    // /Volumes/EXTERNAL reconstructs paths rooted at "/", and stat'ing those on the examiner's
                    // own boot disk reported files that are sitting on the mounted external drive as deleted.
                    // The VOLUME is spotlightRoot's parent — spotlightRoot itself ends in ".Spotlight-V100",
                    // and joining a reconstructed path onto that stats a path that cannot exist, which would
                    // have reported every indexed file as deleted the moment reconstruction started working.
                    var volumeRoot = Path.GetFullPath(Path.GetDirectoryName(spotlightRoot) ?? spotlightRoot);
                    var livePath = Path.GetFullPath(Path.Combine(volumeRoot, path2.TrimStart('/')));
                    var contained = livePath.StartsWith(
                        volumeRoot.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar,
                        StringComparison.Ordinal) || livePath == volumeRoot;
                    // A recovered name is seized-media data and may contain "..", so a path that escapes the
                    // volume is never stat'ed and never judged.
                    var liveness = contained
                        ? MacDeletedCollector.CheckLiveness(livePath)
                        : MacDeletedCollector.Liveness.Undeterminable;
                    fields["liveness_checked_at"] = contained ? livePath : "(not checked — reconstructed path escaped the volume root)";
                    fields["liveness"] = liveness switch
                    {
                        MacDeletedCollector.Liveness.ProvablyAbsent => "ProvablyAbsent — the index still has a record for a file that is now gone from the volume",
                        MacDeletedCollector.Liveness.Present => "Present",
                        _ => "Undeterminable — could not confirm presence or absence (e.g. a permissions error on a parent directory); NOT reported as a deletion",
                    };
                }
            }

            // M2-5. First match wins per column; a later source for a column already filled is
            // dropped rather than duplicated (they were measured to be exact duplicates).
            var promotedSources = new HashSet<string>(StringComparer.Ordinal);
            foreach (var (source, column) in PromotedOtherProperties)
            {
                if (!canonical.Properties.TryGetValue(source, out var promotedValue)) continue;
                // Claimed out of other_properties whether or not it has a value: a bare "kMDItemTitle="
                // answers no triage question (§4C) and would only be there because promotion declined
                // it. Measured on the M6B sweep: 35 such pairs, and the ONLY empty-valued pairs in the
                // whole artifact were these three promoted sources.
                if (string.IsNullOrWhiteSpace(promotedValue)) { promotedSources.Add(source); continue; }
                // A later source is claimed only when it repeats the column's value; a different value stays visible in other_properties.
                if (!fields.TryGetValue(column, out var existing) || existing is null) { fields[column] = promotedValue; promotedSources.Add(source); }
                else if (string.Equals(existing, promotedValue, StringComparison.Ordinal)) promotedSources.Add(source);
            }

            // D-D: after the localization cut the title equals the file name on 99.96% of rows. Emit it only where it adds something.
            if (fields.TryGetValue("title", out var titleVal) && fields.TryGetValue("file_name", out var fnVal)
                && string.Equals(titleVal, fnVal, StringComparison.Ordinal))
                fields.Remove("title");

            // Alternate names that only repeat the file's own name (case-insensitive, with/without extension, '/' = ':' as Finder shows it) are dropped; genuine alternates stay.
            if (fields.TryGetValue("contact_alternate_names", out var altRaw) && altRaw is not null && fields.TryGetValue("file_name", out var ownName) && ownName is not null)
            {
                var kept = altRaw.Split(" | ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Where(a => !RepeatsFileName(a, ownName)).ToList();
                if (kept.Count == 0) fields.Remove("contact_alternate_names");
                else fields["contact_alternate_names"] = string.Join(" | ", kept);
            }

            if (canonical.Properties.TryGetValue("kMDItemUsedDates", out var usedDatesRaw) && DescribeOpenedDates(usedDatesRaw) is { } openedDates)
                fields["opened_dates"] = openedDates;
            if (canonical.Properties.TryGetValue("_kMDItemFinderFlags", out var flagsRaw) && DecodeFinderFlags(flagsRaw) is { } finderFlags)
                fields["finder_flags"] = finderFlags;

            var summary = BuildActivitySummary(fields);
            if (summary is not null) fields["activity_summary"] = summary;
            var risks = new List<string>();
            if (fields.TryGetValue("finder_flags", out var ff) && ff is not null && ff.Contains("Invisible", StringComparison.Ordinal))
                risks.Add("Hidden by Finder invisible flag");
            if (fields.ContainsKey("where_froms"))
                risks.Add("Downloaded from the internet (has where-from URL)");
            if (fields.TryGetValue("liveness", out var lv) && lv is not null && lv.StartsWith("ProvablyAbsent", StringComparison.Ordinal))
                risks.Add("Indexed file no longer on disk");
            if (risks.Count > 0) fields["risk_indicator"] = string.Join("; ", risks);

            var otherProps = canonical.Properties
                .Where(kv => kv.Key is not ("_kMDItemFileName" or "kMDItemContentType" or "kMDItemWhereFroms"
                    or "kMDItemKind" or "_kMDItemOwnerUserID" or "_kMDItemOwnerGroupID" or "_kMDItemFinderLabel"
                        or "kMDItemUsedDates" or "_kMDItemFinderFlags")
                    && !DroppedOtherPropertyKeys.Contains(kv.Key)
                    && !promotedSources.Contains(kv.Key))
                .Select(kv => $"{kv.Key}={kv.Value}");
            // M2-5: pairs join on " · ", NOT " | ". The parser renders a MULTI-VALUED property's own
            // elements with " | " (DecodeStringRegion), so joining pairs with the same separator made
            // the two indistinguishable — "kMDItemAlternateNames=Nitu | Bhaiya" reads as a second
            // property called "Bhaiya". Measured: that ambiguity turned 338 real keys into 45,914
            // apparent ones on the M0-R exhibit, in the report and to anyone parsing the column.
            var otherJoined = string.Join(" · ", otherProps);
            if (otherJoined.Length > 0) fields["other_properties"] = otherJoined;

            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric, fields));
        }

        NonHumanOwnedSkipped = nonHumanOwned;
        OsCatalogueSkipped = osCatalogue;
        OsCatalogueSkippedByType = osCatalogueByType;
        ThirdPartyToolkitToolsKept = thirdPartyTools;
        return facts;
    }

    internal static bool RepeatsFileName(string alt, string fileName)
    {
        static string N(string v) => v.Replace('/', ':');
        var a = N(alt);
        return string.Equals(a, N(fileName), StringComparison.OrdinalIgnoreCase)
            || string.Equals(a, N(Path.GetFileNameWithoutExtension(fileName)), StringComparison.OrdinalIgnoreCase);
    }

    private static string FormatWhen(string iso) =>
        DateTimeOffset.TryParse(iso, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal, out var d)
            ? d.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", System.Globalization.CultureInfo.InvariantCulture)
            : iso;

    /// <summary>kMDItemUsedDates is a multi-valued list of every day-granular open Spotlight remembers. Rendered as a count, the first and last, then the full list: nothing is dropped.</summary>
    internal static string? DescribeOpenedDates(string raw)
    {
        var dates = raw.Split(" | ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(d => (Iso: d, Ok: DateTimeOffset.TryParse(d, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal, out var v), V: v))
            .OrderBy(x => x.Ok ? x.V : DateTimeOffset.MaxValue).ToList();
        if (dates.Count == 0) return null;
        return $"{dates.Count} date(s), first {FormatWhen(dates[0].Iso)}, last {FormatWhen(dates[^1].Iso)}: " +
               string.Join(" | ", dates.Select(d => d.Iso));
    }

    /// <summary>Finder's documented flag bits, decoded; any other set bit is shown raw. Returns null for 0 (no flags set answers nothing). The label colour bits (0x000E) are the Finder label and are reported there.</summary>
    internal static string? DecodeFinderFlags(string raw)
    {
        if (!ulong.TryParse(raw, out var v) || v == 0) return null;
        var named = new (ulong Bit, string Name)[]
        {
            (0x0001, "On desktop"), (0x0400, "Custom icon"), (0x0800, "Stationery"), (0x1000, "Name locked"),
            (0x2000, "Has bundle bit"), (0x4000, "Invisible"), (0x8000, "Alias"),
        };
        var parts = named.Where(n => (v & n.Bit) != 0).Select(n => n.Name).ToList();
        var known = named.Aggregate(0UL, (a, n) => a | n.Bit) | 0x000EUL;
        if ((v & ~known) != 0) parts.Add($"other bits 0x{v & ~known:X}");
        return parts.Count == 0 ? null : string.Join(", ", parts);
    }

    /// <summary>One plain sentence built only from the columns already on the row: a decoded summary, not a score.</summary>
    internal static string? BuildActivitySummary(IReadOnlyDictionary<string, string?> f)
    {
        var parts = new List<string>();
        if (f.TryGetValue("open_count", out var n) && n is not null)
            parts.Add($"Opened {n} time(s)" + (f.TryGetValue("last_opened_utc", out var lo) && lo is not null ? $", last {FormatWhen(lo)}" : ""));
        else if (f.TryGetValue("last_opened_utc", out var lo2) && lo2 is not null)
            parts.Add($"Last opened {FormatWhen(lo2)}");
        if (f.TryGetValue("added_to_folder_utc", out var added) && added is not null)
            parts.Add($"added to its folder {FormatWhen(added)}");
        if (f.TryGetValue("downloaded_utc", out var dl) && dl is not null)
        {
            var host = f.TryGetValue("where_froms", out var wf) && wf is not null
                && Uri.TryCreate(wf.Split(" | ")[0], UriKind.Absolute, out var u) ? u.Host : null;
            parts.Add($"downloaded {FormatWhen(dl)}" + (host is { Length: > 0 } ? $" from {host}" : ""));
        }
        // The folder-arrival date alone repeats a column that is already on nearly every row, so a summary needs a use or a download to say anything new.
        return parts.Count == 0 || (parts.Count == 1 && parts[0].StartsWith("added", StringComparison.Ordinal)) ? null : string.Join("; ", parts);
    }

    /// <summary>Rebuilds a path from the parent chain built out of THIS run's own parsed records.
    /// Verified end to end against a real volume store with byte-exact ground truth — 125 of 125
    /// chains resolved to a real on-disk path, none to a path that does not exist (see
    /// <see cref="SpotlightStoreParser"/> correction #7). <c>Complete</c> is still false where a
    /// record's ancestor was not parsed at all — the record cap, the per-file size cap, or a parent
    /// evicted from the index — and that stays an honest "location unknown", never a guess.
    /// Guard-bounded against a cyclic/hostile parent chain.</summary>
    internal static (string Path, bool Complete) BuildItemPath(
        long itemId, IReadOnlyDictionary<long, (long ParentId, string Name)> byItem, ISet<long>? untrustedNames = null)
    {
        const int MaxPathChars = 4096;
        var parts = new List<string>();
        long cur = itemId;
        bool complete = false;
        int total = 0;
        for (int guard = 0; guard < 256 && byItem.TryGetValue(cur, out var info); guard++)
        {
            // A name supplied by a desynced record, or a path longer than any real one, makes the whole chain unproven.
            if (untrustedNames?.Contains(cur) == true) { complete = false; break; }
            total += info.Name.Length + 1;
            if (total > MaxPathChars) { complete = false; break; }
            parts.Add(info.Name);
            cur = info.ParentId;
            // Reaching the volume root ends the chain. APFS and HFS+ both reserve CNID 2 for the root
            // directory (0 and 1 are reserved too), and the root has no record of its own in the store,
            // so waiting for it to appear in byItem would mark every complete chain incomplete.
            if (cur >= 0 && cur <= 2) { complete = true; break; }
        }
        parts.Reverse();
        return ("/" + string.Join("/", parts), complete);
    }

    private static byte[]? ReadCapped(string path, string moduleId, CollectionContext context)
    {
        // No File.Exists(path) pre-check: verified (CLAUDE.md's Real-Host Verification Gate; same
        // root cause already fixed above for Directory.Exists) that File.Exists ALSO collapses EACCES
        // into false, indistinguishable from genuine absence. Opening the stream directly and reading
        // the exception TYPE is the only reliable way to tell "this store-uuid directory listed fine
        // but this one file inside it is individually root-owned" from "the file genuinely isn't here".
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: reading '{path}' via the standard file API — no macOS raw-volume-bypass route exists " +
                "in this codebase yet (disclosed fallback, may touch this file's atime).");
            long take = Math.Min(stream.Length, MaxStoreFileBytes);
            var buffer = new byte[take];
            int total = 0, n;
            while (total < take && (n = stream.Read(buffer, total, (int)take - total)) > 0)
                total += n;
            return buffer;
        }
        catch (UnauthorizedAccessException)
        {
            // Gateway §8 ceiling #1: unelevated denial is disclosed as DENIED, never as empty.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: reading '{path}' was DENIED (Permission denied) — this run is unelevated. " +
                "This is a denial, not an empty/absent result.");
            return null;
        }
        catch (FileNotFoundException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: '{path}' not present — skipped.");
            return null;
        }
        catch (IOException ex)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: reading '{path}' failed ({ex.GetType().Name}) — skipped, other files unaffected.");
            return null;
        }
    }
}
