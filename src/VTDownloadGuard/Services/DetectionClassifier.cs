using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using VTDownloadGuard.Models;

namespace VTDownloadGuard.Services;

public enum DetectionIgnoreCategory
{
    Pua = 0,
    Adware = 1,
    Riskware = 2,
    NotAVirus = 3,
    HackTool = 4,
    Grayware = 5
}

public sealed record DetectionCategoryOption(
    DetectionIgnoreCategory Category,
    string Label,
    string ShortLabel,
    string Tooltip);

public sealed class DetectionClassificationResult
{
    public int EffectiveMaliciousCount { get; init; }
    public int EffectiveSuspiciousCount { get; init; }
    public int IgnoredMaliciousCount { get; init; }
    public int IgnoredSuspiciousCount { get; init; }
    public int IgnoredCount => IgnoredMaliciousCount + IgnoredSuspiciousCount;
    public List<DetectionTagCount> ActiveTags { get; init; } = [];
    public List<DetectionTagCount> IgnoredTags { get; init; } = [];
    public List<string> ActiveDetectionNames { get; init; } = [];
}

public static partial class DetectionClassifier
{
    private static readonly Regex NotAVirusRegex = new(
        @"(?<![a-z0-9])not[\s._-]*a[\s._-]*virus(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex PuaRegex = new(
        @"(?<![a-z0-9])(pua|pup|unwanted)(?![a-z0-9])|potentially[\s._-]*unwanted",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex AdwareRegex = new(
        @"(?<![a-z0-9])(adware|adload|adinstaller|installcore|offercore|bundleinstaller)(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex RiskwareRegex = new(
        @"(?<![a-z0-9])(riskware|risktool)(?![a-z0-9])|potentially[\s._-]*unsafe",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex HackToolRegex = new(
        @"(?<![a-z0-9])(hacktool|gamehack|keygen|patcher|cracktool|activator)(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex GraywareRegex = new(
        @"(?<![a-z0-9])(grayware|greyware)(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex HardMalwareRegex = new(
        @"(?<![a-z0-9])(trojan|ransom(?:ware)?|worm|backdoor|rootkit|bootkit|keylog(?:ger)?|stealer|infostealer|banker|exploit|dropper|botnet)(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex RansomwareTagRegex = new(
        @"(?<![a-z0-9])ransom(?:ware)?(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex RootkitTagRegex = new(
        @"(?<![a-z0-9])(rootkit|bootkit)(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex BackdoorTagRegex = new(
        @"(?<![a-z0-9])backdoor(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex KeyloggerTagRegex = new(
        @"(?<![a-z0-9])keylog(?:ger)?(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex StealerTagRegex = new(
        @"(?<![a-z0-9])(stealer|infostealer|banker)(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex SpywareTagRegex = new(
        @"(?<![a-z0-9])spyware(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex WormTagRegex = new(
        @"(?<![a-z0-9])worm(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ExploitTagRegex = new(
        @"(?<![a-z0-9])exploit(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex CoinMinerTagRegex = new(
        @"(?<![a-z0-9])(coinminer|cryptominer|miner|xmrig)(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex DownloaderTagRegex = new(
        @"(?<![a-z0-9])(downloader|dropper)(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex TrojanTagRegex = new(
        @"(?<![a-z0-9])(trojan|trj|botnet)(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex VirusTagRegex = new(
        @"(?<![a-z0-9])virus(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex PhishingTagRegex = new(
        @"(?<![a-z0-9])phish(?:ing)?(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex PackedTagRegex = new(
        @"(?<![a-z0-9])(packed|obfuscat\w*|cryptor|vmprotect|themida)(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex HeuristicTagRegex = new(
        @"(?<![a-z0-9])(heur(?:istic)?|ai|ml|machinelearning|behav(?:ior\w*)?)(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex GenericTagRegex = new(
        @"(?<![a-z0-9])(generic|gen|variant|susgen)(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex MalwareTagRegex = new(
        @"(?<![a-z0-9])(malware|malicious|unsafe|threat)(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex SuspiciousTagRegex = new(
        @"(?<![a-z0-9])suspicious(?![a-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex TokenSplitRegex = new(
        @"[^a-zA-Z0-9]+",
        RegexOptions.Compiled);

    private static readonly HashSet<string> PlatformPrefixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "win32", "win64", "w32", "w64", "msil", "pe", "js", "vbs", "ps", "script",
        "android", "linux", "osx", "elf", "macho", "application", "app", "file"
    };

    private static readonly DetectionCategoryOption[] CategoryOptions =
    [
        new(
            DetectionIgnoreCategory.Pua,
            "PUA / PUP (Potentially Unwanted Applications)",
            "PUA",
            "Programs are often flagged as PUA/PUP for bundling optional offers, telemetry, torrent/download helpers, game trainers, or system tweaks—not because they are actively harmful. Enable this if you prefer to make your own call and avoid patronizing warnings."),
        new(
            DetectionIgnoreCategory.Adware,
            "Adware (ad-supported / bundled offers)",
            "Adware",
            "Programs receive an Adware tag when they display ads, promote partner offers during installation, or bundle monetization SDKs. Enable this if you intentionally install ad-supported freeware and only want alerts for actual malware."),
        new(
            DetectionIgnoreCategory.Riskware,
            "Riskware / RiskTool (dual-use admin & system tools)",
            "Riskware",
            "Legitimate power-user software like remote desktop clients, network scanners, password recovery tools, system cleaners, or miners get flagged because attackers can also abuse them. Enable this if you regularly download admin or diagnostic utilities."),
        new(
            DetectionIgnoreCategory.NotAVirus,
            "Not-a-virus (not-a-virus: vendor notices)",
            "Not-a-virus",
            "Some engines (such as Kaspersky) prefix non-malware detections like riskware, adware, or downloaders with not-a-virus: to explicitly signal the file is not true malware. Enable this to ignore those non-malware vendor notices."),
        new(
            DetectionIgnoreCategory.HackTool,
            "HackTool / Patchers (modding, cracking & security tools)",
            "HackTool",
            "Security testing utilities, game trainers/cheats, binary patchers, and activation tools are flagged because they inspect memory, modify other binaries, or bypass licensing—even when run intentionally. Enable this if you use modding/reversing tools (leave off if you don't, as malware can masquerade as cracks)."),
        new(
            DetectionIgnoreCategory.Grayware,
            "Grayware (borderline / intrusive utilities)",
            "Grayware",
            "Software that sits between clean apps and malware, such as aggressive updaters, tracking utilities, or intrusive toolbars, receives this tag for annoying or privacy-intrusive behavior rather than destructive intent. Enable this to focus alerts on clear malware.")
    ];

    public static IReadOnlyList<DetectionCategoryOption> GetCategoryOptions() => CategoryOptions;

    public static IReadOnlyList<DetectionIgnoreCategory> ClassifyIgnoredCategories(string rawLabel)
    {
        if (string.IsNullOrWhiteSpace(rawLabel))
        {
            return [];
        }

        string label = StripVendorPrefix(rawLabel);
        bool isNotAVirus = NotAVirusRegex.IsMatch(label);

        if (!isNotAVirus && HardMalwareRegex.IsMatch(label))
        {
            return [];
        }

        var matched = new List<DetectionIgnoreCategory>();
        if (PuaRegex.IsMatch(label)) matched.Add(DetectionIgnoreCategory.Pua);
        if (AdwareRegex.IsMatch(label)) matched.Add(DetectionIgnoreCategory.Adware);
        if (RiskwareRegex.IsMatch(label)) matched.Add(DetectionIgnoreCategory.Riskware);
        if (HackToolRegex.IsMatch(label)) matched.Add(DetectionIgnoreCategory.HackTool);
        if (GraywareRegex.IsMatch(label)) matched.Add(DetectionIgnoreCategory.Grayware);
        if (isNotAVirus) matched.Add(DetectionIgnoreCategory.NotAVirus);

        return matched;
    }

    public static bool IsIgnored(
        string rawLabel,
        DetectionIgnoreSettings? ignoreSettings,
        out string ignoredTagLabel)
    {
        ignoredTagLabel = string.Empty;
        if (ignoreSettings is null || !ignoreSettings.AnyEnabled || string.IsNullOrWhiteSpace(rawLabel))
        {
            return false;
        }

        IReadOnlyList<DetectionIgnoreCategory> categories = ClassifyIgnoredCategories(rawLabel);
        if (categories.Count == 0)
        {
            return false;
        }

        // Ordered from most specific to least specific (NotAVirus last).
        foreach (DetectionIgnoreCategory cat in categories)
        {
            if (IsCategoryEnabled(ignoreSettings, cat))
            {
                ignoredTagLabel = GetCategoryShortLabel(cat);
                return true;
            }
        }

        return false;
    }

    public static bool IsCategoryEnabled(DetectionIgnoreSettings settings, DetectionIgnoreCategory category) =>
        category switch
        {
            DetectionIgnoreCategory.Pua => settings.IgnorePua,
            DetectionIgnoreCategory.Adware => settings.IgnoreAdware,
            DetectionIgnoreCategory.Riskware => settings.IgnoreRiskware,
            DetectionIgnoreCategory.NotAVirus => settings.IgnoreNotAVirus,
            DetectionIgnoreCategory.HackTool => settings.IgnoreHackTool,
            DetectionIgnoreCategory.Grayware => settings.IgnoreGrayware,
            _ => false
        };

    public static string GetCategoryShortLabel(DetectionIgnoreCategory category) =>
        category switch
        {
            DetectionIgnoreCategory.Pua => "PUA",
            DetectionIgnoreCategory.Adware => "Adware",
            DetectionIgnoreCategory.Riskware => "Riskware",
            DetectionIgnoreCategory.NotAVirus => "Not-a-virus",
            DetectionIgnoreCategory.HackTool => "HackTool",
            DetectionIgnoreCategory.Grayware => "Grayware",
            _ => category.ToString()
        };

    public static string ExtractPrimaryTag(string rawLabel, string category)
    {
        string label = StripVendorPrefix(rawLabel);
        if (string.IsNullOrWhiteSpace(label))
        {
            return string.Equals(category, "suspicious", StringComparison.OrdinalIgnoreCase)
                ? "Suspicious"
                : "Malware";
        }

        bool isNotAVirus = NotAVirusRegex.IsMatch(label);
        if (isNotAVirus)
        {
            if (PuaRegex.IsMatch(label)) return "PUA";
            if (AdwareRegex.IsMatch(label)) return "Adware";
            if (RiskwareRegex.IsMatch(label)) return "Riskware";
            if (HackToolRegex.IsMatch(label)) return "HackTool";
            if (GraywareRegex.IsMatch(label)) return "Grayware";
            if (CoinMinerTagRegex.IsMatch(label)) return "CoinMiner";
            if (DownloaderTagRegex.IsMatch(label)) return "Downloader";
            if (SpywareTagRegex.IsMatch(label)) return "Spyware";
            return "Not-a-virus";
        }

        // Severe/specific threat families first
        if (RansomwareTagRegex.IsMatch(label)) return "Ransomware";
        if (RootkitTagRegex.IsMatch(label)) return "Rootkit";
        if (BackdoorTagRegex.IsMatch(label)) return "Backdoor";
        if (KeyloggerTagRegex.IsMatch(label)) return "Keylogger";
        if (StealerTagRegex.IsMatch(label)) return "Stealer";
        if (SpywareTagRegex.IsMatch(label)) return "Spyware";
        if (WormTagRegex.IsMatch(label)) return "Worm";
        if (ExploitTagRegex.IsMatch(label)) return "Exploit";
        if (CoinMinerTagRegex.IsMatch(label)) return "CoinMiner";
        if (DownloaderTagRegex.IsMatch(label)) return "Downloader";
        if (TrojanTagRegex.IsMatch(label)) return "Trojan";
        if (VirusTagRegex.IsMatch(label)) return "Virus";

        // Non-malware / unwanted categories (check PUA before Adware so PUP.Optional.BundleInstaller -> PUA)
        if (PuaRegex.IsMatch(label)) return "PUA";
        if (AdwareRegex.IsMatch(label)) return "Adware";
        if (RiskwareRegex.IsMatch(label)) return "Riskware";
        if (HackToolRegex.IsMatch(label)) return "HackTool";
        if (GraywareRegex.IsMatch(label)) return "Grayware";

        // Other descriptors
        if (PhishingTagRegex.IsMatch(label)) return "Phishing";
        if (PackedTagRegex.IsMatch(label)) return "Packed";
        if (HeuristicTagRegex.IsMatch(label)) return "Heuristic";
        if (GenericTagRegex.IsMatch(label)) return "Generic";
        if (MalwareTagRegex.IsMatch(label)) return "Malware";
        if (SuspiciousTagRegex.IsMatch(label)) return "Suspicious";

        // Fallback: strip platform prefixes and pick first meaningful alphabetic token
        string[] tokens = TokenSplitRegex.Split(label);
        foreach (string token in tokens)
        {
            if (token.Length < 3 || PlatformPrefixes.Contains(token))
            {
                continue;
            }

            if (token.Any(char.IsLetter) && !token.All(c => char.IsDigit(c) || c is 'a' or 'b' or 'c' or 'd' or 'e' or 'f' or 'A' or 'B' or 'C' or 'D' or 'E' or 'F'))
            {
                return token;
            }
        }

        return string.Equals(category, "suspicious", StringComparison.OrdinalIgnoreCase)
            ? "Suspicious"
            : "Malware";
    }

    public static List<EngineDetection> ParseLegacyDetectionNames(IReadOnlyList<string>? detectionNames)
    {
        var list = new List<EngineDetection>();
        if (detectionNames is null || detectionNames.Count == 0)
        {
            return list;
        }

        foreach (string entry in detectionNames)
        {
            if (string.IsNullOrWhiteSpace(entry))
            {
                continue;
            }

            int colonIdx = entry.IndexOf(':');
            if (colonIdx > 0 && colonIdx < entry.Length - 1)
            {
                list.Add(new EngineDetection
                {
                    Engine = entry[..colonIdx].Trim(),
                    Category = "malicious",
                    Result = entry[(colonIdx + 1)..].Trim()
                });
            }
            else
            {
                list.Add(new EngineDetection
                {
                    Engine = string.Empty,
                    Category = "malicious",
                    Result = entry.Trim()
                });
            }
        }

        return list;
    }

    public static DetectionClassificationResult Evaluate(
        IReadOnlyList<EngineDetection>? engineDetections,
        IReadOnlyList<string>? fallbackDetectionNames,
        int rawMalicious,
        int rawSuspicious,
        DetectionIgnoreSettings? ignoreSettings)
    {
        IReadOnlyList<EngineDetection> entries = engineDetections is { Count: > 0 }
            ? engineDetections
            : ParseLegacyDetectionNames(fallbackDetectionNames);

        int ignoredMalicious = 0;
        int ignoredSuspicious = 0;
        var activeTagCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var ignoredTagCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var activeMaliciousNames = new List<string>();
        var activeSuspiciousNames = new List<string>();

        foreach (EngineDetection det in entries)
        {
            bool isSuspicious = string.Equals(det.Category, "suspicious", StringComparison.OrdinalIgnoreCase);
            string displayName = string.IsNullOrWhiteSpace(det.Engine)
                ? det.Result
                : $"{det.Engine}: {det.Result}";

            if (IsIgnored(det.Result, ignoreSettings, out string ignoredTag))
            {
                if (isSuspicious)
                {
                    ignoredSuspicious++;
                }
                else
                {
                    ignoredMalicious++;
                }

                ignoredTagCounts[ignoredTag] = ignoredTagCounts.TryGetValue(ignoredTag, out int ic) ? ic + 1 : 1;
            }
            else
            {
                string tag = ExtractPrimaryTag(det.Result, det.Category);
                activeTagCounts[tag] = activeTagCounts.TryGetValue(tag, out int ac) ? ac + 1 : 1;

                if (isSuspicious)
                {
                    activeSuspiciousNames.Add(displayName);
                }
                else
                {
                    activeMaliciousNames.Add(displayName);
                }
            }
        }

        var activeTags = activeTagCounts
            .Select(kv => new DetectionTagCount { Tag = kv.Key, Count = kv.Value })
            .OrderByDescending(t => t.Count)
            .ThenBy(t => t.Tag, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var ignoredTags = ignoredTagCounts
            .Select(kv => new DetectionTagCount { Tag = kv.Key, Count = kv.Value })
            .OrderByDescending(t => t.Count)
            .ThenBy(t => t.Tag, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var activeNames = activeMaliciousNames
            .Concat(activeSuspiciousNames)
            .Take(5)
            .ToList();

        return new DetectionClassificationResult
        {
            EffectiveMaliciousCount = Math.Max(0, rawMalicious - ignoredMalicious),
            EffectiveSuspiciousCount = Math.Max(0, rawSuspicious - ignoredSuspicious),
            IgnoredMaliciousCount = ignoredMalicious,
            IgnoredSuspiciousCount = ignoredSuspicious,
            ActiveTags = activeTags,
            IgnoredTags = ignoredTags,
            ActiveDetectionNames = activeNames
        };
    }

    public static string FormatTagsSummary(IReadOnlyList<DetectionTagCount>? tags, int maxTags = 5)
    {
        if (tags is null || tags.Count == 0)
        {
            return string.Empty;
        }

        int take = Math.Max(1, maxTags);
        var shown = tags.Take(take).Select(t => $"{t.Tag} ({t.Count})");
        string joined = string.Join(", ", shown);
        int remaining = tags.Count - take;
        if (remaining > 0)
        {
            joined += $", +{remaining} more";
        }

        return joined;
    }

    public static string FormatDetailsColumn(ScanRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        var parts = new List<string>();

        List<DetectionTagCount> activeTags = record.DetectionTags is { Count: > 0 }
            ? record.DetectionTags
            : (record.MaliciousCount > 0 || record.SuspiciousCount > 0)
                ? Evaluate(record.EngineDetections, record.DetectionNames, record.MaliciousCount, record.SuspiciousCount, ignoreSettings: null).ActiveTags
                : [];

        if (activeTags.Count > 0)
        {
            parts.Add(FormatTagsSummary(activeTags));
        }
        else if (record.Verdict == ScanVerdict.Clean)
        {
            if (string.Equals(record.SourceService, "Secondary Policy", StringComparison.OrdinalIgnoreCase))
            {
                parts.Add("Not flagged by secondary services (VT skipped)");
            }
            else if (record.SourceService.Contains("CIRCL", StringComparison.OrdinalIgnoreCase)
                && record.Summary.Contains("NSRL", StringComparison.OrdinalIgnoreCase))
            {
                string cleaned = StripCachedSuffix(record.Summary.Trim());
                if (!string.IsNullOrWhiteSpace(cleaned))
                {
                    parts.Add(cleaned);
                }
            }
            else if (record.IgnoredCount == 0)
            {
                parts.Add(record.Uploaded ? "No detections · Uploaded" : "No detections");
            }
        }
        else if (record.Verdict == ScanVerdict.Unknown)
        {
            parts.Add(record.Uploaded
                ? "Analysis still in progress on VirusTotal"
                : "Not on VirusTotal (not uploaded per policy)");
        }
        else if (record.Verdict is ScanVerdict.Skipped or ScanVerdict.Error)
        {
            string cleaned = StripVerdictPrefix(StripCachedSuffix(record.Summary.Trim()));
            if (!string.IsNullOrWhiteSpace(cleaned))
            {
                parts.Add(cleaned);
            }
        }
        else
        {
            parts.Add(record.TotalEngines > 0
                ? $"{record.MaliciousCount}/{record.TotalEngines} detections"
                : "Flagged");
        }

        if (record.IgnoredCount > 0)
        {
            parts.Add(record.IgnoredTags is { Count: > 0 }
                ? $"Ignored: {FormatTagsSummary(record.IgnoredTags, 4)}"
                : $"Ignored: {record.IgnoredCount} detection(s)");
        }

        if (record.FromCache)
        {
            parts.Add("Cached");
        }

        return string.Join(" · ", parts);
    }

    private static string StripVendorPrefix(string rawLabel)
    {
        string trimmed = rawLabel.Trim();
        int colonIdx = trimmed.IndexOf(": ", StringComparison.Ordinal);
        if (colonIdx > 0 && colonIdx < trimmed.Length - 2)
        {
            string left = trimmed[..colonIdx].Trim();
            // Do not strip "not-a-virus: ..."
            if (!NotAVirusRegex.IsMatch(left))
            {
                return trimmed[(colonIdx + 2)..].Trim();
            }
        }

        return trimmed;
    }

    private static string StripCachedSuffix(string text)
    {
        const string suffix = " (cached)";
        return text.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)
            ? text[..^suffix.Length].Trim()
            : text;
    }

    private static string StripVerdictPrefix(string text)
    {
        string[] prefixes = ["Skipped: ", "Error: ", "Clean: ", "UNSAFE: ", "Low risk: "];
        foreach (string prefix in prefixes)
        {
            if (text.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return text[prefix.Length..].Trim();
            }
        }

        return text;
    }
}
