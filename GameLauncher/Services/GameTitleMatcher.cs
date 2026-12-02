using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.RegularExpressions;
using GameLauncher.Models;

namespace GameLauncher.Services
{
    /// <summary>
    /// Fuzzy game-title matching for the Game OS games database. Ignores publisher/franchise brands
    /// ("Disney", "Pixar", "Nickelodeon" …), "Game, The" vs "The Game", edition words, roman numerals,
    /// punctuation and acronyms ("Lego Star Wars: TCS" = "Lego Star Wars: The Complete Saga").
    /// </summary>
    public static class GameTitleMatcher
    {
        private static readonly string[] Brands =
        {
            "disney pixar", "disneys", "disney", "pixar", "nickelodeon", "nick", "dreamworks", "lucasfilm",
            "warner bros", "wb games", "marvels", "dcs", "tom clancys", "sid meiers",
        };

        private static readonly Regex EditionNoise = new(
            @"\b(game of the year|goty|definitive|complete|deluxe|ultimate|premium|gold|standard|digital|collectors?|anniversary|remastered|remaster|enhanced|directors cut|legendary|special|launch|day one|edition|bundle|the video game|video game)\b",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly HashSet<string> Articles = new() { "the", "a", "an" };
        private static readonly Dictionary<string, string> Roman = new()
        {
            ["ii"] = "2", ["iii"] = "3", ["iv"] = "4", ["vi"] = "6", ["vii"] = "7", ["viii"] = "8", ["ix"] = "9",
        };

        /// <summary>Lower-case word list: "Game, The" reordered, accents/punctuation/™ removed, roman numerals as digits.</summary>
        private static List<string> RawTokens(string? title)
        {
            string t = WebUtility.HtmlDecode(title ?? "").Trim().ToLowerInvariant();
            t = t.Replace("&", " and ").Replace("’", "").Replace("'", "").Replace("™", "").Replace("®", "").Replace("©", "");
            t = Regex.Replace(t, @"^([^,:]+),\s*(the|a|an)\b(.*)$", "$2 $1$3");
            var words = Regex.Split(t, @"[^\p{L}\p{N}]+").Where(w => w.Length > 0).ToList();
            for (int i = 0; i < words.Count; i++)
            {
                if (Roman.TryGetValue(words[i], out var d)) words[i] = d;
                else if (words[i] == "v" && i > 0) words[i] = "5";
            }
            return words;
        }

        private static List<string> StripBrands(List<string> words)
        {
            var w = new List<string>(words);
            bool again = true;
            while (again)
            {
                again = false;
                foreach (var brand in Brands)
                {
                    var parts = brand.Split(' ');
                    if (w.Count > parts.Length && parts.Select((p, i) => w[i] == p).All(x => x))
                    {
                        w.RemoveRange(0, parts.Length);
                        again = true;
                        break;
                    }
                }
            }
            return w;
        }

        /// <summary>Comparison words: brands, articles and edition noise removed.</summary>
        private static List<string> CoreTokens(List<string> raw)
        {
            string noEdition = EditionNoise.Replace(string.Join(" ", StripBrands(raw)), " ");
            return noEdition.Split(' ', StringSplitOptions.RemoveEmptyEntries).Where(w => !Articles.Contains(w)).ToList();
        }

        /// <summary>Canonical key; two titles with equal keys are the same game.</summary>
        public static string Key(string? title) => string.Concat(CoreTokens(RawTokens(title)));

        private static string Initials(IEnumerable<string> words) => string.Concat(words.Select(w => w[0]));

        /// <summary>True when <paramref name="shortT"/> contains one acronym word that spells out a run of words in <paramref name="longT"/>.</summary>
        private static bool AcronymMatch(List<string> shortT, List<string> longT)
        {
            for (int i = 0; i < shortT.Count; i++)
            {
                string acr = shortT[i];
                if (acr.Length < 2 || acr.Length > 6 || !acr.All(char.IsLetter)) continue;
                var prefix = shortT.Take(i).ToList();
                var suffix = shortT.Skip(i + 1).ToList();
                if (longT.Count < prefix.Count + suffix.Count + 2) continue;
                if (!longT.Take(prefix.Count).SequenceEqual(prefix)) continue;
                if (!longT.Skip(longT.Count - suffix.Count).SequenceEqual(suffix)) continue;
                var run = longT.Skip(prefix.Count).Take(longT.Count - prefix.Count - suffix.Count).ToList();
                if (Initials(run) == acr || Initials(run.Where(w => !Articles.Contains(w))) == acr) return true;
            }
            return false;
        }

        private static double Similarity(string x, string y)
        {
            int n = x.Length, m = y.Length;
            var prev = new int[m + 1];
            var cur = new int[m + 1];
            for (int j = 0; j <= m; j++) prev[j] = j;
            for (int i = 1; i <= n; i++)
            {
                cur[0] = i;
                for (int j = 1; j <= m; j++)
                    cur[j] = Math.Min(Math.Min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + (x[i - 1] == y[j - 1] ? 0 : 1));
                (prev, cur) = (cur, prev);
            }
            return 1.0 - (double)prev[m] / Math.Max(Math.Max(n, m), 1);
        }

        /// <summary>0..1 — how sure we are that both titles are the same game (≥0.85 is a safe match).</summary>
        public static double Score(string? a, string? b)
        {
            if (string.IsNullOrWhiteSpace(a) || string.IsNullOrWhiteSpace(b)) return 0;
            var ra = RawTokens(a); var rb = RawTokens(b);
            var ca = CoreTokens(ra); var cb = CoreTokens(rb);
            if (ca.Count == 0 || cb.Count == 0) return 0;
            string ka = string.Concat(ca), kb = string.Concat(cb);
            if (ka == kb) return string.Concat(ra) == string.Concat(rb) ? 1.0 : 0.97;

            // Different sequel numbers are different games.
            var na = ca.Where(w => w.All(char.IsDigit)).ToList(); var nb = cb.Where(w => w.All(char.IsDigit)).ToList();
            if (!na.SequenceEqual(nb)) return 0;

            var sa = StripBrands(ra); var sb = StripBrands(rb);
            if (AcronymMatch(sa, sb) || AcronymMatch(sb, sa)) return 0.92;
            if (AcronymMatch(ca, cb) || AcronymMatch(cb, ca)) return 0.9;

            var setA = new HashSet<string>(ca); var setB = new HashSet<string>(cb);
            double dice = 2.0 * setA.Intersect(setB).Count() / (setA.Count + setB.Count);
            if (dice >= 0.85) return 0.88;

            if (Math.Min(ka.Length, kb.Length) >= 8)
            {
                double sim = Similarity(ka, kb);
                if (sim >= 0.9) return 0.85 * sim;
            }
            return 0;
        }

        /// <summary>Best score of the title against a database entry's title and alternate names.</summary>
        public static double Score(string? title, DatabaseGame game)
        {
            double best = Score(title, game.Title);
            if (game.AlternateNames != null)
                foreach (var alt in game.AlternateNames) best = Math.Max(best, Score(title, alt));
            return best;
        }

        public static List<(DatabaseGame Game, double Score)> FindMatches(IEnumerable<DatabaseGame> games, string? title, int max = 5, double minScore = 0.85) =>
            games.Select(g => (Game: g, Score: Score(title, g)))
                 .Where(x => x.Score >= minScore)
                 .OrderByDescending(x => x.Score).ThenBy(x => x.Game.Title?.Length ?? 0)
                 .Take(max).ToList();
    }
}
