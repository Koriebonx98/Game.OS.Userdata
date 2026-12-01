using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace GameLauncher.Services
{
    /// <summary>
    /// Game OS repack (.gosrepack): a game folder or ROM stored as a fast-compression zip that carries a
    /// ".gameos-title" entry, so the scanner lists it as "Ready to Install" and installing restores the real name.
    /// Compression favours speed over size; extraction uses the managed extractor with zip-slip protection.
    /// </summary>
    public static class GameOsRepackService
    {
        public const string Extension = ".gosrepack";
        private const string TitleEntry = ".gameos-title";

        public static bool IsGameOsRepack(string path) =>
            string.Equals(Path.GetExtension(path ?? ""), Extension, StringComparison.OrdinalIgnoreCase);

        /// <summary>Default destination: "{drive}/Repacks/{title}.gosrepack", which the scanner already watches.</summary>
        public static string DefaultDestination(string sourcePath, string title)
        {
            string root = Path.GetPathRoot(Path.GetFullPath(sourcePath)) ?? "";
            string safe = string.Concat(title.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c)).Trim();
            return Path.Combine(root, "Repacks", (safe.Length == 0 ? "Game" : safe) + Extension);
        }

        /// <summary>Packs a game folder or a single ROM file into <paramref name="destFile"/>; progress is 0–100.</summary>
        public static Task CreateAsync(string source, string title, string destFile,
            IProgress<double>? progress = null, CancellationToken ct = default)
            => Task.Run(() => Create(source, title, destFile, progress, ct), ct);

        public static void Create(string source, string title, string destFile,
            IProgress<double>? progress = null, CancellationToken ct = default)
        {
            bool isDir = Directory.Exists(source);
            if (!isDir && !File.Exists(source)) throw new FileNotFoundException("Nothing to archive.", source);

            string srcFull = Path.GetFullPath(source);
            string destFull = Path.GetFullPath(destFile);
            Directory.CreateDirectory(Path.GetDirectoryName(destFull)!);
            string tmp = destFull + ".part";

            var files = isDir
                ? Directory.EnumerateFiles(srcFull, "*", SearchOption.AllDirectories)
                    .Where(f => !string.Equals(Path.GetFullPath(f), destFull, StringComparison.OrdinalIgnoreCase)
                             && !string.Equals(Path.GetFullPath(f), tmp, StringComparison.OrdinalIgnoreCase)).ToList()
                : new System.Collections.Generic.List<string> { srcFull };
            string baseDir = isDir ? srcFull : Path.GetDirectoryName(srcFull)!;
            long total = files.Sum(f => new FileInfo(f).Length);
            long done = 0;
            var buffer = new byte[1024 * 256];

            try
            {
                using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None, buffer.Length))
                using (var zip = new ZipArchive(fs, ZipArchiveMode.Create))
                {
                    var t = zip.CreateEntry(TitleEntry, CompressionLevel.NoCompression);
                    using (var w = new StreamWriter(t.Open(), new System.Text.UTF8Encoding(false))) w.Write(title.Trim());

                    foreach (var f in files)
                    {
                        ct.ThrowIfCancellationRequested();
                        string rel = Path.GetRelativePath(baseDir, f).Replace('\\', '/');
                        if (rel == TitleEntry) continue;
                        var entry = zip.CreateEntry(rel, CompressionLevel.Fastest);
                        using var src = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, buffer.Length);
                        using var dst = entry.Open();
                        int read;
                        while ((read = src.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            ct.ThrowIfCancellationRequested();
                            dst.Write(buffer, 0, read);
                            done += read;
                            if (total > 0) progress?.Report(Math.Min(99.0, done * 100.0 / total));
                        }
                    }
                }
                File.Move(tmp, destFull, overwrite: true);
                progress?.Report(100);
            }
            catch
            {
                try { File.Delete(tmp); } catch { }
                throw;
            }
        }
    }
}
