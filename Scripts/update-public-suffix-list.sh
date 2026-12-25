#!/bin/zsh
# Replaces the bundled Public Suffix List with the current official copy. Release maintenance only: run it by hand, review the
# diff it prints, run the PSL tests, and record the new provenance in THIRD_PARTY_NOTICES.md and Help → Acknowledgements. The app
# itself never downloads or updates the list.
#
#   Scripts/update-public-suffix-list.sh            download from publicsuffix.org (the list asks to be fetched only from there)
#   Scripts/update-public-suffix-list.sh FILE       use a copy already downloaded
#
# The bundled copy is the official list with comment lines removed, except its licence header, the ICANN and PRIVATE section
# markers, and a provenance line (source, date, SHA-256 of the official file). Every rule is kept as published. The result is
# checked rule for rule against the official file before it replaces the bundled copy, then compressed with LZFSE.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
dest="$root/Packages/DNSKit/Sources/DNSFilterCore/Resources/public_suffix_list.dat.lzfse"
# The same list uncompressed, shipped in the app as its MPL-2.0 source form (Help → Acknowledgements names it).
source_copy="$root/Apps/macOS/Resources/public_suffix_list.dat"
work="$(mktemp -d)"
trap 'rm -r -- "$work"' EXIT
mkdir "$work/download" "$work/tools"

if [[ $# -ge 1 ]]; then
  cp -- "$1" "$work/download/official.dat"
else
  curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-filesize 4000000 \
    -o "$work/download/official.dat" https://publicsuffix.org/list/public_suffix_list.dat
fi
sha="$(shasum -a 256 "$work/download/official.dat" | cut -d' ' -f1)"
day="$(date -u +%Y-%m-%d)"

cat > "$work/tools/strip.py" <<'PY'
import sys
src, out, sha, day = sys.argv[1:5]
text = open(src, encoding="utf-8").read()
if "===BEGIN ICANN DOMAINS===" not in text or "===BEGIN PRIVATE DOMAINS===" not in text:
    sys.exit("not a public suffix list: section markers missing")
lines = text.splitlines()
header = []
for l in lines:
    if not l.startswith("//"):
        break
    header.append(l)
kept = header + ["", f"// Source: https://publicsuffix.org/list/public_suffix_list.dat, retrieved {day},",
                 f"// SHA-256 {sha}.",
                 "// Modified for DNS Resolver: comment lines removed; every rule and the section markers are unchanged.", ""]
for l in lines[len(header):]:
    s = l.strip()
    if not s:
        continue
    if s.startswith("//"):
        if "===BEGIN" in s or "===END" in s:
            kept.append(s)
        continue
    kept.append(s)
open(out, "w", encoding="utf-8").write("\n".join(kept) + "\n")

def rules(t):
    r, sec = [], None
    for l in t.splitlines():
        s = l.strip()
        if s.startswith("//"):
            if "===BEGIN ICANN" in s: sec = "icann"
            elif "===BEGIN PRIVATE" in s: sec = "private"
            elif "===END" in s: sec = None
            continue
        if s and sec: r.append((sec, s.split()[0]))
    return r
a, b = rules(text), rules(open(out, encoding="utf-8").read())
if a != b:
    sys.exit("stripped copy does not hold the same rules")
print(f"{len(a)} rules kept")
PY
python3 -I "$work/tools/strip.py" "$work/download/official.dat" "$work/stripped.dat" "$sha" "$day"

cat > "$work/tools/lzfse.swift" <<'SWIFT'
import Foundation
let a = CommandLine.arguments
let input = try Data(contentsOf: URL(fileURLWithPath: a[1]))
let out = try (input as NSData).compressed(using: .lzfse) as Data
guard try (out as NSData).decompressed(using: .lzfse) as Data == input else { fatalError("LZFSE round trip failed") }
try out.write(to: URL(fileURLWithPath: a[2]))
print("\(input.count) bytes, \(out.count) compressed")
SWIFT
swift "$work/tools/lzfse.swift" "$work/stripped.dat" "$work/new.lzfse"

if [[ -f "$dest" ]]; then
  swift -e 'import Foundation; let d = try! Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1])); FileHandle.standardOutput.write((try! (d as NSData).decompressed(using: .lzfse)) as Data)' "$dest" > "$work/old.dat" 2>/dev/null || true
  echo "Rule changes against the bundled copy:"
  diff <(grep -v '^//' "$work/old.dat" | sort) <(grep -v '^//' "$work/stripped.dat" | sort) | grep '^[<>]' | head -200 || true
fi
cp -- "$work/new.lzfse" "$dest"
cp -- "$work/stripped.dat" "$source_copy"
echo "Updated $dest and $source_copy"
rev="$(grep -E '^// (VERSION|COMMIT):' "$work/download/official.dat" | tr '\n' ' ' || true)"
echo "Official SHA-256 $sha, retrieved $day, upstream ${rev:-revision not stated}. Record all three in THIRD_PARTY_NOTICES.md and in Help → Acknowledgements."
