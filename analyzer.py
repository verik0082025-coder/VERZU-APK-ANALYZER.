#!/usr/bin/env python3
"""VERZU APK ANALYZER — offline-first static scanner for Termux."""
import argparse, hashlib, json, re, shutil, subprocess, sys, tempfile, zipfile
from pathlib import Path
from datetime import datetime, timezone

MAX_TEXT = 16 * 1024 * 1024
TEXT_EXT = {".smali", ".xml", ".json", ".txt", ".kt", ".java", ".cpp", ".h", ".hpp", ".c", ".gradle", ".properties"}
PATTERNS = {
 "JNI / native bridge": r"JNI_OnLoad|RegisterNatives|Java_[A-Za-z0-9_]+|native\s+\w+|System\.loadLibrary",
 "Network / URLs": r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+|baseUrl|BASE_URL|CDN|endpoint",
 "HTTP clients": r"OkHttpClient|Retrofit|HttpURLConnection|curl_easy_perform|CURLOPT_URL|Cronet|ktor\.client",
 "Authentication": r"Authenticator|Authorization|Bearer |Basic |username|password|api[_-]?key|token",
 "Updater / patching": r"PatchIndex|UpdateManager|PatchHeader|DownloadedFile|compatibleClientVersion|download.*patch",
 "Integrity / hashes": r"SHA-?256|SHA-?1|MD5|xxh32|xxh64|crc32|checksum|signature|MessageDigest",
}

def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", timeout=timeout)
        return p.returncode, p.stdout
    except Exception as exc:
        return -1, str(exc)

def available_tools():
    names = ["readelf", "aarch64-linux-android-readelf", "objdump", "aarch64-linux-android-objdump", "strings", "nm", "c++filt", "apktool", "jadx", "aapt"]
    return {name: shutil.which(name) for name in names}

def sha256(path):
    h = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None

def inspect_text(name, data, findings):
    text = data.decode("utf-8", "replace")
    current_class = None
    current_method = None
    for line_no, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith(".class "):
            current_class = stripped
        elif stripped.startswith(".method "):
            current_method = stripped
        for category, pattern in PATTERNS.items():
            if re.search(pattern, line, re.I):
                sample = stripped[:240]
                sample = re.sub(r'(?i)(password|passwd|secret|token|api[_-]?key)(["\s:=]+)[^",\s}]+', r'\1\2[REDACTED]', sample)
                hit = {"category": category, "file": str(name), "line": line_no, "evidence": sample}
                if str(name).endswith(".smali"):
                    if current_class:
                        hit["class"] = current_class
                    if current_method:
                        hit["method"] = current_method
                findings.append(hit)
        if stripped == ".end method":
            current_method = None

def inspect_elf(path, display_name, tools, native):
    item = {"file": str(display_name), "size": path.stat().st_size}
    readelf = tools.get("aarch64-linux-android-readelf") or tools.get("readelf")
    objdump = tools.get("aarch64-linux-android-objdump") or tools.get("objdump")
    nm = tools.get("nm")
    strings = tools.get("strings")
    if readelf:
        rc, output = run([readelf, "-h", "-Ws", str(path)])
        if rc == 0:
            headers = [line.strip() for line in output.splitlines()
                       if re.search(r"Class:|Data:|Machine:|Type:", line)]
            symbols = [line.strip() for line in output.splitlines()
                       if re.search(r"\b(GLOBAL|WEAK)\b", line)]
            item["elf_header"] = headers
            item["symbols"] = symbols[:500]
            item["undefined_symbols"] = [line for line in symbols if re.search(r"\bUND\b", line)][:250]
            item["defined_symbols"] = [line for line in symbols if not re.search(r"\bUND\b", line)][:250]
        rc, relocs = run([readelf, "-r", str(path)])
        if rc == 0:
            item["relocations"] = [line.strip() for line in relocs.splitlines()
                                   if re.search(r"JUMP_SLOT|GLOB_DAT|ABS|RELATIVE", line)][:250]
    if nm:
        rc, output = run([nm, "-D", "-C", str(path)])
        if rc == 0:
            item["demangled_dynamic_symbols"] = output.splitlines()[:500]
    if objdump:
        rc, output = run([objdump, "-d", "-C", str(path)], timeout=150)
        if rc == 0:
            funcs = []
            current = None
            for line in output.splitlines():
                match = re.match(r"^\s*[0-9a-fA-F]+\s+<(.+)>:\s*$", line)
                if match:
                    current = {"name": match.group(1), "calls": []}
                    funcs.append(current)
                    continue
                if current and re.search(r"\b(bl|blr|blx|callq?|jal)\b", line):
                    if len(current["calls"]) < 30:
                        current["calls"].append(line.strip()[:180])
            item["disassembly_functions"] = [
                f for f in funcs if re.search(r"JNI|Java_|Register|Update|Patch|HTTP|Download|Auth|Version|curl|JSON", f["name"], re.I)
            ][:120]
            item["disassembly_function_count"] = len(funcs)
    if strings:
        rc, output = run([strings, "-a", "-n", "5", str(path)], timeout=120)
        if rc == 0:
            hits = []
            for line in output.splitlines():
                if re.search(r"https?://|JNI_OnLoad|RegisterNatives|curl_|okhttp|PatchIndex|UpdateManager|auth|token|password", line, re.I):
                    line = re.sub(r'(?i)(password|passwd|secret|token|api[_-]?key)([=: ]+)[^\s]+', r'\1\2[REDACTED]', line.strip())
                    hits.append(line[:220])
                    if len(hits) >= 160:
                        break
            item["interesting_strings"] = hits
    native.append(item)

def scan_directory(root, tools):
    inventory, findings, native = [], [], []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        rel = path.relative_to(root)
        item = {"path": str(rel), "size": size}
        if path.suffix.lower() == ".so":
            item["sha256"] = sha256(path)
            inspect_elf(path, rel, tools, native)
        elif size <= MAX_TEXT and (path.suffix.lower() in TEXT_EXT or path.name.lower() == "androidmanifest.xml"):
            try:
                inspect_text(rel, path.read_bytes(), findings)
            except OSError:
                pass
        inventory.append(item)
    return inventory, findings, native

def scan_apk(apk, tools):
    inventory, findings, native = [], [], []
    with zipfile.ZipFile(apk) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            name = info.filename
            inventory.append({"path": name, "size": info.file_size})
            suffix = Path(name).suffix.lower()
            if suffix == ".so":
                with tempfile.NamedTemporaryFile(suffix=".so") as tmp:
                    tmp.write(archive.read(info))
                    tmp.flush()
                    inspect_elf(Path(tmp.name), name, tools, native)
            elif info.file_size <= MAX_TEXT and (suffix in TEXT_EXT or name.endswith("AndroidManifest.xml")):
                try:
                    inspect_text(name, archive.read(info), findings)
                except Exception:
                    pass
    return inventory, findings, native

def main():
    parser = argparse.ArgumentParser(description="VERZU APK ANALYZER")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Scan an APK or decoded directory")
    scan.add_argument("target")
    scan.add_argument("--out", default="VERZU_REPORT")
    args = parser.parse_args()
    target = Path(args.target).expanduser().resolve()
    if not target.exists():
        print("[ERROR] Path not found:", target, file=sys.stderr)
        return 2
    tools = available_tools()
    if target.is_dir():
        inventory, findings, native = scan_directory(target, tools)
        target_type = "decoded-directory"
    elif zipfile.is_zipfile(target):
        inventory, findings, native = scan_apk(target, tools)
        target_type = "apk"
    else:
        print("[ERROR] Target must be an APK or decoded directory.", file=sys.stderr)
        return 2
    counts = {}
    for hit in findings:
        counts[hit["category"]] = counts.get(hit["category"], 0) + 1
    report = {
        "tool": "VERZU APK ANALYZER", "version": "0.1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "target": str(target), "target_type": target_type,
        "summary": {"files": len(inventory), "native_libraries": len(native), "evidence_hits": len(findings), "by_category": counts},
        "available_tools": tools, "inventory": inventory, "findings": findings, "native_analysis": native,
        "limitations": ["Static matches do not prove runtime execution.", "Missing exported symbols do not prove JNI or a function is absent.", "For full Smali analysis, scan a decoded APK directory."]
    }
    out = Path(args.out).expanduser()
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["# VERZU APK ANALYZER — report", "", f"- Target: {target}", f"- Type: {target_type}", f"- Files: {len(inventory)}", f"- Native libraries: {len(native)}", f"- Evidence hits: {len(findings)}", "", "## Available tools"]
    for name, location in tools.items():
        lines.append(f"- {name}: {location or 'not found'}")
    lines += ["", "## Findings"]
    for category in PATTERNS:
        subset = [hit for hit in findings if hit["category"] == category]
        lines += ["", f"### {category} ({len(subset)})"]
        for hit in subset[:100]:
            location = f"{hit['file']}:{hit['line']}"
            if hit.get("class"):
                location += f" | {hit['class']}"
            if hit.get("method"):
                location += f" | {hit['method']}"
            lines.append(f"- {location} — {hit['evidence']}")
    lines += ["", "## Native libraries"]
    for lib in native:
        lines += ["", f"### {lib['file']} ({lib['size']} bytes)"]
        for label, key in [
            ("ELF header", "elf_header"),
            ("Undefined/imported symbols", "undefined_symbols"),
            ("Defined/exported symbols", "defined_symbols"),
            ("Dynamic demangled symbols", "demangled_dynamic_symbols"),
            ("Relocations", "relocations"),
        ]:
            values = lib.get(key, [])
            if values:
                lines += ["", f"**{label}:**"]
                lines.extend(f"- {value}" for value in values[:80])
        if lib.get("disassembly_function_count") is not None:
            lines.append(f"Disassembly function count: {lib['disassembly_function_count']}")
        for func in lib.get("disassembly_functions", []):
            lines.append(f"- **{func['name']}**")
            lines.extend(f"  - {call}" for call in func.get("calls", []))
        if lib.get("interesting_strings"):
            lines.append("Interesting strings:")
            lines.extend(lib["interesting_strings"][:80])
    lines += ["", "## Interpretation", "Static findings are evidence to inspect, not proof of runtime behavior."]
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("[OK] Scan complete")
    print(f"Files: {len(inventory)} | native libraries: {len(native)} | evidence hits: {len(findings)}")
    print("Reports:", (out / "report.md").resolve(), "and report.json")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
