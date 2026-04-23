"""
PDF Threat Scanner
==================
Scans PDF files for threats WITHOUT opening them:
1. Structural Analysis     — page count, object count, version
2. JavaScript Detection    — embedded JS code (common attack vector)
3. Executable Detection    — embedded EXE, SWF, DLL, scripts
4. URL & Phishing Scan     — extract and flag suspicious links
5. Hidden Object Detection — obfuscated/hidden streams and objects
6. Entropy Analysis        — detect encrypted/packed malicious payloads
7. Suspicious Keywords     — known malicious PDF keywords
8. Metadata Extraction     — author, creator, timestamps
"""

import os
import sys
import re
import json
import math
import hashlib
import datetime
from collections import Counter

# ══════════════════════════════════════════════════════
#  THREAT SIGNATURES
# ══════════════════════════════════════════════════════

# Keywords commonly found in malicious PDFs
MALICIOUS_KEYWORDS = [
    # JavaScript triggers
    b"/JavaScript", b"/JS", b"/OpenAction", b"/AA",
    b"/AcroForm", b"/RichMedia",
    # Executable launchers
    b"/Launch", b"/EmbeddedFile", b"/EmbeddedFiles",
    b"/XFA",
    # Obfuscation
    b"/Encrypt", b"eval(", b"unescape(",
    b"String.fromCharCode", b"this.exportDataObject",
    b"this.submitForm", b"getAnnots",
    b"util.printf", b"Collab.collectEmailInfo",
    b"/ObjStm",  # object streams (can hide content)
    b"/RichMediaContent",
    b"app.alert", b"app.exec",
]

# Suspicious URL patterns
SUSPICIOUS_URL_PATTERNS = [
    r"https?://\d+\.\d+\.\d+\.\d+",          # IP-based URLs
    r"https?://[^/]+\.(tk|ml|ga|cf|gq|xyz|top|pw|cc|su)/",  # sketchy TLDs
    r"bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly",  # URL shorteners
    r"https?://[^/]*[0-9]{4,}[^/]*/",         # many numbers in domain
    r"data:text/html",                          # data URIs
    r"javascript:",                             # JS URIs
]

# File magic bytes for embedded executables
EMBEDDED_FILE_SIGS = [
    (b"MZ",                 "Windows Executable (EXE/DLL)"),
    (b"\x7fELF",            "Linux Executable (ELF)"),
    (b"PK\x03\x04",         "ZIP Archive"),
    (b"Rar!\x1a\x07",       "RAR Archive"),
    (b"\xd0\xcf\x11\xe0",   "MS Office Document"),
    (b"CWS",                "Flash/SWF (exploit vector)"),
    (b"FWS",                "Flash/SWF (exploit vector)"),
    (b"\x25\x50\x44\x46",   "Nested PDF"),
    (b"#!/",                "Shell Script"),
    (b"\xca\xfe\xba\xbe",   "Java Class File"),
]


# ══════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════

def file_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = Counter(data)
    total = len(data)
    return -sum((c/total) * math.log2(c/total) for c in freq.values())


def hash_file(path: str) -> dict:
    h = {"md5": hashlib.md5(), "sha256": hashlib.sha256()}
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            for v in h.values():
                v.update(chunk)
    return {k: v.hexdigest() for k, v in h.items()}


def risk_level(score: int) -> tuple:
    if score >= 70:
        return "CRITICAL", "🔴"
    elif score >= 40:
        return "HIGH RISK", "🟠"
    elif score >= 20:
        return "MEDIUM RISK", "🟡"
    elif score >= 5:
        return "LOW RISK", "🔵"
    else:
        return "CLEAN", "✅"


def extract_urls(data: bytes) -> list:
    try:
        text = data.decode("latin-1", errors="ignore")
    except Exception:
        return []
    pattern = r'https?://[^\s\)\]\>\"\'<,\x00-\x1f]+'
    return list(set(re.findall(pattern, text)))


# ══════════════════════════════════════════════════════
#  CORE SCANNER (raw byte analysis — no execution)
# ══════════════════════════════════════════════════════

def scan_pdf(pdf_path: str, save_report: str = None):
    if not os.path.exists(pdf_path):
        print(f"❌ File not found: {pdf_path}")
        return

    print(f"\n{'═'*60}")
    print(f"  PDF THREAT SCANNER")
    print(f"{'═'*60}")
    print(f"  File    : {pdf_path}")

    file_size = os.path.getsize(pdf_path)
    print(f"  Size    : {file_size:,} bytes ({file_size/1024:.1f} KB)")

    with open(pdf_path, "rb") as f:
        raw = f.read()

    # Verify it's actually a PDF
    if not raw.startswith(b"%PDF"):
        print(f"\n  ❌ This does not appear to be a valid PDF file.")
        print(f"     First bytes: {raw[:8].hex()}")
        return

    hashes = hash_file(pdf_path)
    mtime  = datetime.datetime.fromtimestamp(os.path.getmtime(pdf_path))

    print(f"  MD5     : {hashes['md5']}")
    print(f"  SHA256  : {hashes['sha256']}")
    print(f"  Modified: {mtime.strftime('%Y-%m-%d %H:%M:%S')}")

    findings   = []   # list of finding dicts
    risk_score = 0

    # ── TEST 1: Structure Analysis ─────────────────────
    print(f"\n  {'─'*56}")
    print(f"  TEST 1 — Structural Analysis")
    print(f"  {'─'*56}")

    version_match = re.search(rb"%PDF-(\d+\.\d+)", raw)
    version = version_match.group(1).decode() if version_match else "unknown"

    obj_count   = len(re.findall(rb"\d+\s+\d+\s+obj", raw))
    page_count  = len(re.findall(rb"/Type\s*/Page[^s]", raw))
    stream_count = len(re.findall(rb"stream\r?\n", raw))
    endobj_count = raw.count(b"endobj")
    xref_count   = len(re.findall(rb"xref", raw))

    print(f"  PDF Version    : {version}")
    print(f"  Pages detected : {page_count}")
    print(f"  Objects        : {obj_count}")
    print(f"  Streams        : {stream_count}")
    print(f"  Cross-ref tables: {xref_count}")

    struct_issues = []
    if xref_count > 3:
        struct_issues.append(f"Multiple xref tables ({xref_count}) — possible incremental updates hiding content")
        risk_score += 10
    if obj_count > 500:
        struct_issues.append(f"High object count ({obj_count}) — unusually complex structure")
        risk_score += 5
    if page_count == 0:
        struct_issues.append("No pages detected — possibly corrupted or obfuscated")
        risk_score += 15

    if struct_issues:
        for iss in struct_issues:
            print(f"  ⚠️  {iss}")
            findings.append({"category": "Structure", "detail": iss, "severity": "medium"})
    else:
        print(f"  ✅ Structure looks normal")

    # ── TEST 2: JavaScript Detection ──────────────────
    print(f"\n  {'─'*56}")
    print(f"  TEST 2 — JavaScript Detection")
    print(f"  {'─'*56}")

    js_patterns = [b"/JavaScript", b"/JS", b"eval(", b"unescape(",
                   b"String.fromCharCode", b"app.exec", b"this.exportDataObject",
                   b"util.printf", b"Collab.collectEmailInfo", b"app.alert",
                   b"getAnnots", b"this.submitForm"]

    js_hits = []
    for pat in js_patterns:
        count = raw.lower().count(pat.lower())
        if count > 0:
            js_hits.append((pat.decode("latin-1"), count))

    if js_hits:
        print(f"  🚨 JavaScript content detected!")
        for name, count in js_hits:
            print(f"     {name:<35} × {count}")
            findings.append({"category": "JavaScript", "detail": f"{name} found {count} time(s)", "severity": "critical"})
        risk_score += 35
    else:
        print(f"  ✅ No JavaScript found")

    # ── TEST 3: Embedded Executables ──────────────────
    print(f"\n  {'─'*56}")
    print(f"  TEST 3 — Embedded Executable Detection")
    print(f"  {'─'*56}")

    exec_hits = []
    for magic, desc in EMBEDDED_FILE_SIGS:
        positions = [i for i in range(len(raw)) if raw[i:i+len(magic)] == magic]
        if positions:
            # Skip position 0 for nested PDFs (that's the file itself)
            if magic == b"\x25\x50\x44\x46":
                positions = [p for p in positions if p > 0]
            if positions:
                exec_hits.append((desc, positions))

    if exec_hits:
        print(f"  🚨 Embedded files detected!")
        for desc, positions in exec_hits:
            offsets = ", ".join(f"0x{p:x}" for p in positions[:3])
            print(f"     {desc:<40} @ {offsets}")
            findings.append({
                "category": "Embedded File",
                "detail": f"{desc} at offset(s): {offsets}",
                "severity": "critical"
            })
        risk_score += 40
    else:
        print(f"  ✅ No embedded executables found")

    # ── TEST 4: URL & Phishing Scan ───────────────────
    print(f"\n  {'─'*56}")
    print(f"  TEST 4 — URL & Phishing Link Analysis")
    print(f"  {'─'*56}")

    all_urls = extract_urls(raw)
    suspicious_urls = []
    clean_urls = []

    for url in all_urls:
        is_sus = False
        reason = []
        for pat in SUSPICIOUS_URL_PATTERNS:
            if re.search(pat, url, re.IGNORECASE):
                is_sus = True
                reason.append(pat[:30])
        if is_sus:
            suspicious_urls.append((url, reason))
        else:
            clean_urls.append(url)

    print(f"  Total URLs found    : {len(all_urls)}")
    print(f"  Suspicious URLs     : {len(suspicious_urls)}")
    print(f"  Likely clean URLs   : {len(clean_urls)}")

    if suspicious_urls:
        print(f"\n  🚨 Suspicious URLs:")
        for url, reasons in suspicious_urls[:10]:
            display = url[:70] + "..." if len(url) > 70 else url
            print(f"     ⚠️  {display}")
            findings.append({"category": "Suspicious URL", "detail": url, "severity": "high"})
        risk_score += min(30, len(suspicious_urls) * 10)

    if clean_urls:
        print(f"\n  🔵 URLs found (review manually):")
        for url in clean_urls[:8]:
            display = url[:70] + "..." if len(url) > 70 else url
            print(f"     🔗 {display}")
            findings.append({"category": "URL", "detail": url, "severity": "info"})

    if not all_urls:
        print(f"  ✅ No URLs found")

    # ── TEST 5: Hidden & Obfuscated Objects ───────────
    print(f"\n  {'─'*56}")
    print(f"  TEST 5 — Hidden & Obfuscated Content")
    print(f"  {'─'*56}")

    hidden_hits = []

    # ObjStm — object streams that can hide content from parsers
    objstm = len(re.findall(rb"/ObjStm", raw, re.IGNORECASE))
    if objstm:
        hidden_hits.append(f"/ObjStm (compressed object streams): {objstm} found")
        risk_score += 15

    # /Encrypt — document encryption (can hide malicious content)
    encrypt = len(re.findall(rb"/Encrypt", raw, re.IGNORECASE))
    if encrypt:
        hidden_hits.append(f"/Encrypt detected: {encrypt} — encrypted content may hide threats")
        risk_score += 10

    # /OpenAction — auto-executes on open
    openaction = len(re.findall(rb"/OpenAction", raw, re.IGNORECASE))
    if openaction:
        hidden_hits.append(f"/OpenAction: {openaction} — auto-executes when PDF is opened!")
        risk_score += 25

    # /AA — Additional Actions (triggered by events)
    aa = len(re.findall(rb"/AA\b", raw))
    if aa:
        hidden_hits.append(f"/AA (Additional Actions): {aa} — triggered by user events")
        risk_score += 15

    # /Launch — can launch external programs
    launch = len(re.findall(rb"/Launch", raw, re.IGNORECASE))
    if launch:
        hidden_hits.append(f"/Launch: {launch} — can execute external programs!")
        risk_score += 35

    # /AcroForm with /XFA — XFA forms exploit vector
    xfa = len(re.findall(rb"/XFA", raw, re.IGNORECASE))
    if xfa:
        hidden_hits.append(f"/XFA (XML Forms Architecture): {xfa} — known exploit vector")
        risk_score += 20

    # Hex obfuscation — lots of hex-encoded strings
    hex_strings = len(re.findall(rb"<[0-9a-fA-F]{20,}>", raw))
    if hex_strings > 10:
        hidden_hits.append(f"Heavy hex encoding: {hex_strings} hex strings — possible obfuscation")
        risk_score += 10

    # Null bytes in suspicious positions
    null_in_names = len(re.findall(rb"/[A-Za-z]+\x00[A-Za-z]+", raw))
    if null_in_names:
        hidden_hits.append(f"Null bytes in object names: {null_in_names} — obfuscation attempt")
        risk_score += 20

    if hidden_hits:
        print(f"  🚨 Suspicious structures found:")
        for h in hidden_hits:
            print(f"     ⚠️  {h}")
            findings.append({"category": "Hidden/Obfuscated", "detail": h, "severity": "high"})
    else:
        print(f"  ✅ No hidden or obfuscated structures found")

    # ── TEST 6: Entropy Analysis ──────────────────────
    print(f"\n  {'─'*56}")
    print(f"  TEST 6 — Stream Entropy Analysis")
    print(f"  {'─'*56}")

    streams = re.findall(rb"stream\r?\n(.*?)endstream", raw, re.DOTALL)
    high_entropy_streams = 0
    total_streams = len(streams)

    for s in streams:
        ent = file_entropy(s)
        if ent > 7.5:
            high_entropy_streams += 1

    overall_entropy = file_entropy(raw)
    print(f"  Overall file entropy : {overall_entropy:.4f} / 8.0")
    print(f"  Streams analysed     : {total_streams}")
    print(f"  High-entropy streams : {high_entropy_streams}")

    if high_entropy_streams > total_streams * 0.5 and total_streams > 0:
        note = "⚠️  Majority of streams are high-entropy — possible encrypted/packed payload"
        risk_score += 20
        findings.append({"category": "Entropy", "detail": note, "severity": "medium"})
        print(f"  {note}")
    elif overall_entropy > 7.8:
        note = "⚠️  Very high file entropy — possible encryption or compression hiding content"
        risk_score += 10
        findings.append({"category": "Entropy", "detail": note, "severity": "low"})
        print(f"  {note}")
    else:
        print(f"  ✅ Entropy levels look normal")

    # ── TEST 7: Suspicious Keywords ───────────────────
    print(f"\n  {'─'*56}")
    print(f"  TEST 7 — Suspicious Keyword Scan")
    print(f"  {'─'*56}")

    extra_keywords = [
        (b"cmd.exe",          "Windows command shell reference"),
        (b"powershell",       "PowerShell reference"),
        (b"/bin/sh",          "Unix shell reference"),
        (b"WScript",          "Windows Script Host"),
        (b"CreateObject",     "ActiveX object creation"),
        (b"Shell(",           "Shell execution"),
        (b"http://",          "HTTP URL"),
        (b"ftp://",           "FTP URL"),
        (b"\\\\",             "UNC network path"),
        (b"base64",           "Base64 encoding"),
        (b"fromCharCode",     "Character code obfuscation"),
        (b"ActiveXObject",    "ActiveX exploit vector"),
        (b"getURL",           "URL navigation"),
        (b"LoadFile",         "File loading"),
    ]

    kw_hits = []
    for kw, desc in extra_keywords:
        if kw.lower() in raw.lower():
            kw_hits.append((kw.decode("latin-1"), desc))

    if kw_hits:
        print(f"  ⚠️  Suspicious keywords found:")
        for kw, desc in kw_hits:
            print(f"     {kw:<25} — {desc}")
            findings.append({"category": "Keyword", "detail": f"{kw}: {desc}", "severity": "medium"})
        risk_score += min(20, len(kw_hits) * 3)
    else:
        print(f"  ✅ No suspicious keywords found")

    # ── TEST 8: Metadata ──────────────────────────────
    print(f"\n  {'─'*56}")
    print(f"  TEST 8 — Metadata Extraction")
    print(f"  {'─'*56}")

    meta_fields = {
        "Author":   rb"/Author\s*\(([^)]+)\)",
        "Creator":  rb"/Creator\s*\(([^)]+)\)",
        "Producer": rb"/Producer\s*\(([^)]+)\)",
        "Title":    rb"/Title\s*\(([^)]+)\)",
        "Subject":  rb"/Subject\s*\(([^)]+)\)",
        "CreationDate": rb"/CreationDate\s*\(([^)]+)\)",
        "ModDate":  rb"/ModDate\s*\(([^)]+)\)",
    }

    metadata = {}
    for field, pattern in meta_fields.items():
        match = re.search(pattern, raw)
        if match:
            try:
                val = match.group(1).decode("latin-1", errors="replace").strip()
                metadata[field] = val
                print(f"  {field:<16}: {val}")
            except Exception:
                pass

    if not metadata:
        print(f"  ⚠️  No metadata found — metadata may have been stripped (suspicious)")
        risk_score += 5
        findings.append({"category": "Metadata", "detail": "No metadata found — possibly stripped to hide origin", "severity": "low"})

    # ── FINAL VERDICT ──────────────────────────────────
    risk_score = min(risk_score, 100)
    label, symbol = risk_level(risk_score)

    critical = [f for f in findings if f.get("severity") == "critical"]
    high     = [f for f in findings if f.get("severity") == "high"]
    medium   = [f for f in findings if f.get("severity") == "medium"]
    info     = [f for f in findings if f.get("severity") in ("low", "info")]

    print(f"\n  {'═'*56}")
    print(f"  VERDICT  {symbol}  {label}")
    print(f"  Risk Score   : {risk_score} / 100")
    print(f"  Findings     : {len(critical)} critical  |  {len(high)} high  |  {len(medium)} medium  |  {len(info)} info")

    if risk_score >= 40:
        print(f"\n  ⛔ RECOMMENDATION: DO NOT OPEN THIS FILE")
        print(f"     Open in a sandboxed VM or submit to virustotal.com")
    elif risk_score >= 20:
        print(f"\n  ⚠️  RECOMMENDATION: Open with caution")
        print(f"     Disable JavaScript in your PDF reader first")
    else:
        print(f"\n  ✅ RECOMMENDATION: Appears safe to open")
        print(f"     Always keep your PDF reader updated")

    print(f"  {'═'*56}\n")

    # ── SAVE REPORT ────────────────────────────────────
    report = {
        "file": pdf_path,
        "scan_time": datetime.datetime.now().isoformat(),
        "hashes": hashes,
        "file_size": file_size,
        "pdf_version": version,
        "pages": page_count,
        "objects": obj_count,
        "risk_score": risk_score,
        "verdict": label,
        "findings": findings,
        "metadata": metadata,
        "urls": {"suspicious": [u for u, _ in suspicious_urls], "clean": clean_urls},
        "entropy": {"overall": overall_entropy, "high_entropy_streams": high_entropy_streams}
    }

    if save_report:
        # JSON report
        json_path = save_report if save_report.endswith(".json") else save_report + ".json"
        with open(json_path, "w") as f:
            json.dump(report, f, indent=2)
        print(f"  💾 JSON report → {json_path}")

        # Human-readable TXT report
        txt_path = json_path.replace(".json", ".txt")
        with open(txt_path, "w") as f:
            f.write(f"PDF THREAT SCAN REPORT\n")
            f.write(f"{'='*60}\n")
            f.write(f"File      : {pdf_path}\n")
            f.write(f"Scan Time : {report['scan_time']}\n")
            f.write(f"MD5       : {hashes['md5']}\n")
            f.write(f"SHA256    : {hashes['sha256']}\n")
            f.write(f"Verdict   : {symbol} {label}  (Score: {risk_score}/100)\n\n")
            f.write(f"FINDINGS ({len(findings)} total)\n{'─'*60}\n")
            for finding in findings:
                sev = finding.get('severity','').upper()
                f.write(f"[{sev:<8}] [{finding['category']}] {finding['detail']}\n")
            if metadata:
                f.write(f"\nMETADATA\n{'─'*60}\n")
                for k, v in metadata.items():
                    f.write(f"{k:<16}: {v}\n")
            if all_urls:
                f.write(f"\nURLs FOUND ({len(all_urls)})\n{'─'*60}\n")
                for url in all_urls:
                    flag = "⚠️ SUSPICIOUS" if any(url == u for u, _ in suspicious_urls) else "OK"
                    f.write(f"[{flag}] {url}\n")
        print(f"  💾 TXT report  → {txt_path}\n")

    return report


# ══════════════════════════════════════════════════════
#  BATCH SCAN
# ══════════════════════════════════════════════════════

def batch_scan(folder: str, save_dir: str = None):
    pdfs = [f for f in os.listdir(folder) if f.lower().endswith(".pdf")]
    if not pdfs:
        print(f"❌ No PDF files found in: {folder}")
        return

    print(f"\n{'═'*60}")
    print(f"  BATCH PDF SCAN — {len(pdfs)} file(s) found in {folder}")
    print(f"{'═'*60}\n")

    summary = []
    for pdf in sorted(pdfs):
        path = os.path.join(folder, pdf)
        report_path = None
        if save_dir:
            os.makedirs(save_dir, exist_ok=True)
            report_path = os.path.join(save_dir, pdf.replace(".pdf", "_report.json"))
        result = scan_pdf(path, report_path)
        if result:
            summary.append({
                "file": pdf,
                "score": result["risk_score"],
                "verdict": result["verdict"],
                "findings": len(result["findings"])
            })

    # Summary table
    print(f"\n{'═'*60}")
    print(f"  BATCH SCAN SUMMARY")
    print(f"{'═'*60}")
    print(f"  {'FILE':<35} {'SCORE':>6}  VERDICT")
    print(f"  {'─'*56}")
    for s in sorted(summary, key=lambda x: -x["score"]):
        _, sym = risk_level(s["score"])
        print(f"  {s['file']:<35} {s['score']:>5}   {sym} {s['verdict']}")
    print()


# ══════════════════════════════════════════════════════
#  CLI
# ══════════════════════════════════════════════════════

def usage():
    print("""
╔══════════════════════════════════════════════════════════╗
║              PDF THREAT SCANNER                          ║
╠══════════════════════════════════════════════════════════╣
║  Scans PDFs for threats WITHOUT opening them             ║
╚══════════════════════════════════════════════════════════╝

Scan a single PDF:
  python pdf_scanner.py scan <file.pdf>
  python pdf_scanner.py scan <file.pdf> --save report

Scan all PDFs in a folder:
  python pdf_scanner.py batch <folder/>
  python pdf_scanner.py batch <folder/> --save ./reports
""")

if __name__ == "__main__":
    args = sys.argv[1:]

    if not args or args[0] in ("-h", "--help"):
        usage(); sys.exit(0)

    save_path = None
    if "--save" in args:
        i = args.index("--save")
        save_path = args[i+1]
        args = args[:i] + args[i+2:]

    mode = args[0].lower()

    if mode == "scan":
        if len(args) < 2:
            print("Usage: python pdf_scanner.py scan <file.pdf>"); sys.exit(1)
        scan_pdf(args[1], save_path)

    elif mode == "batch":
        if len(args) < 2:
            print("Usage: python pdf_scanner.py batch <folder/>"); sys.exit(1)
        batch_scan(args[1], save_path)

    else:
        print(f"Unknown command '{mode}'. Use: scan | batch")
        sys.exit(1)