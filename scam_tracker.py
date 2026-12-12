import argparse
import hashlib
import json
import socket
import sqlite3
import ssl
import sys
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import re
from email import policy
from email.parser import BytesParser
from datetime import datetime, timezone
from pathlib import Path


DB_PATH = Path(__file__).resolve().parent / "scam_reports.db"


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def dns_lookup(name, record_type):
    try:
        output = subprocess.run(
            ["nslookup", "-type=" + record_type, name],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        ).stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []

    records = []
    for line in output.splitlines():
        line = line.strip()
        if record_type == "MX" and "MX" in line:
            records.append(line)
        elif record_type == "TXT" and ("text =" in line or 'text="' in line):
            records.append(line)
    return records


def inspect_email_dns(domain):
    return {
        "mx": dns_lookup(domain, "MX"),
        "spf_dmarc_txt": dns_lookup("_dmarc." + domain, "TXT")
        + dns_lookup(domain, "TXT"),
    }


def inspect_email_header(path):
    source = Path(path).expanduser().resolve()
    if not source.is_file():
        print(f"File header tidak ditemukan: {source}", file=sys.stderr)
        return 2

    with source.open("rb") as stream:
        message = BytesParser(policy=policy.default).parse(stream)

    interesting = [
        "From",
        "Reply-To",
        "To",
        "Date",
        "Subject",
        "Message-ID",
        "Return-Path",
        "Received",
        "Authentication-Results",
        "DKIM-Signature",
        "SPF",
    ]
    result = {}
    for key in interesting:
        values = message.get_all(key)
        if values:
            result[key] = [str(value) for value in values]
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def init_db(path=DB_PATH):
    conn = sqlite3.connect(path)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            name TEXT,
            phone TEXT,
            account TEXT,
            account_number TEXT,
            domain TEXT,
            url TEXT,
            loss_amount TEXT,
            description TEXT NOT NULL,
            evidence_hash TEXT,
            evidence_path TEXT,
            consent_location TEXT
        )
        """
    )
    conn.commit()
    columns = {row[1] for row in conn.execute("PRAGMA table_info(reports)").fetchall()}
    if "account_number" not in columns:
        conn.execute("ALTER TABLE reports ADD COLUMN account_number TEXT")
        conn.commit()
    return conn


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def extract_evidence_text(path):
    evidence = Path(path).expanduser().resolve()
    if not evidence.is_file():
        return ""

    suffix = evidence.suffix.lower()
    if suffix in (".txt", ".eml", ".csv", ".log", ".json"):
        try:
            return evidence.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    try:
        result = subprocess.run(
            ["tesseract", str(evidence), "stdout", "-l", "eng+ind"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if result.returncode == 0:
            return result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    return ""


def extract_public_indicators(text):
    emails = sorted(set(re.findall(
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        text,
    )))
    urls = sorted(set(re.findall(
        r"https?://[^\s<>\"']+",
        text,
        flags=re.IGNORECASE,
    )))
    domains = sorted({
        urllib.parse.urlparse(url).hostname
        for url in urls
        if urllib.parse.urlparse(url).hostname
    })
    phones = sorted(set(re.findall(
        r"(?:\+62|62|08)[\d\s\-().]{7,18}",
        text,
    )))
    account_numbers = sorted(set(re.findall(
        r"\b(?:[0-9][ -]?){10,18}\b",
        text,
    )))
    return {
        "emails": emails,
        "urls": urls,
        "domains": sorted(domains),
        "phones": ["".join(char for char in phone if char.isdigit() or char == "+") for phone in phones],
        "account_numbers": [re.sub(r"[^\d]", "", number) for number in account_numbers],
    }


def add_report(args):
    evidence_hash = None
    evidence_path = None
    if args.evidence:
        evidence = Path(args.evidence).expanduser().resolve()
        if not evidence.is_file():
            print(f"Evidence tidak ditemukan: {evidence}", file=sys.stderr)
            return 2
        evidence_hash = sha256_file(evidence)
        evidence_path = str(evidence)

    conn = init_db()
    cursor = conn.execute(
        """
        INSERT INTO reports
        (created_at, name, phone, account, account_number, domain, url, loss_amount,
         description, evidence_hash, evidence_path, consent_location)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            utc_now(),
            args.name,
            args.phone,
            args.account,
            getattr(args, "account_number", None),
            args.domain,
            args.url,
            args.loss,
            args.description,
            evidence_hash,
            evidence_path,
            args.location,
        ),
    )
    conn.commit()
    report_id = cursor.lastrowid
    conn.close()
    print(json.dumps({"id": report_id, "evidence_sha256": evidence_hash}, ensure_ascii=False))
    return 0


def list_reports(args):
    conn = init_db()
    conn.row_factory = sqlite3.Row
    query = "SELECT * FROM reports"
    parameters = []
    if args.search:
        query += (
            " WHERE name LIKE ? OR phone LIKE ? OR account LIKE ? "
            "OR account_number LIKE ? OR domain LIKE ? OR url LIKE ? OR description LIKE ?"
        )
        term = f"%{args.search}%"
        parameters = [term] * 7
    query += " ORDER BY id DESC"
    rows = conn.execute(query, parameters).fetchall()
    conn.close()

    if args.json:
        print(json.dumps([dict(row) for row in rows], ensure_ascii=False, indent=2))
    else:
        if not rows:
            print("Belum ada laporan.")
            return 0
        for row in rows:
            print(
                f"[#{row['id']}] {row['created_at']} | "
                f"{row['name'] or '-'} | {row['phone'] or '-'} | "
                f"{row['domain'] or '-'}"
            )
    return 0


def inspect_url(raw_url):
    parsed = urllib.parse.urlparse(raw_url)
    if not parsed.scheme:
        raw_url = "https://" + raw_url
        parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {"input": raw_url, "error": "URL tidak valid"}

    result = {"input": raw_url, "hostname": parsed.hostname}
    try:
        addresses = sorted({item[4][0] for item in socket.getaddrinfo(parsed.hostname, 443)})
        result["dns_addresses"] = addresses
    except socket.gaierror as exc:
        result["dns_error"] = str(exc)

    request = urllib.request.Request(
        raw_url,
        headers={"User-Agent": "ScamTracker/1.0 (public metadata check)"},
    )
    try:
        context = ssl.create_default_context()
        with urllib.request.urlopen(request, timeout=10, context=context) as response:
            result["status"] = response.status
            result["final_url"] = response.geturl()
            result["content_type"] = response.headers.get("Content-Type")
            result["server"] = response.headers.get("Server")
    except urllib.error.HTTPError as exc:
        result["status"] = exc.code
        result["http_error"] = exc.reason
    except (urllib.error.URLError, TimeoutError, ssl.SSLError) as exc:
        result["network_error"] = str(exc)
    return result


def inspect_account(args):
    value = args.value.strip()
    if args.type == "domain":
        print(json.dumps(inspect_url(value), ensure_ascii=False, indent=2))
    elif args.type == "email":
        email_pattern = re.compile(
            r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
        )
        valid = bool(email_pattern.fullmatch(value))
        domain = value.rsplit("@", 1)[1] if "@" in value else None
        result = {
            "input": value,
            "valid_format": valid,
            "domain": domain,
            "dns": {},
            "note": "Alamat email tidak membuktikan identitas pemilik; verifikasi hanya lewat kanal resmi.",
        }
        if valid:
            result["dns"] = inspect_email_dns(domain)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.type == "phone":
        digits = "".join(char for char in value if char.isdigit())
        plus = value.strip().startswith("+")
        print(
            json.dumps(
                {
                    "input": value,
                    "normalized": ("+" if plus else "") + digits,
                    "looks_like_phone": 7 <= len(digits) <= 15,
                    "note": "Gunakan hasil untuk pencatatan dan pelaporan; bukan bukti identitas.",
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(
            json.dumps(
                {
                    "input": value,
                    "note": "Simpan nama akun sebagai bukti. Verifikasi identitas hanya lewat kanal resmi.",
                },
                ensure_ascii=False,
                indent=2,
            )
        )


def export_json(args):
    conn = init_db()
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM reports ORDER BY id DESC").fetchall()
    conn.close()
    output = Path(args.output).expanduser().resolve()
    output.write_text(
        json.dumps([dict(row) for row in rows], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(output)


def launch_gui():
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk
    except ImportError:
        print("GUI Tkinter tidak tersedia. Jalankan mode CLI.", file=sys.stderr)
        return 2

    root = tk.Tk()
    root.title("ScamTracker")
    root.geometry("720x620")

    fields = {}
    labels = [
        ("name", "Nama"),
        ("phone", "Nomor"),
        ("account", "Akun"),
        ("account_number", "Nomor rekening"),
        ("domain", "Domain"),
        ("url", "URL"),
        ("loss", "Kerugian"),
        ("location", "Lokasi yang Anda setujui dan catat"),
        ("description", "Deskripsi"),
    ]
    for index, (key, label) in enumerate(labels):
        ttk.Label(root, text=label).grid(row=index, column=0, sticky="w", padx=8, pady=4)
        field = ttk.Entry(root, width=78)
        field.grid(row=index, column=1, padx=8, pady=4)
        fields[key] = field

    evidence_var = tk.StringVar()
    ttk.Label(root, text="Bukti").grid(row=len(labels), column=0, sticky="w", padx=8, pady=4)
    ttk.Entry(root, textvariable=evidence_var, width=64).grid(
        row=len(labels), column=1, sticky="w", padx=8
    )

    def choose_evidence():
        path = filedialog.askopenfilename(title="Pilih bukti")
        if path:
            evidence_var.set(path)

    ttk.Button(root, text="Pilih", command=choose_evidence).grid(
        row=len(labels), column=1, sticky="e", padx=8
    )

    def save():
        description = fields["description"].get().strip()
        if not description:
            messagebox.showerror("Data kurang", "Deskripsi wajib diisi.")
            return
        evidence_hash = None
        evidence_path = None
        if evidence_var.get():
            evidence = Path(evidence_var.get()).resolve()
            if not evidence.is_file():
                messagebox.showerror("Bukti", "File bukti tidak ditemukan.")
                return
            evidence_hash = sha256_file(evidence)
            evidence_path = str(evidence)

        conn = init_db()
        cursor = conn.execute(
            """
            INSERT INTO reports
            (created_at, name, phone, account, account_number, domain, url, loss_amount,
             description, evidence_hash, evidence_path, consent_location)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                utc_now(),
                fields["name"].get().strip() or None,
                fields["phone"].get().strip() or None,
                fields["account"].get().strip() or None,
                fields["account_number"].get().strip() or None,
                fields["domain"].get().strip() or None,
                fields["url"].get().strip() or None,
                fields["loss"].get().strip() or None,
                description,
                evidence_hash,
                evidence_path,
                fields["location"].get().strip() or None,
            ),
        )
        conn.commit()
        conn.close()
        messagebox.showinfo("Tersimpan", f"Laporan #{cursor.lastrowid} berhasil disimpan.")
        for field in fields.values():
            field.delete(0, tk.END)
        evidence_var.set("")

    ttk.Button(root, text="Simpan Laporan", command=save).grid(
        row=len(labels) + 1, column=1, pady=12, sticky="e", padx=8
    )
    root.mainloop()
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        description="ScamTracker - pencatatan bukti penipuan dan pemeriksaan data publik"
    )
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("gui", help="Buka aplikasi desktop")

    add = subparsers.add_parser("add", help="Tambah laporan")
    add.add_argument("--name")
    add.add_argument("--phone")
    add.add_argument("--account")
    add.add_argument("--account-number")
    add.add_argument("--domain")
    add.add_argument("--url")
    add.add_argument("--loss")
    add.add_argument("--evidence")
    add.add_argument("--location", help="Lokasi yang dicatat secara sukarela/manual")
    add.add_argument("description", nargs="?")
    add.set_defaults(func=add_report)

    listing = subparsers.add_parser("list", help="Lihat laporan")
    listing.add_argument("--search")
    listing.add_argument("--json", action="store_true")
    listing.set_defaults(func=list_reports)

    inspect = subparsers.add_parser("inspect", help="Periksa data publik")
    inspect.add_argument("type", choices=["phone", "account", "domain", "email"])
    inspect.add_argument("value")
    inspect.set_defaults(func=inspect_account)

    header = subparsers.add_parser("header", help="Baca metadata header email mentah")
    header.add_argument("file")
    header.set_defaults(func=lambda args: inspect_email_header(args.file))

    export = subparsers.add_parser("export", help="Ekspor laporan ke JSON")
    export.add_argument("output")
    export.set_defaults(func=export_json)
    return parser


def prompt(text, required=False):
    while True:
        value = input(text).strip()
        if value or not required:
            return value
        print("Data ini wajib diisi.")


def interactive_menu():
    while True:
        print("\n=== ScamTracker ===")
        print("1. Tambah laporan penipuan")
        print("2. Lihat daftar laporan")
        print("3. Cari laporan")
        print("4. Periksa nomor/akun/domain/email")
        print("5. Baca header email .eml")
        print("6. Ekspor laporan ke JSON")
        print("7. Ekstrak informasi dari foto/bukti")
        print("8. Buka GUI desktop")
        print("0. Keluar")

        choice = input("\nPilih menu: ").strip()
        if choice == "0":
            return 0
        if choice == "1":
            class Args:
                pass
            args = Args()
            args.name = prompt("Nama pelaku (boleh kosong): ") or None
            args.phone = prompt("Nomor pelaku (boleh kosong): ") or None
            args.account = prompt("Akun pelaku (boleh kosong): ") or None
            args.account_number = prompt("Nomor rekening pelaku (boleh kosong): ") or None
            args.domain = prompt("Domain pelaku (boleh kosong): ") or None
            args.url = prompt("URL penipuan (boleh kosong): ") or None
            args.loss = prompt("Kerugian (boleh kosong): ") or None
            args.location = prompt("Lokasi manual yang Anda setujui (boleh kosong): ") or None
            args.evidence = prompt("Path bukti (boleh kosong): ") or None
            args.description = prompt("Deskripsi kejadian: ", required=True)
            add_report(args)
        elif choice == "2":
            class Args:
                pass
            args = Args()
            args.search = None
            args.json = False
            list_reports(args)
        elif choice == "3":
            class Args:
                pass
            args = Args()
            args.search = prompt("Masukkan kata kunci: ") or None
            args.json = False
            list_reports(args)
        elif choice == "4":
            value_type = prompt(
                "Jenis (phone/account/domain/email): "
            ).lower()
            if value_type not in ("phone", "account", "domain", "email"):
                print("Jenis tidak valid.")
                continue
            value = prompt("Masukkan nilai: ", required=True)
            class Args:
                pass
            args = Args()
            args.type = value_type
            args.value = value
            inspect_account(args)
        elif choice == "5":
            path = prompt("Masukkan path file .eml: ", required=True)
            inspect_email_header(path)
        elif choice == "6":
            output = prompt("Nama file ekspor: ", required=True)
            class Args:
                pass
            args = Args()
            args.output = output
            export_json(args)
        elif choice == "7":
            path = prompt("Masukkan path foto atau file bukti: ", required=True)
            text = extract_evidence_text(path)
            if not text:
                print("Tidak ada teks yang terbaca. Pastikan Tesseract terpasang untuk OCR foto.")
                continue
            print(json.dumps(extract_public_indicators(text), ensure_ascii=False, indent=2))
        elif choice == "8":
            launch_gui()
        else:
            print("Pilihan tidak valid.")


def main():
    parser = build_parser()
    args = parser.parse_args()
    if not args.command:
        return interactive_menu()
    if args.command == "gui":
        return launch_gui()
    if hasattr(args, "func"):
        if args.command == "add" and not args.description:
            print("Deskripsi wajib diisi.", file=sys.stderr)
            return 2
        return args.func(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
