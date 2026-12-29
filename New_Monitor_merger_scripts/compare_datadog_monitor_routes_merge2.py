import csv
import re
from pathlib import Path
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

LAMBDA_CSV = "datadog_monitor_email_routes_lambda.csv"
DD_CSV = "datadog_monitor_email_routes.csv"
OUTPUT_XLSX = "datadog_monitor_email_routes_lambda_updated.xlsx"

KEY_CANDIDATES = ("monitor_id", "id")
EMAIL_FIELDS = ("alert_emails", "alert_recovery_emails")


def clean_header(value):
    return (value or "").replace("\ufeff", "").strip()


def read_csv_file(path):
    # utf-8-sig handles BOM exported by Excel/Datadog.
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        sample = handle.read(8192)
        handle.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(handle, dialect=dialect)
        if not reader.fieldnames:
            raise ValueError(f"No header row found in {path}")
        original_headers = reader.fieldnames
        normalized_headers = [clean_header(h) for h in original_headers]
        rows = []
        for source_row in reader:
            row = {}
            for old, new in zip(original_headers, normalized_headers):
                row[new] = (source_row.get(old) or "").strip()
            rows.append(row)
        return normalized_headers, rows


def find_key(headers):
    lower_map = {h.lower(): h for h in headers}
    for candidate in KEY_CANDIDATES:
        if candidate in lower_map:
            return lower_map[candidate]
    raise ValueError(f"Could not find monitor key. Expected one of: {', '.join(KEY_CANDIDATES)}")


def find_column(headers, expected):
    lower_map = {h.lower(): h for h in headers}
    if expected.lower() not in lower_map:
        raise ValueError(f"Required column '{expected}' is missing")
    return lower_map[expected.lower()]


def normalize_key(value):
    value = str(value or "").strip()
    # Normalize IDs accidentally exported as 12345.0
    if re.fullmatch(r"\d+\.0", value):
        return value[:-2]
    return value


def split_emails(value):
    # Supports semicolon, comma, newline and whitespace-separated exports.
    parts = re.split(r"[;,\n\r\t ]+", str(value or "").strip())
    return [p.strip() for p in parts if p.strip()]


def merge_emails(lambda_value, dd_value):
    existing = split_emails(lambda_value)
    merged = list(existing)
    seen = {email.casefold() for email in existing}
    added = []
    for email in split_emails(dd_value):
        key = email.casefold()
        if key not in seen:
            merged.append(email)
            added.append(email)
            seen.add(key)
    # Keep Lambda ordering and append only new DD addresses.
    return ";".join(merged), added


def style_sheet(ws, freeze="A2"):
    ws.freeze_panes = freeze
    ws.auto_filter.ref = ws.dimensions
    header_fill = PatternFill("solid", fgColor="17365D")
    for cell in ws[1]:
        cell.fill = header_fill
        cell.font = Font(color="FFFFFF", bold=True)
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    for column_cells in ws.columns:
        max_len = min(max(len(str(c.value or "")) for c in column_cells), 70)
        ws.column_dimensions[get_column_letter(column_cells[0].column)].width = max(12, max_len + 2)
    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)


def main():
    base = Path(__file__).resolve().parent
    lambda_path = base / LAMBDA_CSV
    dd_path = base / DD_CSV
    output_path = base / OUTPUT_XLSX

    for path in (lambda_path, dd_path):
        if not path.exists():
            raise FileNotFoundError(f"Missing input file: {path.name}. Place it beside this script.")

    lambda_headers, lambda_rows = read_csv_file(lambda_path)
    dd_headers, dd_rows = read_csv_file(dd_path)

    lambda_key = find_key(lambda_headers)
    dd_key = find_key(dd_headers)
    lambda_email_cols = {f: find_column(lambda_headers, f) for f in EMAIL_FIELDS}
    dd_email_cols = {f: find_column(dd_headers, f) for f in EMAIL_FIELDS}

    # Combine duplicate DD monitor rows before merging.
    dd_index = {}
    for row in dd_rows:
        key = normalize_key(row.get(dd_key))
        if not key:
            continue
        target = dd_index.setdefault(key, {field: [] for field in EMAIL_FIELDS})
        for field in EMAIL_FIELDS:
            target[field].extend(split_emails(row.get(dd_email_cols[field], "")))

    comparison = []
    matched_ids = set()
    for row in lambda_rows:
        monitor_id = normalize_key(row.get(lambda_key))
        dd_values = dd_index.get(monitor_id)
        if not dd_values:
            comparison.append([monitor_id, row.get("monitor_name", ""), "Not found in DD", "", ""])
            continue

        matched_ids.add(monitor_id)
        added_by_field = {}
        for field in EMAIL_FIELDS:
            lambda_col = lambda_email_cols[field]
            dd_joined = ";".join(dd_values[field])
            merged, added = merge_emails(row.get(lambda_col, ""), dd_joined)
            row[lambda_col] = merged
            added_by_field[field] = added

        changed = any(added_by_field[field] for field in EMAIL_FIELDS)
        comparison.append([
            monitor_id,
            row.get("monitor_name", ""),
            "Updated" if changed else "No change",
            ";".join(added_by_field["alert_emails"]),
            ";".join(added_by_field["alert_recovery_emails"]),
        ])

    # DD-only monitors cannot be appended safely because Lambda-specific routing fields may be absent.
    for monitor_id in sorted(set(dd_index) - matched_ids):
        comparison.append([monitor_id, "", "DD monitor not in Lambda", ";".join(dd_index[monitor_id]["alert_emails"]), ";".join(dd_index[monitor_id]["alert_recovery_emails"])])

    wb = Workbook()
    ws = wb.active
    ws.title = "Updated Lambda Routes"
    ws.append(lambda_headers)
    for row in lambda_rows:
        ws.append([row.get(header, "") for header in lambda_headers])
    style_sheet(ws)

    diff = wb.create_sheet("Email Merge Summary")
    diff.append(["monitor_id", "monitor_name", "status", "added_alert_emails", "added_alert_recovery_emails"])
    for item in comparison:
        diff.append(item)
    style_sheet(diff)

    # Add useful summary metrics.
    summary = wb.create_sheet("Summary")
    summary.append(["Metric", "Count"])
    summary.append(["Lambda records", len(lambda_rows)])
    summary.append(["Datadog records", len(dd_rows)])
    summary.append(["Updated Lambda monitors", sum(1 for r in comparison if r[2] == "Updated")])
    summary.append(["Lambda monitors unchanged", sum(1 for r in comparison if r[2] == "No change")])
    summary.append(["Lambda monitors not found in DD", sum(1 for r in comparison if r[2] == "Not found in DD")])
    summary.append(["DD monitors not found in Lambda", sum(1 for r in comparison if r[2] == "DD monitor not in Lambda")])
    style_sheet(summary)

    wb.save(output_path)
    print(f"Created: {output_path}")


if __name__ == "__main__":
    main()
