import csv
import html
import re
from pathlib import Path

LAMBDA_CSV = "datadog_monitor_email_routes_lambda.csv"
DD_CSV = "datadog_monitor_email_routes.csv"
OUTPUT_CSV = "datadog_monitor_email_routes_lambda_updated.csv"
OUTPUT_HTML = "datadog_monitor_email_routes_comparison.html"
NOC_EMAIL = "RheemConnectNocAlerts@Rheem.com"

KEY_CANDIDATES = ("monitor_id", "id")
NAME_CANDIDATES = ("monitor_name", "name")
EMAIL_FIELDS = ("alert_emails", "alert_recovery_emails")


def clean_header(value):
    return (value or "").replace("\ufeff", "").strip()


def read_csv_file(path):
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        sample = handle.read(8192)
        handle.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(handle, dialect=dialect)
        if not reader.fieldnames:
            raise ValueError(f"No header row found in {path.name}")
        original = reader.fieldnames
        headers = [clean_header(h) for h in original]
        rows = []
        for source in reader:
            row = {}
            for old, new in zip(original, headers):
                row[new] = (source.get(old) or "").strip()
            rows.append(row)
        return headers, rows


def find_column(headers, candidates, required=True):
    lookup = {h.casefold(): h for h in headers}
    for candidate in candidates:
        if candidate.casefold() in lookup:
            return lookup[candidate.casefold()]
    if required:
        raise ValueError(f"Missing required column. Expected one of: {', '.join(candidates)}")
    return None


def normalize_id(value):
    value = str(value or "").strip()
    return value[:-2] if re.fullmatch(r"\d+\.0", value) else value


def normalize_name(value):
    return re.sub(r"\s+", " ", str(value or "").strip()).casefold()


def split_emails(value):
    return [x.strip() for x in re.split(r"[;,\n\r\t ]+", str(value or "").strip()) if x.strip()]


def merge_email_values(lambda_value, dd_value, required_email=NOC_EMAIL):
    original = split_emails(lambda_value)
    merged = list(original)
    seen = {x.casefold() for x in merged}
    added_from_dd = []

    for email in split_emails(dd_value):
        key = email.casefold()
        if key not in seen:
            merged.append(email)
            seen.add(key)
            added_from_dd.append(email)

    noc_added = False
    if required_email.casefold() not in seen:
        merged.append(required_email)
        noc_added = True

    return ";".join(merged), added_from_dd, noc_added


def dedupe_rows_by_name(rows, name_col, id_col, email_cols):
    """Keep one DD record per monitor name while combining email fields."""
    result = {}
    for row in rows:
        name_key = normalize_name(row.get(name_col))
        if not name_key:
            continue
        if name_key not in result:
            result[name_key] = dict(row)
            continue
        current = result[name_key]
        # Prefer the last non-empty ID from the current DD export.
        if normalize_id(row.get(id_col)):
            current[id_col] = row[id_col]
        for field, column in email_cols.items():
            existing = split_emails(current.get(column, ""))
            seen = {x.casefold() for x in existing}
            for email in split_emails(row.get(column, "")):
                if email.casefold() not in seen:
                    existing.append(email)
                    seen.add(email.casefold())
            current[column] = ";".join(existing)
    return result


def write_csv(path, headers, rows):
    with open(path, "w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=headers, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def esc(value):
    return html.escape(str(value or ""))


def build_html(path, comparison, summary):
    rows_html = []
    for item in comparison:
        status_class = {
            "Changed": "changed", "Added": "added", "No change": "same", "Not found in DD": "missing"
        }.get(item["status"], "")
        rows_html.append(f"""
        <tr class="{status_class}">
          <td>{esc(item['status'])}</td><td>{esc(item['match'])}</td><td>{esc(item['monitor_name'])}</td>
          <td>{esc(item['lambda_id'])}</td><td>{esc(item['dd_id'])}</td>
          <td>{esc(item['lambda_alert_before'])}</td><td>{esc(item['alert_added'])}</td><td>{esc(item['alert_after'])}</td>
          <td>{esc(item['lambda_recovery_before'])}</td><td>{esc(item['recovery_added'])}</td><td>{esc(item['recovery_after'])}</td>
        </tr>""")

    document = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Datadog Monitor Route Comparison</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;margin:20px;color:#17233c;background:#f6f8fb}}
h1{{margin-bottom:6px}} .note{{color:#52627a;margin-bottom:16px}}
.cards{{display:flex;flex-wrap:wrap;gap:12px;margin:14px 0 20px}} .card{{background:white;border:1px solid #dce3ed;border-radius:8px;padding:12px 16px;min-width:170px}}
.card b{{display:block;font-size:22px;color:#17365d}}
.wrap{{overflow:auto;background:white;border:1px solid #dce3ed;border-radius:8px}}
table{{border-collapse:collapse;width:100%;min-width:1900px}} th{{position:sticky;top:0;background:#17365d;color:white;padding:9px;border:1px solid #b9c9de}}
td{{padding:8px;border:1px solid #dce3ed;vertical-align:top;word-break:break-word}} tr.changed td{{background:#ffe1e1}} tr.added td{{background:#dff3ff}} tr.same td{{background:#e8f5e9}} tr.missing td{{background:#fff4d6}}
</style></head><body>
<h1>Datadog Monitor Email Route Comparison</h1>
<div class="note">Matched primarily by monitor_name. Datadog monitor_id replaces the Lambda monitor_id. Existing Lambda records are updated, monitors found only in the Datadog export are appended, Datadog monitor_id replaces an outdated Lambda ID, and {esc(NOC_EMAIL)} is added where missing.</div>
<div class="cards">{''.join(f'<div class="card"><span>{esc(k)}</span><b>{v}</b></div>' for k,v in summary.items())}</div>
<div class="wrap"><table><thead><tr>
<th>Status</th><th>Match</th><th>Monitor Name</th><th>Lambda ID</th><th>Exported DD ID</th>
<th>Lambda alert_emails</th><th>Added alert_emails</th><th>Updated alert_emails</th>
<th>Lambda recovery emails</th><th>Added recovery emails</th><th>Updated recovery emails</th>
</tr></thead><tbody>{''.join(rows_html)}</tbody></table></div></body></html>"""
    path.write_text(document, encoding="utf-8")


def main():
    base = Path(__file__).resolve().parent
    lambda_path = base / LAMBDA_CSV
    dd_path = base / DD_CSV
    for path in (lambda_path, dd_path):
        if not path.exists():
            raise FileNotFoundError(f"Missing {path.name}. Place both CSV files beside this script.")

    lambda_headers, lambda_rows = read_csv_file(lambda_path)
    dd_headers, dd_rows = read_csv_file(dd_path)

    lambda_id_col = find_column(lambda_headers, KEY_CANDIDATES)
    dd_id_col = find_column(dd_headers, KEY_CANDIDATES)
    lambda_name_col = find_column(lambda_headers, NAME_CANDIDATES)
    dd_name_col = find_column(dd_headers, NAME_CANDIDATES)
    lambda_email_cols = {f: find_column(lambda_headers, (f,)) for f in EMAIL_FIELDS}
    dd_email_cols = {f: find_column(dd_headers, (f,)) for f in EMAIL_FIELDS}

    dd_by_name = dedupe_rows_by_name(dd_rows, dd_name_col, dd_id_col, dd_email_cols)
    dd_by_id = {normalize_id(r.get(dd_id_col)): r for r in dd_rows if normalize_id(r.get(dd_id_col))}

    comparison = []
    changed_count = 0
    matched_count = 0
    noc_additions = 0
    matched_dd_names = set()
    initial_lambda_count = len(lambda_rows)

    for row in lambda_rows:
        monitor_name = row.get(lambda_name_col, "")
        old_id = normalize_id(row.get(lambda_id_col))
        dd_row = dd_by_name.get(normalize_name(monitor_name))
        match_method = "monitor_name"
        if not dd_row and old_id in dd_by_id:
            dd_row = dd_by_id[old_id]
            match_method = "monitor_id"

        alert_before = row.get(lambda_email_cols["alert_emails"], "")
        recovery_before = row.get(lambda_email_cols["alert_recovery_emails"], "")

        if not dd_row:
            # Even unmatched Lambda records receive the mandatory NOC email.
            alert_after, _, alert_noc = merge_email_values(alert_before, "")
            recovery_after, _, recovery_noc = merge_email_values(recovery_before, "")
            row[lambda_email_cols["alert_emails"]] = alert_after
            row[lambda_email_cols["alert_recovery_emails"]] = recovery_after
            noc_additions += int(alert_noc) + int(recovery_noc)
            changed = alert_noc or recovery_noc
            changed_count += int(changed)
            comparison.append({
                "status": "Changed" if changed else "Not found in DD", "match": "No DD match", "monitor_name": monitor_name,
                "lambda_id": old_id, "dd_id": "", "lambda_alert_before": alert_before,
                "alert_added": NOC_EMAIL if alert_noc else "", "alert_after": alert_after,
                "lambda_recovery_before": recovery_before, "recovery_added": NOC_EMAIL if recovery_noc else "", "recovery_after": recovery_after,
            })
            continue

        matched_count += 1
        matched_dd_names.add(normalize_name(dd_row.get(dd_name_col)))
        new_id = normalize_id(dd_row.get(dd_id_col))
        id_changed = bool(new_id and new_id != old_id)
        if new_id:
            row[lambda_id_col] = new_id

        alert_after, alert_added, alert_noc = merge_email_values(alert_before, dd_row.get(dd_email_cols["alert_emails"], ""))
        recovery_after, recovery_added, recovery_noc = merge_email_values(recovery_before, dd_row.get(dd_email_cols["alert_recovery_emails"], ""))
        row[lambda_email_cols["alert_emails"]] = alert_after
        row[lambda_email_cols["alert_recovery_emails"]] = recovery_after
        noc_additions += int(alert_noc) + int(recovery_noc)

        changed = id_changed or bool(alert_added) or bool(recovery_added) or alert_noc or recovery_noc
        changed_count += int(changed)
        alert_display = alert_added + ([NOC_EMAIL] if alert_noc and NOC_EMAIL.casefold() not in {x.casefold() for x in alert_added} else [])
        recovery_display = recovery_added + ([NOC_EMAIL] if recovery_noc and NOC_EMAIL.casefold() not in {x.casefold() for x in recovery_added} else [])
        comparison.append({
            "status": "Changed" if changed else "No change", "match": match_method, "monitor_name": monitor_name,
            "lambda_id": old_id, "dd_id": new_id, "lambda_alert_before": alert_before,
            "alert_added": ";".join(alert_display), "alert_after": alert_after,
            "lambda_recovery_before": recovery_before, "recovery_added": ";".join(recovery_display), "recovery_after": recovery_after,
        })

    # Append monitors that exist in the current Datadog export but not in Lambda.
    # Copy every same-named column available in both files; Lambda-only fields remain blank.
    lambda_header_lookup = {h.casefold(): h for h in lambda_headers}
    added_monitor_count = 0
    for dd_name_key, dd_row in dd_by_name.items():
        if dd_name_key in matched_dd_names:
            continue

        new_row = {header: "" for header in lambda_headers}
        for dd_header, value in dd_row.items():
            target_header = lambda_header_lookup.get(dd_header.casefold())
            if target_header:
                new_row[target_header] = value

        new_id = normalize_id(dd_row.get(dd_id_col))
        monitor_name = dd_row.get(dd_name_col, "")
        new_row[lambda_id_col] = new_id
        new_row[lambda_name_col] = monitor_name

        alert_after, _, alert_noc = merge_email_values(
            "", dd_row.get(dd_email_cols["alert_emails"], "")
        )
        recovery_after, _, recovery_noc = merge_email_values(
            "", dd_row.get(dd_email_cols["alert_recovery_emails"], "")
        )
        new_row[lambda_email_cols["alert_emails"]] = alert_after
        new_row[lambda_email_cols["alert_recovery_emails"]] = recovery_after
        noc_additions += int(alert_noc) + int(recovery_noc)

        lambda_rows.append(new_row)
        added_monitor_count += 1
        comparison.append({
            "status": "Added", "match": "New in DD", "monitor_name": monitor_name,
            "lambda_id": "", "dd_id": new_id, "lambda_alert_before": "",
            "alert_added": alert_after, "alert_after": alert_after,
            "lambda_recovery_before": "", "recovery_added": recovery_after,
            "recovery_after": recovery_after,
        })

    output_csv = base / OUTPUT_CSV
    output_html = base / OUTPUT_HTML
    write_csv(output_csv, lambda_headers, lambda_rows)
    summary = {
        "Original Lambda rows": initial_lambda_count, "Datadog rows": len(dd_rows), "Matched": matched_count,
        "Changed": changed_count, "New monitors added": added_monitor_count,
        "Lambda unmatched": initial_lambda_count - matched_count, "Final CSV rows": len(lambda_rows),
        "NOC email additions": noc_additions,
    }
    build_html(output_html, comparison, summary)
    print(f"Created CSV: {output_csv}")
    print(f"Created HTML: {output_html}")


if __name__ == "__main__":
    main()
