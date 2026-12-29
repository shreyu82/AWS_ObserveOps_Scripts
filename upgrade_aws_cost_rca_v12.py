#!/usr/bin/env python3
"""Upgrade aws_cost_spike_executive_rca_v11_Final_working.py with premium-charge and daily top-service reporting."""
from pathlib import Path
import argparse

INSERT = r'''

def premium_charge_report(ce, start, end):
    """Return current-period support, marketplace, subscription, tax and premium-like charges."""
    keywords = ('support', 'marketplace', 'premium', 'subscription', 'upfront', 'tax', 'domain', 'registrar', 'aws iq')
    rows = []
    errors = []
    try:
        _, grouped = ce_query(ce, start, end, ['SERVICE', 'RECORD_TYPE'])
        totals = aggregate(grouped, 2)
        for (service, record_type), cost in totals.items():
            label = f'{service} {record_type}'.lower()
            if cost > 0 and any(word in label for word in keywords):
                category = next((word.title() for word in keywords if word in label), 'Premium / Special')
                rows.append({'category': category, 'service': service, 'record_type': record_type, 'cost': cost})
    except Exception as exc:
        errors.append(f'Premium/special charge query unavailable: {exc}')
    rows.sort(key=lambda x: x['cost'], reverse=True)
    return rows, errors


def daily_top_service_report(ce, start, end, top_n=8):
    """Return day-wise cost for the highest-cost services in the current reporting period."""
    rows = []
    errors = []
    try:
        _, grouped = ce_query(ce, start, end, ['SERVICE'])
        service_totals = defaultdict(float)
        day_service = defaultdict(float)
        dates = set()
        for (day, service), cost in grouped.items():
            service_totals[service] += cost
            day_service[(day, service)] += cost
            dates.add(day)
        top_services = [name for name, _ in sorted(service_totals.items(), key=lambda x: x[1], reverse=True)[:top_n]]
        for day in sorted(dates):
            record = {'date': day, 'total': sum(day_service[(day, svc)] for svc in service_totals)}
            for service in top_services:
                record[service] = day_service[(day, service)]
            rows.append(record)
        return {'services': top_services, 'rows': rows}, errors
    except Exception as exc:
        errors.append(f'Daily top-service query unavailable: {exc}')
        return {'services': [], 'rows': []}, errors


def premium_daily_html(data):
    """Executive HTML blocks for special charges and day-wise top service cost."""
    premiums = data.get('premium_charges', [])
    daily = data.get('daily_top_services', {'services': [], 'rows': []})
    premium_total = sum(x.get('cost', 0) for x in premiums)
    premium_rows = []
    for item in premiums[:20]:
        premium_rows.append({
            'category': item.get('category', ''), 'service': item.get('service', ''),
            'record_type': item.get('record_type', ''), 'cost': usd(item.get('cost', 0))
        })
    premium_table = table(
        [('category','Charge Category'),('service','AWS Service'),('record_type','Record Type'),('cost','Current MTD Cost')],
        premium_rows
    )
    services = daily.get('services', [])
    daily_rows = []
    for row in daily.get('rows', []):
        out = {'date': row.get('date', ''), 'total': usd(row.get('total', 0))}
        for index, service in enumerate(services):
            out[f's{index}'] = usd(row.get(service, 0))
        daily_rows.append(out)
    daily_columns = [('date','Date')] + [(f's{i}', short_service_name(s)) for i, s in enumerate(services)] + [('total','All Services Total')]
    daily_table = table(daily_columns, daily_rows)
    highest = max(daily.get('rows', []), key=lambda x: x.get('total', 0), default={})
    highest_text = f"{highest.get('date','Not available')} ({usd(highest.get('total',0))})" if highest else 'Not available'
    return f"""<div class="cards executive-extra">
      <div class="card"><div class="label">PREMIUM / SPECIAL CHARGES</div><div class="value">{usd(premium_total)}</div><p>Support, Marketplace, premium, subscription, upfront, tax and related charges detected for the current period.</p></div>
      <div class="card"><div class="label">HIGHEST COST DAY</div><div class="value">{esc(highest_text)}</div><p>Highest day in the current reporting period based on Cost Explorer daily data.</p></div>
      <div class="card"><div class="label">DAILY SERVICES TRACKED</div><div class="value">{len(services)}</div><p>Highest-cost services included in the daily executive table.</p></div>
      <div class="card"><div class="label">REPORTING VIEW</div><div class="value">Executive</div><p>Current MTD, comparable MTD, resource evidence, premium charges and daily cost trend.</p></div>
    </div>
    <div class="panel" style="margin-top:12px"><h2>PREMIUM, SUPPORT &amp; SPECIAL CHARGES</h2>{premium_table}</div>
    <div class="panel" style="margin-top:12px"><h2>DAY-WISE COST OF TOP AWS SERVICES</h2><p class="section-note">Daily values are current-period unblended costs. The latest Cost Explorer day may be incomplete.</p>{daily_table}</div>"""


def short_service_name(name):
    replacements = {
        'Amazon Elastic Compute Cloud - Compute': 'EC2 Compute',
        'Amazon Simple Storage Service': 'S3',
        'Amazon Elastic Container Service for Kubernetes': 'EKS',
        'AmazonCloudWatch': 'CloudWatch',
        'Elastic Load Balancing': 'ELB'
    }
    return replacements.get(name, name.replace('Amazon ', '').replace('AWS ', ''))
'''


def main():
    p = argparse.ArgumentParser()
    p.add_argument('input', nargs='?', default='aws_cost_spike_executive_rca_v11_Final_working.py')
    p.add_argument('-o', '--output', default='aws_cost_spike_executive_rca_v12_premium_daily.py')
    args = p.parse_args()
    src = Path(args.input).read_text(encoding='utf-8')
    if 'def premium_charge_report(' in src:
        raise SystemExit('Input already contains the v12 premium/daily enhancement.')
    marker = 'def table(columns,rows):'
    if marker not in src:
        raise SystemExit('Could not locate table() function in the input script.')
    src = src.replace(marker, INSERT + '\n\n' + marker, 1)

    old = "log('Collecting service billing and usage breakdown');services,breakdowns,e0=service_and_usage(ce,cs,today,ps,pe);current_total=sum(x['current'] for x in services);previous_total=sum(x['previous'] for x in services)"
    new = old + ";premium_charges,e_premium=premium_charge_report(ce,cs,today);daily_top_services,e_daily=daily_top_service_report(ce,cs,today,int(os.getenv('DAILY_TOP_SERVICES','8')))"
    if old not in src:
        raise SystemExit('Could not locate the service collection line in run().')
    src = src.replace(old, new, 1)

    old_errors = "'resource_available':bool(previous_resource or current_resource),'errors':e0+project_errors+e1+e2+e3+e4}"
    new_errors = "'resource_available':bool(previous_resource or current_resource),'premium_charges':premium_charges,'daily_top_services':daily_top_services,'errors':e0+project_errors+e_premium+e_daily+e1+e2+e3+e4}"
    if old_errors not in src:
        raise SystemExit('Could not locate the data dictionary tail in run().')
    src = src.replace(old_errors, new_errors, 1)

    css_marker = 'css="""'
    if css_marker not in src:
        raise SystemExit('Could not locate dashboard CSS.')
    src = src.replace(css_marker, "premium_daily_section=premium_daily_html(d)\n   " + css_marker, 1)

    html_marker = '<div class="recommendations"><h2>RECOMMENDATIONS (PREVENTIVE ACTIONS)</h2>'
    if html_marker not in src:
        raise SystemExit('Could not locate recommendations HTML marker.')
    src = src.replace(html_marker, '{premium_daily_section}\n   ' + html_marker, 1)

    src = src.replace('.foot{padding:12px;color:#65778b}', '.foot{padding:12px;color:#65778b}.executive-extra{margin-top:12px}.section-note{color:#60758c;font-size:11px}.executive-extra .value{font-family:Georgia,Times New Roman,serif}.panel h2,.label{letter-spacing:.35px}')
    Path(args.output).write_text(src, encoding='utf-8')
    compile(src, args.output, 'exec')
    print(f'Created {args.output}')
    print('New environment option: DAILY_TOP_SERVICES=8')


if __name__ == '__main__':
    main()
