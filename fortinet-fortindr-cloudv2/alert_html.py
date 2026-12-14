"""HTML rendering of a FortiNDR Cloud detection for the FortiSOAR alert description.

Rules: every style is inline, there is no <style>/<script>/<link>/<img>, nothing is imported by the
markup, and every value is escaped. Colours are translucent or inherited so the card reads on both
the dark and the light FortiSOAR theme.
"""
import re
from html import escape

SEV_COLORS = {
    'critical': '#d9363e',
    'high': '#f0762a',
    'medium': '#e3a008',
    'low': '#2f9e6f',
}
MUTED = 'opacity:.7'
BORDER = '1px solid rgba(128,140,160,.35)'
CELL_LABEL = 'border:0;padding:5px 14px 5px 0;white-space:nowrap;vertical-align:top;' + MUTED
CELL_VALUE = 'border:0;padding:5px 16px 5px 0;vertical-align:top;word-break:break-word'
MONO = 'font-family:SFMono-Regular,Menlo,Consolas,monospace;font-size:12px'
RULE_DESCRIPTION_LIMIT = 3200


def _e(value):
    return escape('' if value is None else str(value), quote=True)


def _pill(text, color='', solid=False):
    if solid:
        style = 'background:{0};color:#fff;border:1px solid {0}'.format(color)
    else:
        style = 'background:rgba(128,140,160,.16);border:{0}'.format(BORDER)
    return ('<span style="display:inline-block;padding:2px 10px;margin:0 6px 4px 0;border-radius:999px;'
            'font-size:12px;font-weight:600;{0}">{1}</span>'.format(style, _e(text)))


def _row(label, value_html):
    return '<tr><td style="{0}">{1}</td><td style="{2}">{3}</td></tr>'.format(
        CELL_LABEL, _e(label), CELL_VALUE, value_html)


def _trim(text, limit):
    """Cut at a sentence or word boundary, never mid-word, and say so."""
    if len(text) <= limit:
        return text
    cut = text[:limit]
    end = max(cut.rfind('. '), cut.rfind('.\n'))
    cut = cut[:end + 1] if end > limit * 0.5 else cut[:cut.rfind(' ')]
    return cut.rstrip() + ' \u2026'


def _rule_parts(text):
    """Split the rule text (markdown) into (explanation html, steps title, steps html).

    A '## Next Steps 1. a 2. b' run becomes a title and an ordered list; the rest are paragraphs.
    """
    about, title, steps_html = [], '', ''
    for part in [p.strip() for p in text.replace('\r\n', '\n').split('\n\n') if p.strip()]:
        head = re.match(r'^#{1,6}\s*([^0-9\n]+?)\s*(?=\d+\.\s|$)(.*)$', part, re.S)
        if head:
            steps = [x.strip() for x in re.split(r'(?:^|\s)\d+\.\s+', head.group(2)) if x.strip()]
            title = head.group(1)
            steps_html = '<ol style="margin:0;padding-left:22px;line-height:1.5">{0}</ol>'.format(
                ''.join('<li style="margin:0 0 4px 0">{0}</li>'.format(_e(x)) for x in steps))
            continue
        about.append('<p style="margin:0 0 8px 0;line-height:1.5">{0}</p>'.format(_e(part)))
    return ''.join(about), title, steps_html


def _section(title, body):
    return ('<div style="margin:0 0 6px 0;font-size:11px;font-weight:700;letter-spacing:.08em;'
            'text-transform:uppercase;{0}">{1}</div>{2}'.format(MUTED, _e(title), body))


def _col(grow, basis, inner):
    """One column of a wrapping row. grow=0 sizes it to its content; grow>0 fills the width. Wraps when narrow."""
    size = 'auto' if not grow else '{0}px'.format(basis)
    return '<div style="flex:{0} 1 {1};min-width:0">{2}</div>'.format(grow, size, inner)


def _row_of(*cols):
    return '<div style="display:flex;flex-wrap:wrap;gap:8px 48px;margin-top:14px">{0}</div>'.format(''.join(cols))


def render_alert_html(item, portal_url=''):
    """item: the enriched detection dict get_detection_alerts returns for one alert."""
    sev = str(item.get('severity') or 'Medium')
    sev_color = SEV_COLORS.get(sev.lower(), SEV_COLORS['medium'])
    rule_name = item.get('rule_name') or 'FortiNDR Cloud detection'

    pills = ''.join([
        _pill(sev, sev_color, solid=True),
        _pill('Category: ' + item['rule_category']) if item.get('rule_category') else '',
        _pill('Confidence: ' + item['rule_confidence']) if item.get('rule_confidence') else '',
        _pill(item['status'].capitalize()) if item.get('status') else ''])
    mitre = item.get('mitre_attack_ids') or []
    pills += ''.join(
        '<a href="https://attack.mitre.org/techniques/{0}/" target="_blank" style="text-decoration:none;'
        'color:inherit">{1}</a>'.format(_e(m.replace('.', '/')), _pill('MITRE ' + m)) for m in mitre)
    link = ''
    if item.get('detection_url') or portal_url:
        link = ('<a href="{0}" target="_blank" style="font-size:13px;font-weight:600;white-space:nowrap">'
                'Open in FortiNDR Cloud \u2197</a>'.format(_e(item.get('detection_url') or portal_url)))
    top = ('<div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:6px 24px">'
           '<div style="font-size:16px;font-weight:700">{0}</div>{1}</div>'
           '<div style="margin-top:8px">{2}</div>').format(_e(rule_name), link, pills)

    device = item.get('device_ip') or ''
    dash = '\u2014'
    facts = ''.join([
        _row('Device', '<span style="{0}">{1}</span>'.format(MONO, _e(device)) if device else dash),
        _row('Hostname', _e(item.get('hostname')) if item.get('hostname') else dash),
        _row('User', _e(item.get('username')) if item.get('username') else dash),
        _row('Sensor', _e(item.get('sensor_id')) if item.get('sensor_id') else dash),
        _row('Events', _e(item.get('event_count', 0))),
        _row('First seen', _e(item.get('first_seen') or 'unknown')),
        _row('Last seen', _e(item.get('last_seen') or 'unknown')),
    ])
    detection = _section('Detection', '<table style="border:0;border-collapse:collapse;font-size:13px;width:auto">'
                                      '{0}</table>'.format(facts))

    indicators = item.get('indicators') or []
    ind_html = ''
    if indicators:
        rows = ''.join(
            '<tr><td style="padding:5px 12px 5px 8px;border:0;border-top:{0};white-space:nowrap;width:1%;{1}">{2}</td>'
            '<td style="padding:5px 8px;border:0;border-top:{0};{3};word-break:break-all">{4}</td></tr>'.format(
                BORDER, MUTED, _e(i.get('type')), MONO, _e(i.get('value'))) for i in indicators[:25])
        more = ('<div style="padding:6px 8px;{0}">+{1} more in FortiNDR Cloud</div>'.format(
            MUTED, len(indicators) - 25) if len(indicators) > 25 else '')
        ind_html = _section('Indicators ({0})'.format(len(indicators)),
                            '<table style="border-collapse:collapse;width:auto;font-size:13px;border:{0}">'
                            '{1}</table>{2}'.format(BORDER, rows, more))

    rule_desc = (item.get('rule_description') or '').strip()
    about, steps_title, steps = _rule_parts(_trim(rule_desc, RULE_DESCRIPTION_LIMIT)) if rule_desc else ('', '', '')

    # Row 1: Detection and Indicators size to their content, Next Steps takes the width that is left.
    cols = [_col(0, 0, detection)]
    if ind_html:
        cols.append(_col(0, 0, ind_html))
    if steps:
        cols.append(_col(1, 320, _section(steps_title or 'Next steps',
                                          '<div style="font-size:13px">{0}</div>'.format(steps))))
    body = _row_of(*cols)

    # Row 2: the rule explanation across the full width, flowing into columns of about 420px.
    if about:
        body += ('<div style="margin-top:14px">{0}</div>').format(_section(
            'About this rule',
            '<div style="font-size:13px;column-width:420px;column-gap:48px">{0}</div>'.format(about)))

    return ('<div style="font-family:inherit;font-size:14px;line-height:1.4;border-left:4px solid {0};'
            'padding:4px 0 4px 14px;width:auto">{1}{2}</div>').format(sev_color, top, body)
