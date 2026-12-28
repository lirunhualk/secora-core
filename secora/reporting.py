"""Render the public report without embedding active content or remote assets."""

from datetime import datetime
from html import escape

LABEL = {"high": "高", "medium": "中", "low": "低", "review": "需复核",
         "ok": "通过", "unknown": "未确认", "skipped": "已跳过"}


def _date(report):
    return datetime.fromisoformat(report["scanned_at"]).astimezone().strftime("%Y-%m-%d %H:%M:%S")


def _summary(report):
    return "  ·  ".join(f"{LABEL[k]} {v}" for k, v in report["summary"].items())


def render_text(report: dict) -> str:
    lines = [f"Secora  /  本机安全检查    {_date(report)}", _summary(report), ""]
    for c in report["checks"]:
        lines.append(f"[{LABEL[c['status']]}] {c['title']}　{c['summary']}")
        for f in c["findings"]:
            lines.extend([
                f"  {LABEL[f['severity']]}风险 · {f['title']}  {f['location']}  ({f['rule']})",
                f"    {f['detail']}",
                f"    建议　{f['advice']}",
            ])
    return "\n".join(lines)


def render_html(report: dict) -> str:
    rows = []
    for c in report["checks"]:
        rows.append(f"<section><h2><span>{LABEL[c['status']]}</span>{escape(c['title'])}</h2>"
                    f"<p>{escape(c['summary'])}</p>")
        for f in c["findings"]:
            rows.append(f"<article><strong>{LABEL[f['severity']]}风险 · {escape(f['title'])}</strong>"
                        f"<small>{escape(f['location'])}　{escape(f['rule'])}</small>"
                        f"<p>{escape(f['detail'])}</p>建议　{escape(f['advice'])}</article>")
        rows.append("</section>")
    return f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Secora · 本机安全检查</title>
<style>
body{{margin:auto;padding:32px 5%;max-width:880px;color:#172e35;font:16px/1.7 system-ui,sans-serif}}
b,span{{color:#006856}}span{{float:right;font-size:15px}}h1,h2,p{{margin:4px 0}}h2{{font-size:19px}}
section{{border-top:1px solid #ccd9d9;padding:18px 0}}article{{background:#f4f7f7;padding:16px;margin:10px 0;break-inside:avoid}}
small{{display:block;color:#5b6a70;overflow-wrap:anywhere}}strong{{color:#904b15}}
</style><body><b>SECORA　/　{_date(report)}</b><h1>本机安全检查</h1>
<p>{escape(_summary(report))}</p><p>风险等级按发现计数，状态按检查项计数。仅供本机复核，请谨慎分享。</p>
{''.join(rows)}</body></html>"""
