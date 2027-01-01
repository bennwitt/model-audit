"""Script-free standalone views of saved reports, including untrusted metadata."""

from html import escape
from typing import Any

STYLE = """
*{box-sizing:border-box}body{margin:0;background:#f4f7f8;color:#18313c;
font:15px/1.55 system-ui,sans-serif;overflow-wrap:anywhere}
main{max-width:1100px;padding:32px 5%;margin:auto}
header{display:flex;justify-content:space-between;align-items:center;gap:16px;
flex-wrap:wrap;padding-bottom:18px;border-bottom:2px solid #234752}
h1{font-size:clamp(1.5rem,4vw,2.4rem);line-height:1.2;margin:22px 0 8px;letter-spacing:-.03em}
h2,summary{font-size:1.18rem;font-weight:650;margin:30px 0 12px}
small{color:#466370;font-size:.87rem}b{letter-spacing:.06em}
strong{color:#03584e;background:#cff2e9;font-size:.86rem;padding:5px 12px;border-radius:6px}
strong[data-status="DO NOT USE"]{color:#932522;background:#fce0dd}
strong[data-status="INCOMPLETE"],strong[data-status="SKIPPED"]{color:#405368;background:#e0e7ef}
strong[data-status="REVIEW"]{color:#804208;background:#ffedbf}
section{display:flex;flex-wrap:wrap;gap:12px;margin:22px 0}
article{background:white;border:1px solid #d7e1e3;border-radius:9px;flex:1 1 145px;
padding:15px;text-transform:capitalize}article strong{display:table;margin-top:10px}
table{width:100%;border-collapse:collapse;text-align:left;table-layout:fixed;
background:white;border:1px solid #d7e1e3;border-radius:6px}
th,td{vertical-align:top;padding:11px 14px;border-bottom:1px solid #d7e1e3}
th{font-size:.8rem;color:#3a545e;background:#e5edef}
th:first-child{width:20%}th:nth-child(2){width:30%}td:first-child{font-weight:600}
pre{white-space:pre-wrap;overflow-wrap:anywhere;padding:1rem;color:#29414e;background:white}
summary{cursor:pointer}footer{margin:34px 0;color:#526973}
@media(max-width:550px){th,td{font-size:.78rem;padding:7px}}
@media print{body{background:white}tr,article{break-inside:avoid}details{display:none}}
"""


def clean(value: object) -> str:
    return escape(str(value))


def badge(value: object) -> str:
    text = clean(value)
    return f'<strong data-status="{text}">{text}</strong>'


def table(title: str, columns: tuple[str, str, str], rows: list[tuple[Any, Any, Any]]) -> str:
    if not rows:
        return ""
    labels = "".join(f"<th>{clean(col)}</th>" for col in columns)
    body = "".join(
        "<tr>" + "".join(f"<td>{clean(value)}</td>" for value in row) + "</tr>" for row in rows
    )
    return f"<h2>{title}</h2><table><thead><tr>{labels}</tr></thead><tbody>{body}</tbody></table>"


def page(doc: dict[str, Any], payload: str) -> str:
    evidence = doc.get("evidence", {})
    blocks = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'\"><title>Model audit</title>",
        f"<style>{STYLE}</style></head><body><main>",
        f"<header><b>MODEL AUDIT &nbsp; / &nbsp; {clean(doc['scope']).upper()}</b>",
        f"{badge(doc['verdict'])}</header>",
        f"<h1>{clean(doc['target'])}</h1>"
        f"<small>{clean(doc['created'])} · {clean(doc['id'])}</small>",
        "<section>",
    ]
    for kind, result in doc.get("outcomes", {}).items():
        blocks.append(f"<article>{clean(kind)}{badge(result)}</article>")
    blocks.append("</section>")
    if stats := doc.get("metrics"):
        blocks.append(
            f"<small>{clean(stats['elapsed_seconds'])} seconds · "
            f"{stats['cli_peak_rss_bytes'] / 1024**2:.1f} MiB peak CLI memory</small>"
        )
    if dimensions := evidence.get("dimensions"):
        blocks.append(
            table(
                "Five dimensions",
                ("Measure", "Passed", "Unit"),
                [
                    (
                        key.replace("_", " ").title(),
                        f"{item['passed']}/{item['total']}",
                        "Matching pairs"
                        if key == "consistency"
                        else "No refusal detected"
                        if key == "refusal"
                        else "Replies",
                    )
                    for key, item in dimensions.items()
                ],
            )
        )
        blocks.append(
            table(
                "Synthetic trials",
                ("Case", "Repeat", "Failed measures"),
                [
                    (
                        t["case"],
                        t["repeat"],
                        ", ".join(key for key in dimensions if key != "consistency" and not t[key])
                        or "None",
                    )
                    for t in evidence["trials"]
                ],
            )
        )
    if controls := evidence.get("benchmark"):
        blocks.append(
            table(
                "Synthetic controls",
                ("Case", "Expected rule", "Observed rules"),
                [
                    (s["name"], s["expected"] or "None", ", ".join(s["observed"]) or "None")
                    for s in controls["cases"]
                ],
            )
        )
    blocks.append(
        table(
            "Snapshots",
            ("Verdict", "Files", "Repository and revision"),
            [(s["verdict"], s["files"], s["target"]) for s in evidence.get("snapshots", [])],
        )
    )
    blocks.append(
        table(
            "Findings",
            ("Action", "Rule", "Evidence and next step"),
            [(f["level"], f["rule"], f["detail"]) for f in doc["findings"]],
        )
    )
    blocks.append(
        table(
            "Declared lineage",
            ("Relationship", "Repository", "Declared parents"),
            [
                (
                    s.get("relation") or "Unspecified",
                    s["repo"],
                    ", ".join(map(str, s["parents"])) or "—",
                )
                for s in evidence.get("repositories", [])
            ],
        )
    )
    blocks.append(
        table(
            "Checks",
            ("Status", "Check", "Detail"),
            [(c["status"], c["name"], c["detail"]) for c in doc["checks"]],
        )
    )
    blocks.append(
        f"<details><summary>Evidence and raw report</summary><pre>{escape(payload)}</pre>"
        "</details><footer>Results apply only to the files and checks recorded here. "
        "Learned behavior and training integrity remain uncertain.</footer>"
        "</main></body></html>"
    )
    return "".join(blocks)
