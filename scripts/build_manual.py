"""Build a self-contained printable Chinese manual with the standard library."""
from __future__ import annotations

import html
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCUMENTS = [
    ("overview", "项目概览", "README.md"),
    ("manual", "使用说明", "使用说明书.md"),
    ("brands", "多品牌接入", "docs/多品牌接入.md"),
    ("gateway", "网关接口", "docs/网关接口.md"),
    ("deploy", "部署与隔离", "docs/部署与网络隔离.md"),
    ("threats", "威胁与限制", "docs/威胁模型与限制.md"),
    ("acceptance", "现场验收", "docs/现场验收.md"),
    ("checks", "本地验证记录", "docs/验证记录.md"),
    ("publish", "GitHub 发布", "docs/GitHub发布指南.md"),
    ("references", "参考资料", "docs/参考资料.md"),
]
ANCHORS = {Path(name).name: anchor for anchor, _, name in DOCUMENTS}


def inline(value):
    # Place code spans behind placeholders so markup in commands stays literal.
    code = []

    def stash(match):
        code.append("<code>" + html.escape(match[1]) + "</code>")
        return f"@@CODE{len(code) - 1}@@"

    text = html.escape(re.sub(r"`([^`]+)`", stash, value))

    def link(match):
        label, href = match[1], html.unescape(match[2])
        name = Path(href).name
        if name in ANCHORS:
            href = "#" + ANCHORS[name]
        return '<a href="' + html.escape(href, quote=True) + '">' + label + '</a>'

    text = re.sub(r"\[([^]]+)\]\(([^)]+)\)", link, text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    for index, span in enumerate(code):
        text = text.replace(f"@@CODE{index}@@", span)
    return text


def render(markdown):
    lines = markdown.splitlines()
    out = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if not line.strip():
            index += 1
            continue
        if line.startswith("```"):
            language = line[3:].strip()
            index += 1
            block = []
            while index < len(lines) and not lines[index].startswith("```"):
                block.append(lines[index])
                index += 1
            if language == "mermaid":
                out.append('<div class="architecture">网络网关拦截 → 可信事件监测 → 锁定与审计 → 现场停止网关 → 安全控制器与物理反馈</div>')
            else:
                out.append("<pre><code>" + html.escape("\n".join(block)) + "</code></pre>")
            index += 1
            continue
        heading = re.match(r"^(#{1,6}) (.+)$", line)
        if heading:
            level = min(len(heading[1]) + 1, 6)
            out.append(f"<h{level}>" + inline(heading[2]) + f"</h{level}>")
            index += 1
            continue
        if line.startswith("|") and index + 1 < len(lines) and re.match(r"^\|[ :|\-]+\|$", lines[index + 1]):
            rows = []
            while index < len(lines) and lines[index].startswith("|"):
                rows.append([cell.strip() for cell in lines[index].strip().strip("|").split("|")])
                index += 1
            out.append('<div class="table-wrap"><table><thead><tr>')
            out.extend("<th>" + inline(cell) + "</th>" for cell in rows[0])
            out.append("</tr></thead><tbody>")
            for row in rows[2:]:
                out.append("<tr>" + "".join("<td>" + inline(cell) + "</td>" for cell in row) + "</tr>")
            out.append("</tbody></table></div>")
            continue
        item = re.match(r"^(?:- |[0-9]+\. )(.+)$", line)
        if item:
            tag = "ul" if line.startswith("- ") else "ol"
            out.append("<" + tag + ">")
            pattern = r"^- (.+)$" if tag == "ul" else r"^[0-9]+\. (.+)$"
            while index < len(lines):
                match = re.match(pattern, lines[index])
                if not match:
                    break
                out.append("<li>" + inline(match[1]) + "</li>")
                index += 1
            out.append("</" + tag + ">")
            continue
        paragraph = [line]
        index += 1
        while index < len(lines) and lines[index].strip() and not re.match(r"^(#|```|\||- |[0-9]+\. )", lines[index]):
            paragraph.append(lines[index])
            index += 1
        out.append("<p>" + inline("\n".join(paragraph)) + "</p>")
    return "\n".join(out)


def main():
    nav = "".join(f'<a href="#{anchor}">{label}</a>' for anchor, label, _ in DOCUMENTS)
    sections = []
    for anchor, label, filename in DOCUMENTS:
        content = (ROOT / filename).read_text(encoding="utf-8")
        sections.append(f'<section id="{anchor}"><div class="eyebrow">{label}</div>' + render(content) + "</section>")
    page = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>机械臂防恶意入侵 · 使用说明书</title>
<style>
:root{color-scheme:light;font-family:system-ui,-apple-system,"Microsoft YaHei",sans-serif;color:#203247;background:#f2f5f8;line-height:1.8}
*{box-sizing:border-box}body{margin:0}a{color:#006b75;text-underline-offset:3px}header{background:#112b3c;color:#f3fcff;padding:50px max(6vw,24px)}
header h1{font-size:clamp(26px,4vw,42px);margin:8px 0 16px}header p{max-width:900px;margin:0;color:#c2d6e2}.badge{display:inline-block;color:#8fe5db;font-size:13px;letter-spacing:2px}
.shell{display:grid;grid-template-columns:210px minmax(0,1fr);max-width:1320px;margin:auto;gap:32px;padding:32px 24px}nav{position:sticky;top:24px;align-self:start}nav a{display:block;padding:7px 14px;text-decoration:none;border-left:2px solid #cad6e0}nav a:hover{background:#e2edef;border-color:#008c87}
main{min-width:0}section{background:white;border:1px solid #dce4eb;border-radius:12px;padding:30px;margin-bottom:28px;scroll-margin-top:20px}.eyebrow{color:#00766d;font-weight:700;font-size:13px;letter-spacing:1px}h2{font-size:25px;line-height:1.5;margin:14px 0 24px}h3{font-size:20px;margin:30px 0 12px}h4{font-size:17px}p{margin:12px 0}strong{color:#153e58}code{font-family:Consolas,monospace;font-size:.9em;background:#edf3f5;border-radius:4px;padding:2px 5px;overflow-wrap:anywhere}pre{background:#122e3e;color:#dceef4;padding:20px;border-radius:8px;overflow:auto;line-height:1.7}pre code{background:none;color:inherit;padding:0;white-space:pre;overflow-wrap:normal}.table-wrap{overflow:auto;margin:18px 0}table{border-collapse:collapse;width:100%;font-size:14px}td,th{border:1px solid #dbe5eb;padding:10px 12px;text-align:left;vertical-align:top}th{background:#edf4f6;font-weight:650}tr:nth-child(even) td{background:#fafcfd}.architecture{background:#e5f4f1;border-left:4px solid #008b7c;padding:18px;margin:18px 0}li{margin:6px 0}footer{text-align:center;padding:24px;color:#657988;font-size:13px}
@media(max-width:800px){.shell{display:block;padding:16px}nav{position:static;display:flex;flex-wrap:wrap;margin:0 0 18px;gap:4px}nav a{border:1px solid #d1dfe4;border-radius:5px;font-size:13px;padding:5px 9px}section{padding:20px}header{padding:28px 22px}}
@media print{body{background:white;font-size:10pt}header{background:white;color:#123;padding:12px}header p{color:#345}nav{display:none}.shell{display:block;padding:0}section{border:0;border-radius:0;padding:0;break-before:page}pre{background:#f5f5f5;color:#111;white-space:pre-wrap}pre code{white-space:pre-wrap}a{color:inherit}h2,h3{break-after:avoid}tr{break-inside:avoid}footer{display:none}}
</style></head><body><header><span class="badge">ARMGUARD OT / 0.1.0</span>
<h1>机械臂防恶意入侵</h1><p>离线使用说明书 · 默认模拟 · 网络白名单、可信事件监测与锁定停止请求。真实设备接入需厂商支持的接口、安全控制系统和现场验证。</p></header>
<div class="shell"><nav>%%NAV%%</nav><main>%%SECTIONS%%</main></div>
<footer>本页面不依赖外部脚本、字体或网络资源。可在浏览器中使用打印功能保存为 PDF。</footer></body></html>
"""
    target = ROOT / "说明书.html"
    target.write_text(page.replace("%%NAV%%", nav).replace("%%SECTIONS%%", "\n".join(sections)), encoding="utf-8")
    print("Generated " + str(target))


if __name__ == "__main__":
    main()
