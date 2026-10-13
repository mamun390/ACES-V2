import os
import subprocess
import markdown

EDGE_PATH = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
WORKSPACE = os.path.dirname(os.path.abspath(__file__))

CSS = """
@page {
    size: A4 portrait;
    margin: 18mm 15mm 18mm 15mm;
    @bottom-right {
        content: counter(page);
        font-size: 9pt;
        color: #666;
    }
}

* {
    box-sizing: border-box;
}

body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, "Segoe UI Emoji", "Segoe UI Symbol", sans-serif;
    font-size: 10pt;
    line-height: 1.55;
    color: #1f2937;
    background: #ffffff;
    margin: 0;
    padding: 0;
}

h1 {
    font-size: 18pt;
    font-weight: 700;
    color: #0f172a;
    border-bottom: 2.5px solid #2563eb;
    padding-bottom: 6px;
    margin-top: 10px;
    margin-bottom: 12px;
}

h2 {
    font-size: 13pt;
    font-weight: 700;
    color: #1e3a8a;
    border-bottom: 1px solid #e2e8f0;
    padding-bottom: 4px;
    margin-top: 18px;
    margin-bottom: 8px;
    page-break-after: avoid;
}

h3 {
    font-size: 11pt;
    font-weight: 600;
    color: #1e40af;
    margin-top: 14px;
    margin-bottom: 6px;
    page-break-after: avoid;
}

p {
    margin: 4px 0 8px 0;
    text-align: justify;
}

strong {
    color: #0f172a;
}

ul, ol {
    margin: 4px 0 8px 0;
    padding-left: 20px;
}

li {
    margin-bottom: 3px;
}

blockquote {
    margin: 10px 0;
    padding: 10px 14px;
    background-color: #f0fdf4;
    border-left: 4px solid #16a34a;
    color: #14532d;
    font-size: 9.5pt;
    border-radius: 0 4px 4px 0;
}

blockquote p {
    margin: 0;
}

/* Publication & Paper cards */
hr {
    border: 0;
    height: 1px;
    background: #cbd5e1;
    margin: 16px 0;
}

/* Beautiful responsive tables */
table {
    width: 100%;
    border-collapse: collapse;
    margin: 12px 0 16px 0;
    font-size: 8.5pt;
    page-break-inside: avoid;
}

th {
    background: #1e3a8a;
    color: #ffffff;
    font-weight: 600;
    text-align: center;
    padding: 7px 5px;
    border: 1px solid #1e3a8a;
    letter-spacing: 0.2px;
}

th:first-child {
    text-align: left;
    padding-left: 8px;
}

td {
    padding: 6px 5px;
    border: 1px solid #e2e8f0;
    text-align: center;
    vertical-align: middle;
}

td:first-child {
    text-align: left;
    padding-left: 8px;
    font-weight: 500;
}

tr:nth-child(even) {
    background-color: #f8fafc;
}

tr:hover {
    background-color: #f1f5f9;
}

/* Inline code & pre */
code {
    font-family: Consolas, "Liberation Mono", Menlo, Courier, monospace;
    font-size: 8.5pt;
    background-color: #f1f5f9;
    color: #0f172a;
    padding: 1.5px 4px;
    border-radius: 3px;
    border: 1px solid #e2e8f0;
}

pre {
    background: #0f172a;
    color: #f8fafc;
    padding: 10px 12px;
    border-radius: 6px;
    font-size: 8pt;
    line-height: 1.4;
    overflow-x: auto;
    margin: 10px 0;
}

pre code {
    background: transparent;
    border: none;
    color: inherit;
    padding: 0;
}

/* Printable adjustments */
@media print {
    body {
        -webkit-print-color-adjust: exact;
        print-color-adjust: exact;
    }
    h2, h3 {
        page-break-after: avoid;
    }
    table, blockquote, pre {
        page-break-inside: avoid;
    }
}
"""

def convert_md_to_pdf(md_filename, pdf_filename):
    md_path = os.path.join(WORKSPACE, md_filename)
    pdf_path = os.path.join(WORKSPACE, pdf_filename)
    html_temp = os.path.join(WORKSPACE, "_temp_print.html")
    
    if not os.path.exists(md_path):
        print(f"Skipping {md_filename}, file not found.")
        return False
        
    with open(md_path, 'r', encoding='utf-8') as f:
        md_text = f.read()

    # Markdown to HTML
    body_html = markdown.markdown(
        md_text,
        extensions=['tables', 'fenced_code', 'nl2br', 'sane_lists']
    )

    full_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{os.path.splitext(md_filename)[0]}</title>
<style>
{CSS}
</style>
</head>
<body>
{body_html}
</body>
</html>
"""

    with open(html_temp, 'w', encoding='utf-8') as f:
        f.write(full_html)

    # Call Edge headless
    cmd = [
        EDGE_PATH,
        "--headless",
        "--disable-gpu",
        "--run-all-compositor-stages-before-draw",
        "--no-pdf-header-footer",
        f"--print-to-pdf={pdf_path}",
        html_temp
    ]
    
    res = subprocess.run(cmd, capture_output=True, text=True)
    if os.path.exists(html_temp):
        os.remove(html_temp)

    if res.returncode == 0 and os.path.exists(pdf_path):
        size_kb = round(os.path.getsize(pdf_path) / 1024, 1)
        print(f"SUCCESS: {pdf_filename} ({size_kb} KB)")
        return True
    else:
        print(f"FAILED: {pdf_filename}. Return code: {res.returncode}. Stderr: {res.stderr}")
        return False

if __name__ == "__main__":
    targets = [
        ("literature_review.md", "literature_review.pdf"),
        ("research_foundation.md", "research_foundation.pdf"),
        ("research_proposal_ideas.md", "research_proposal_ideas.pdf"),
        ("work_plan.md", "work_plan.pdf"),
        ("final_proposal.md", "final_proposal.pdf"),
    ]
    
    for md_name, pdf_name in targets:
        convert_md_to_pdf(md_name, pdf_name)
