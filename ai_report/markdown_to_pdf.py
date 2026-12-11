import argparse
import logging
import os
import re
from pathlib import Path

from fpdf import FPDF
from fpdf.fonts import FontFace

# fpdf2 subsets embedded fonts through fontTools, which emits a harmless
# "MERG NOT subset ... dropped" warning for the Windows Arial/Consolas TTFs.
# It does not affect the rendered PDF, so keep the pipeline output clean.
logging.getLogger("fontTools.subset").setLevel(logging.ERROR)

PDF_TITLE = "AI SOC Lab Incident Report"


def register_unicode_fonts(pdf):
    fonts = Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts"
    candidates = {
        "arial": {"": "arial.ttf", "B": "arialbd.ttf", "I": "ariali.ttf", "BI": "arialbi.ttf"},
        "courmono": {"": "consola.ttf", "B": "consolab.ttf", "I": "consolai.ttf", "BI": "consolaz.ttf"},
    }
    for family, variants in candidates.items():
        for style, name in variants.items():
            path = fonts / name
            if path.is_file():
                try:
                    pdf.add_font(family, style, str(path))
                except Exception:
                    continue


def inline(text):
    text = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r'<a href="\2">\1</a>', text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"\*([^*]+)\*", r"<i>\1</i>", text)
    text = re.sub(r"`([^`]+)`", r"<font face='courmono' size='9'>\1</font>", text)
    return text


def plain_cell(cell):
    """Strip markdown so a non-linked table cell can be drawn as plain text.

    Links that are mixed with other text become 'text (url)' so their address
    is still visible without embedding tagged content in a table cell; markup
    markers are dropped. Pure single-link cells (see :func:`link_cell`) are
    handled separately as clickable single-line labels.
    """
    cell = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r"\1 (\2)", cell)
    cell = re.sub(r"`([^`]+)`", r"\1", cell)
    cell = re.sub(r"\*\*([^*]+)\*\*", r"\1", cell)
    cell = re.sub(r"\*([^*]+)\*", r"\1", cell)
    return cell.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# A table cell that is EXACTLY one markdown hyperlink, e.g.
#   [T1110.001](https://attack.mitre.org/techniques/T1110.001/)
#   [100%](https://www.abuseipdb.com/check/185.220.101.45)
#   [16 engines](https://www.virustotal.com/gui/ip-address/185.220.101.45)
# Such cells are rendered as a short single-line clickable label via cell(),
# so the hyperlink annotation never wraps or gets truncated (multi_cell only
# applies the link annotation to part of wrapped text).
LINK_CELL_RE = re.compile(r"^\[([^\]]+)\]\((https?://[^)\s]+)\)$")


def link_cell(cell: str) -> tuple[str, str] | None:
    """Return (label, url) when ``cell`` is a single pure hyperlink, else None."""
    m = LINK_CELL_RE.match(str(cell).strip())
    if not m:
        return None
    return m.group(1), m.group(2)


def table_cell_display(cell: str) -> str:
    """Visible text used for a table cell.

    A pure single-link cell is shown as its short label (e.g. the technique ID
    ``T1110.001`` or the TI score ``100%``); every other cell is rendered as
    plain text (with the url appended for links mixed into text).
    """
    m = link_cell(cell)
    return m[0] if m else plain_cell(cell)


def parse_table_rows(rows):
    """Split markdown table lines into (header_rows, body_rows)."""
    header = []
    body = []
    sep_seen = False
    for r in rows:
        cells = [c.strip() for c in r.strip("|").split("|")]
        if all(re.fullmatch(r":?-+:?", c) for c in cells):
            sep_seen = True
            continue
        (body if sep_seen else header).append(cells)
    return header, body


def parse_blocks(text):
    """Split markdown into render blocks.

    Returns a list of ``("html", html_snippet)`` for content fpdf2's
    ``write_html`` can draw, and ``("table", (header, body))`` for tables
    which are drawn manually so linked cells can use ``cell()``.
    """
    blocks = []
    lines = text.split("\n")
    list_pending: list[str] = []
    table_buf = []
    i, n = 0, len(lines)
    while i < n:
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue
        if list_pending and not re.match(r"^[-*]\s+", stripped):
            blocks.append(("html", "<ul>" + "".join(
                f"<li>{inline(item)}</li>" for item in list_pending) + "</ul>"))
            list_pending = []
        if stripped.startswith("|"):
            table_buf.append(stripped)
            i += 1
            continue
        if table_buf:
            blocks.append(("table", parse_table_rows(table_buf)))
            table_buf = []
        heading = re.match(r"^(#{1,6})\s+(.*)", line)
        if stripped == "---":
            blocks.append(("html", "<hr>"))
        elif heading:
            level = len(heading.group(1))
            tag = "h1" if level == 1 else ("h2" if level == 2 else "h3")
            blocks.append(("html", f"<{tag}>{inline(heading.group(2))}</{tag}>"))
        elif stripped.startswith(">"):
            blocks.append(("html", f"<blockquote>{inline(stripped[1:].strip())}</blockquote>"))
        elif re.match(r"^[-*]\s+", stripped):
            list_pending.append(re.sub(r"^[-*]\s+", "", stripped))
        else:
            blocks.append(("html", f"<p>{inline(stripped)}</p>"))
        i += 1
    if table_buf:
        blocks.append(("table", parse_table_rows(table_buf)))
    if list_pending:
        blocks.append(("html", "<ul>" + "".join(
            f"<li>{inline(item)}</li>" for item in list_pending) + "</ul>"))
    return blocks


def table_auto_widths(pdf, rows, avail, cell_pad=1.6, min_w=14.0):
    """Estimate per-column widths so long text wraps but the layout fits.

    Each column gets at least its longest single word so words are never
    split, and never more than its natural (single-line) width.
    """
    ncols = max(len(r) for r in rows)
    min_widths = [0.0] * ncols
    ideal_widths = [0.0] * ncols
    for row in rows:
        for col, text in enumerate(row):
            ideal_widths[col] = max(ideal_widths[col], pdf.get_string_width(str(text)))
            for word in str(text).split():
                min_widths[col] = max(min_widths[col], pdf.get_string_width(word))
    target = avail - cell_pad * ncols
    scale = min(1.0, target / max(sum(ideal_widths), 1e-9))
    widths = [max(min_w, w * scale) for w in ideal_widths]
    for _ in range(ncols + 2):
        slack = target - sum(widths)
        if slack <= 0.2:
            break
        idx = max(range(ncols), key=lambda c: ideal_widths[c] - widths[c])
        room = ideal_widths[idx] - widths[idx]
        if room <= 0.2:
            break
        widths[idx] += min(slack, room)
    total = sum(widths)
    if total > target and total > 0:
        widths = [w * target / total for w in widths]
    return widths


def draw_pdf_table(pdf, header, body):
    """Draw a markdown table manually.

    A cell that is exactly one hyperlink (MITRE technique/tactic ID, AbuseIPDB
    score, VirusTotal engine count, ...) is rendered as a short single-line
    label with ``cell()`` and an exact-width link annotation; any full
    description stays in its own plain-text column or is not needed for the
    short label itself, so the hyperlink never spans a wrapped line.
    """
    rows = (header if header else []) + body
    if not rows:
        return
    displays = [[table_cell_display(c) for c in row] for row in rows]

    font = "arial"
    body_size = 8.4
    line_h = max(body_size * 0.35 + 1.2, 3.6)
    pad = 1.6

    pdf.set_font(font, "", body_size)
    widths = table_auto_widths(pdf, displays, pdf.epw, cell_pad=pad)

    prev_auto = pdf.auto_page_break
    prev_margin = pdf.b_margin
    try:
        pdf.set_auto_page_break(False)
        x0 = pdf.l_margin
        y = pdf.get_y()
        header_n = len(header)
        for r_idx, row in enumerate(rows):
            row_h = 0.0
            for c_idx, raw_cell in enumerate(row):
                lines = 1  # pure single-link cells stay single-line
                if not link_cell(raw_cell):
                    rendered = displays[r_idx][c_idx]
                    lines = len(pdf.multi_cell(
                        max(widths[c_idx] - 2 * pad, 1.0), line_h, rendered,
                        dry_run=True, output="LINES"))
                row_h = max(row_h, lines * line_h + 2 * pad)
            if y + row_h > pdf.h - pdf.b_margin - 2:
                pdf.add_page()
                y = pdf.get_y()
            for c_idx in range(len(row)):
                w = widths[c_idx]
                raw_cell = row[c_idx]
                text = displays[r_idx][c_idx]
                is_header = r_idx < header_n
                if is_header:
                    pdf.set_fill_color(218, 226, 238)
                    pdf.rect(x0, y, w, row_h, style="F")
                    pdf.set_fill_color(0)
                elif r_idx % 2 == 1:
                    pdf.set_fill_color(247, 248, 250)
                    pdf.rect(x0, y, w, row_h, style="F")
                    pdf.set_fill_color(0)
                link = link_cell(raw_cell)
                if link and not is_header:
                    label, url = link
                    pdf.set_font(font, "", body_size)
                    lw = pdf.get_string_width(label)
                    pdf.set_xy(x0 + (w - lw) / 2.0, y + (row_h - line_h) / 2.0)
                    pdf.cell(lw, line_h, label, link=url)
                else:
                    pdf.set_font(font, "B" if is_header else "", body_size)
                    pdf.set_xy(x0 + pad, y + pad)
                    pdf.multi_cell(max(w - 2 * pad, 1.0), line_h, text)
                pdf.set_draw_color(190, 196, 204)
                pdf.rect(x0, y, w, row_h)
                x0 += w
            x0 = pdf.l_margin
            y += row_h
    finally:
        pdf.set_auto_page_break(prev_auto, margin=prev_margin)
        pdf.set_font(font, "", 11)
    pdf.set_xy(pdf.l_margin, y)
    pdf.ln(4)


class ReportPDF(FPDF):
    def footer(self):
        self.set_y(-15)
        self.set_font("arial", "I", 8)
        self.set_text_color(128)
        self.cell(0, 10, f"AI SOC Lab | Page {self.page_no()}", align="C")


def build_pdf(md_text: str, output_path, title: str = PDF_TITLE) -> Path:
    """Convert Markdown report text to a PDF file and return the output path."""
    pdf = ReportPDF(format="A4", unit="mm")
    pdf.set_title(title)
    pdf.set_auto_page_break(auto=True, margin=15)
    register_unicode_fonts(pdf)

    tag_styles = {
        "h1": FontFace(family="arial", emphasis="BOLD", size_pt=20, color=(10, 40, 90)),
        "h2": FontFace(family="arial", emphasis="BOLD", size_pt=14, color=(10, 40, 90)),
        "h3": FontFace(family="arial", emphasis="BOLD", size_pt=12, color=(40, 70, 120)),
    }

    pdf.set_font("arial", size=11)
    pdf.add_page()
    pdf.write_html(f"<h1>{inline(title)}</h1>", tag_styles=tag_styles)

    html_buf = []

    def flush_html():
        if not html_buf:
            return
        pdf.write_html("".join(html_buf), tag_styles=tag_styles)
        html_buf.clear()

    for kind, payload in parse_blocks(md_text):
        if kind == "html":
            html_buf.append(payload)
            continue
        flush_html()
        if pdf.get_y() + 12 > pdf.h - pdf.b_margin:
            pdf.add_page()
        draw_pdf_table(pdf, *payload)
    flush_html()

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    pdf.output(str(output_path))
    return output_path


def main():
    parser = argparse.ArgumentParser(description="Convert a Markdown incident report to PDF.")
    parser.add_argument("--input", required=True, help="Path to Markdown report.")
    parser.add_argument("--output", required=True, help="Path to output PDF.")
    parser.add_argument("--title", default=PDF_TITLE, help="PDF document title.")
    args = parser.parse_args()

    input_path = Path(args.input)
    if not input_path.is_file():
        raise SystemExit(f"Input file not found: {input_path}")

    text = input_path.read_text(encoding="utf-8")
    output_path = Path(args.output)
    build_pdf(text, output_path, title=args.title)
    print(f"PDF saved: {output_path}")


if __name__ == "__main__":
    main()