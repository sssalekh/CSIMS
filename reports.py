"""PDF reports of CSIMS, made with the fpdf2 library.

Two reports are available:
- summary report: numbers, simple bar charts and the first incidents
for the filters selected on the incident list;
- incident report: all information about one incident.
"""

from datetime import datetime, timezone

from fpdf import FPDF

from storage.db import format_local, timezone_name


SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]
STATUS_ORDER = ["New", "In Progress", "Resolved", "Closed"]
CATEGORY_ORDER = [
    "Dos / DDoS",
    "Reconnaissance",
    "Exploitation",
    "Other suspicious activity",
]

# Colours (red, green, blue) used in the bars and badges.
BLUE = (31, 78, 121)
GREY = (100, 116, 139)
LIGHT = (241, 245, 249)
SEVERITY_COLOURS = {
    "Critical": (220, 38, 38),
    "High": (234, 88, 12),
    "Medium": (202, 138, 4),
    "Low": (37, 99, 235),
}


def pdf_text(value):
    """Built-in PDF fonts support only Latin-1 characters, so other
    characters (dashes, quotes) are replaced before writing."""

    if value is None or value == "":
        return "-"

    text = str(value)
    replacements = {
        "–": "-", "—": "-", "‘": "'", "’": "'",
        "“": '"', "”": '"', "…": "...", "→": "->",
    }
    for old, new in replacements.items():
        text = text.replace(old, new)

    return text.encode("latin-1", "replace").decode("latin-1")


def format_number(value):
    """Show numbers with thousand separators, keep other values as text."""

    if isinstance(value, float):
        return f"{value:,.6f}".rstrip("0").rstrip(".")
    if isinstance(value, int):
        return f"{value:,}"
    return value


class ReportPDF(FPDF):
    """A4 page with the CSIMS header and page numbers in the footer."""

    def __init__(self, title, generated_by):
        super().__init__(orientation="P", unit="mm", format="A4")
        self.report_title = title
        self.generated_by = generated_by
        self.generated_at = format_local(
            datetime.now(timezone.utc).replace(tzinfo=None),
            "%Y-%m-%d %H:%M"
        ) + f" ({timezone_name()})"
        self.set_auto_page_break(auto=True, margin=18)
        self.set_title(title)
        self.set_author("CSIMS")
        self.add_page()

    def header(self):
        self.set_fill_color(*BLUE)
        self.rect(0, 0, self.w, 18, style="F")
        self.set_xy(10, 5)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 13)
        self.cell(0, 8, pdf_text(self.report_title))
        self.set_xy(10, 5)
        self.set_font("Helvetica", "", 8)
        self.cell(0, 8, "CSIMS - Cybersecurity Incident Management System",
                align="R")
        self.set_text_color(0, 0, 0)
        self.set_y(24)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*GREY)
        self.cell(
            0, 6,
            pdf_text(f"Generated {self.generated_at} by {self.generated_by}"),
        )
        self.cell(0, 6, f"Page {self.page_no()}/{{nb}}", align="R")
        self.set_text_color(0, 0, 0)

    # ---------- building blocks ----------

    def section_title(self, text):
        if self.get_y() > self.h - 40:
            self.add_page()
        self.ln(3)
        self.set_font("Helvetica", "B", 12)
        self.set_text_color(*BLUE)
        self.cell(0, 8, pdf_text(text), new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(*BLUE)
        self.line(10, self.get_y(), self.w - 10, self.get_y())
        self.set_text_color(0, 0, 0)
        self.ln(2)

    def key_value_rows(self, rows, label_width=55):
        """Two-column list: label on the left, value on the right."""

        for label, value in rows:
            self.set_font("Helvetica", "B", 9)
            self.set_text_color(*GREY)
            self.cell(label_width, 6, pdf_text(label))
            self.set_font("Helvetica", "", 9)
            self.set_text_color(0, 0, 0)
            self.multi_cell(0, 6, pdf_text(format_number(value)),
                            new_x="LMARGIN", new_y="NEXT")

    def number_boxes(self, boxes):
        """A row of boxes with a big number and a small label."""

        width = (self.w - 20 - 4 * (len(boxes) - 1)) / len(boxes)
        top = self.get_y()

        for index, (label, value) in enumerate(boxes):
            left = 10 + index * (width + 4)
            self.set_fill_color(*LIGHT)
            self.rect(left, top, width, 20, style="F")
            self.set_xy(left + 3, top + 2)
            self.set_font("Helvetica", "", 8)
            self.set_text_color(*GREY)
            self.cell(width - 6, 5, pdf_text(label))
            self.set_xy(left + 3, top + 8)
            self.set_font("Helvetica", "B", 15)
            self.set_text_color(0, 0, 0)
            self.cell(width - 6, 9, pdf_text(format_number(value)))

        self.set_y(top + 24)

    def bar_chart(self, title, counts, order, colours=None):
        """Simple horizontal bar chart drawn with rectangles."""

        if self.get_y() > self.h - 50:
            self.add_page()

        self.set_font("Helvetica", "B", 10)
        self.cell(0, 7, pdf_text(title), new_x="LMARGIN", new_y="NEXT")

        largest = max([counts.get(name, 0) for name in order] + [1])
        bar_area = self.w - 20 - 55 - 22

        for name in order:
            value = counts.get(name, 0)
            y = self.get_y()

            self.set_font("Helvetica", "", 9)
            self.cell(55, 6, pdf_text(name))

            colour = (colours or {}).get(name, BLUE)
            self.set_fill_color(*LIGHT)
            self.rect(65, y + 1, bar_area, 4, style="F")
            if value:
                self.set_fill_color(*colour)
                self.rect(65, y + 1, bar_area * value / largest, 4, style="F")

            self.set_x(65 + bar_area + 2)
            self.cell(20, 6, format_number(value), align="R",
                new_x="LMARGIN", new_y="NEXT")

        self.ln(2)

    def table(self, headers, widths, rows):
        """Table with a coloured header row that repeats on a new page."""

        def draw_header():
            self.set_font("Helvetica", "B", 8)
            self.set_fill_color(*BLUE)
            self.set_text_color(255, 255, 255)
            for header, width in zip(headers, widths):
                self.cell(width, 7, pdf_text(header), border=0, fill=True)
            self.ln()
            self.set_text_color(0, 0, 0)

        draw_header()
        self.set_font("Helvetica", "", 8)

        for index, row in enumerate(rows):
            if self.get_y() > self.h - 25:
                self.add_page()
                draw_header()
                self.set_font("Helvetica", "", 8)

            self.set_fill_color(*(LIGHT if index % 2 else (255, 255, 255)))
            for value, width in zip(row, widths):
                self.cell(width, 6, pdf_text(format_number(value)), fill=True)
            self.ln()


def build_summary_report(data, filters_text, generated_by):
    """Return the summary report as PDF bytes."""

    pdf = ReportPDF("Incident Summary Report", generated_by)

    pdf.section_title("Report scope")
    pdf.key_value_rows([
        ("Filters", filters_text or "No filters (all incidents)"),
        ("First incident detected", format_local(data["first_detected"]) or "-"),
        ("Last incident detected", format_local(data["last_detected"]) or "-"),
    ])

    pdf.section_title("Key numbers")
    pdf.number_boxes([
        ("Incidents", data["total"]),
        ("Critical", data["by_severity"].get("Critical", 0)),
        ("New (not handled)", data["by_status"].get("New", 0)),
        ("Closed", data["by_status"].get("Closed", 0)),
    ])

    pdf.section_title("Charts")
    pdf.bar_chart("Incidents by severity", data["by_severity"],
                SEVERITY_ORDER, SEVERITY_COLOURS)
    pdf.bar_chart("Incidents by category", data["by_category"],
                CATEGORY_ORDER)
    pdf.bar_chart("Incidents by status", data["by_status"], STATUS_ORDER)

    shown = len(data["incidents"])
    pdf.section_title(
        f"Latest incidents ({shown} of {format_number(data['total'])})"
    )

    if shown:
        pdf.table(
            ["ID", "Category", "Severity", "Status", "Record", "Detected"],
            [16, 52, 22, 26, 22, 52],
            [
                [
                    f"#{incident['id']}",
                    incident["category"],
                    incident["severity"],
                    incident["status"],
                    incident["source_record_id"],
                    format_local(incident["detected_at"]),
                ]
                for incident in data["incidents"]
            ],
        )
    else:
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(0, 6, "No incidents match the selected filters.")

    return bytes(pdf.output())


def build_incident_report(
    incident,
    rules,
    comments,
    generated_by,
    timeline=None,
    response_times=None
):
    """Return the report of one incident as PDF bytes."""

    pdf = ReportPDF(f"Incident Report #{incident['id']}", generated_by)

    pdf.section_title("Incident information")
    pdf.key_value_rows([
        ("Incident ID", f"#{incident['id']}"),
        ("Category", incident["category"]),
        ("Severity", incident["severity"]),
        ("Status", incident["status"]),
        ("Detected at", format_local(incident["detected_at"])),
        ("Source record ID", incident["source_record_id"]),
        ("Description", incident["description"]),
    ])

    pdf.section_title("Connection features")
    pdf.key_value_rows([
        ("Protocol", incident.get("proto")),
        ("Service", incident.get("service")),
        ("Connection state", incident.get("state")),
        ("Source bytes", incident.get("sbytes")),
        ("Destination bytes", incident.get("dbytes")),
        ("Source load (bits/s)", incident.get("sload")),
        ("TCP round-trip time (s)", incident.get("tcprtt")),
    ])

    pdf.section_title(f"Matched detection rules ({len(rules)})")
    if rules:
        pdf.table(
            ["Code", "Rule", "Category", "Severity"],
            [22, 80, 56, 32],
            [
                [rule.get("code"), rule["name"], rule["category"],
                rule["severity"]]
                for rule in rules
            ],
        )
    else:
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(0, 6, "No rules.", new_x="LMARGIN", new_y="NEXT")

    pdf.section_title(f"Investigation comments ({len(comments)})")
    if not comments:
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(0, 6, "No comments yet.", new_x="LMARGIN", new_y="NEXT")

    for comment in comments:
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(
            0, 6,
            pdf_text(f"{comment['username']} ({comment['role']}) - "
                    f"{format_local(comment['created_at'])}"),
            new_x="LMARGIN", new_y="NEXT",
        )
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(0, 5, pdf_text(comment["comment"]),
                    new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)

    if timeline:
        pdf.section_title("Incident history")

        if response_times:
            pdf.key_value_rows([
                (item["label"], item["value"]) for item in response_times
            ])
            pdf.ln(2)

        pdf.table(
            ["Time", "User", "Role", "Action"],
            [36, 30, 36, 88],
            [
                [format_local(event["time"]), event["user"], event["role"],
                 event["text"]]
                for event in timeline
            ],
        )

    return bytes(pdf.output())
