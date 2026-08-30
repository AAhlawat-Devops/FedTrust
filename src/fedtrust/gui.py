"""
FedTrust desktop GUI.

A Tkinter-based graphical interface for the FedTrust detection tool. The
GUI is a thin presentation layer over the same analysis engine, rule
registry, and evaluation harness used by the command-line interface; it
introduces no detection logic of its own and calls the identical code
paths as `python -m fedtrust`. Launched with:

    python -m fedtrust gui

The window provides four tabs corresponding to the tool's capabilities:

  * Analyse Configuration - load a single configuration JSON file and
    view the structured findings the engine produces, rendered as
    severity-coded finding cards with remediation target and provenance.
  * Run Evaluation - execute the evaluation harness against a dataset
    and ground-truth labels, and view the headline metrics, the
    configuration-level confusion matrix, and the per-configuration
    outcome table.
  * Rule Library - browse the full catalogue of registered detection
    rules retrieved from the central registry at runtime, with the full
    description and provenance of any selected rule.
  * Live Editor - edit a configuration in place and re-analyse to see
    how rule activation responds to specific configuration changes.

The GUI depends only on tkinter from the Python standard library, so it
adds no external runtime dependencies to the artefact.
"""

import json
import tempfile
import textwrap
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .engine import AnalysisEngine
from .evaluation import run_evaluation
from .models import Configuration, ConfigType
from .registry import registry


__all__ = ["FedTrustGUI", "launch"]


# --------------------------------------------------------------------------
# Visual design tokens
# --------------------------------------------------------------------------

NAVY = "#1F3864"          # header bar and panel title bars
NAVY_DARK = "#16294B"     # tab strip background
ORANGE = "#E36C0A"        # accent rule, metric values
ORANGE_LIGHT = "#ED7D31"  # header subtitle
WHITE = "#FFFFFF"
PAGE_BG = "#FFFFFF"
PANEL_BG = "#FFFFFF"
BORDER = "#BFBFBF"
MUTED = "#595959"
FAINT = "#808080"
CARD_BG = "#FFFFFF"

# Severity -> badge colour. Used by the finding cards and the rule library.
SEVERITY_COLOUR = {
    "Critical": "#C00000",
    "High": "#E36C0A",
    "Medium": "#BF8F00",
    "Low": "#2E75B6",
    "Info": "#7F7F7F",
}

# Outcome -> row tint in the per-configuration evaluation table.
OUTCOME_COLOUR = {
    "TP": "#E2EFDA",
    "TN": "#DDEBF7",
    "FP": "#FCE4D6",
    "FN": "#FADBD8",
}

FONT_H1 = ("Segoe UI", 15, "bold")
FONT_H2 = ("Segoe UI", 10, "bold")
FONT_BODY = ("Segoe UI", 9)
FONT_SMALL = ("Segoe UI", 8)
FONT_MONO = ("Consolas", 9)
FONT_BADGE = ("Segoe UI", 8, "bold")
FONT_METRIC = ("Segoe UI", 26, "bold")


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def _package_root() -> Path:
    """Best-effort locate the project root that holds test_data/."""
    here = Path(__file__).resolve()
    for candidate in [Path.cwd(), *here.parents]:
        if (candidate / "test_data").is_dir() and (candidate / "ground_truth").is_dir():
            return candidate
    return Path.cwd()


def _config_from_text(text: str, fallback_id: str = "inline-config") -> Configuration:
    """Build a Configuration from raw JSON text.

    Mirrors Configuration.from_file so that the Live Editor can analyse
    edited text without first writing it back to disk.
    """
    raw = json.loads(text)

    ct_str = raw.pop("config_type", None)
    if ct_str is None:
        raise ValueError(
            "Configuration must contain a top-level 'config_type' key with "
            f"one of: {[c.value for c in ConfigType]}"
        )
    try:
        config_type = ConfigType(ct_str)
    except ValueError:
        raise ValueError(
            f"Unknown config_type '{ct_str}'. "
            f"Valid values: {[c.value for c in ConfigType]}"
        )

    config_id = raw.pop("config_id", fallback_id)
    return Configuration(
        config_id=config_id,
        config_type=config_type,
        data=raw,
        source_path="",
    )


def _clean_docstring(doc: str | None) -> str:
    """Normalise a rule docstring into display-ready paragraphs.

    Rule functions document their detection logic in indented
    docstrings. Rendering those verbatim in a Tk label preserves the
    source indentation, so paragraphs are dedented and re-flowed here.
    """
    if not doc:
        return "No description recorded."

    paragraphs, current = [], []
    for line in textwrap.dedent(doc).strip().splitlines():
        stripped = line.strip()
        if stripped:
            current.append(stripped)
        elif current:
            paragraphs.append(" ".join(current))
            current = []
    if current:
        paragraphs.append(" ".join(current))

    return "\n\n".join(paragraphs) or "No description recorded."


def _severity_summary(result) -> str:
    """'3 finding(s): 1 Critical, 2 Medium' style summary line."""
    counts = result.severity_counts
    parts = [
        f"{counts[s]} {s}"
        for s in ("Critical", "High", "Medium", "Low", "Info")
        if counts.get(s)
    ]
    n = len(result.findings)
    if not parts:
        return f"{n} finding(s)"
    return f"{n} finding(s): " + ", ".join(parts)


def _panel_header(parent, text: str) -> tk.Frame:
    """A navy title bar of the kind used above each content panel."""
    bar = tk.Frame(parent, bg=NAVY, height=22)
    bar.pack(fill="x")
    bar.pack_propagate(False)
    tk.Label(
        bar, text=text, bg=NAVY, fg=WHITE,
        font=FONT_SMALL, anchor="w", padx=8,
    ).pack(side="left", fill="y")
    return bar


def _badge(parent, text: str, bg: str) -> tk.Label:
    """A small solid-colour badge label."""
    return tk.Label(
        parent, text=text, bg=bg, fg=WHITE,
        font=FONT_BADGE, padx=6, pady=1,
    )


# --------------------------------------------------------------------------
# Findings panel: scrollable list of severity-coded finding cards
# --------------------------------------------------------------------------

class FindingsPanel(tk.Frame):
    """Scrollable container that renders AnalysisResult findings as cards.

    Each card shows the rule ID badge, severity badge, framework
    dimension, title, explanation, remediation target path, and the
    provenance reference recorded against the rule in the registry.
    """

    def __init__(self, parent, header: str = "FINDINGS"):
        super().__init__(parent, bg=PANEL_BG, highlightbackground=BORDER,
                         highlightthickness=1)

        _panel_header(self, header)

        self.summary = tk.Label(
            self, text="No configuration analysed yet.",
            bg=PANEL_BG, fg=MUTED, font=FONT_H2, anchor="w", padx=10, pady=6,
        )
        self.summary.pack(fill="x")

        wrap = tk.Frame(self, bg=PANEL_BG)
        wrap.pack(fill="both", expand=True)

        self.canvas = tk.Canvas(wrap, bg=PANEL_BG, highlightthickness=0)
        scroll = ttk.Scrollbar(wrap, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=scroll.set)

        scroll.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

        self.inner = tk.Frame(self.canvas, bg=PANEL_BG)
        self._window = self.canvas.create_window(
            (0, 0), window=self.inner, anchor="nw",
        )

        self.inner.bind(
            "<Configure>",
            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")),
        )
        self.canvas.bind("<Configure>", self._on_canvas_resize)
        self.canvas.bind("<Enter>", self._bind_wheel)
        self.canvas.bind("<Leave>", self._unbind_wheel)

        self._wraplength = 420

    # -- scrolling ---------------------------------------------------------

    def _on_canvas_resize(self, event):
        self.canvas.itemconfigure(self._window, width=event.width)
        self._wraplength = max(240, event.width - 60)
        for lbl in self.inner.winfo_children():
            for child in lbl.winfo_children():
                if isinstance(child, tk.Label) and child.cget("justify") == "left":
                    if child.cget("wraplength"):
                        child.configure(wraplength=self._wraplength)

    def _bind_wheel(self, _event):
        self.canvas.bind_all("<MouseWheel>", self._on_wheel)
        self.canvas.bind_all("<Button-4>", self._on_wheel)
        self.canvas.bind_all("<Button-5>", self._on_wheel)

    def _unbind_wheel(self, _event):
        self.canvas.unbind_all("<MouseWheel>")
        self.canvas.unbind_all("<Button-4>")
        self.canvas.unbind_all("<Button-5>")

    def _on_wheel(self, event):
        if getattr(event, "num", None) == 4:
            delta = -1
        elif getattr(event, "num", None) == 5:
            delta = 1
        else:
            delta = -1 if event.delta > 0 else 1
        self.canvas.yview_scroll(delta, "units")

    # -- rendering ---------------------------------------------------------

    def clear(self, message: str = "No configuration analysed yet."):
        for child in self.inner.winfo_children():
            child.destroy()
        self.summary.configure(text=message)

    def render(self, result):
        """Render every finding in an AnalysisResult as a card."""
        for child in self.inner.winfo_children():
            child.destroy()

        self.summary.configure(text=_severity_summary(result))

        if not result.findings:
            tk.Label(
                self.inner,
                text=(
                    "No findings. Every applicable detection rule remained "
                    "silent against this configuration."
                ),
                bg=PANEL_BG, fg=MUTED, font=FONT_BODY,
                wraplength=self._wraplength, justify="left",
                anchor="w", padx=10, pady=10,
            ).pack(fill="x")
            return

        order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
        findings = sorted(
            result.findings,
            key=lambda f: (order.get(f.severity.value, 9), f.rule_id),
        )

        for finding in findings:
            self._render_card(finding)

    def _render_card(self, finding):
        sev = finding.severity.value
        colour = SEVERITY_COLOUR.get(sev, FAINT)

        card = tk.Frame(
            self.inner, bg=CARD_BG,
            highlightbackground=BORDER, highlightthickness=1,
        )
        card.pack(fill="x", padx=8, pady=5)

        # Coloured spine on the left edge, tinted by severity.
        tk.Frame(card, bg=colour, width=4).pack(side="left", fill="y")

        body = tk.Frame(card, bg=CARD_BG)
        body.pack(side="left", fill="both", expand=True, padx=8, pady=7)

        badges = tk.Frame(body, bg=CARD_BG)
        badges.pack(fill="x")
        _badge(badges, finding.rule_id, NAVY).pack(side="left")
        _badge(badges, sev, colour).pack(side="left", padx=(5, 0))
        tk.Label(
            badges, text=finding.dimension.value,
            bg=CARD_BG, fg=MUTED, font=FONT_SMALL,
        ).pack(side="left", padx=(8, 0))

        tk.Label(
            body, text=finding.title, bg=CARD_BG, fg="#000000",
            font=FONT_H2, anchor="w", justify="left",
            wraplength=self._wraplength,
        ).pack(fill="x", pady=(6, 3))

        tk.Label(
            body, text=finding.explanation, bg=CARD_BG, fg="#1A1A1A",
            font=FONT_BODY, anchor="w", justify="left",
            wraplength=self._wraplength,
        ).pack(fill="x")

        if finding.target_path:
            tk.Label(
                body, text=f"Target: {finding.target_path}",
                bg=CARD_BG, fg=MUTED, font=FONT_MONO,
                anchor="w", justify="left", wraplength=self._wraplength,
            ).pack(fill="x", pady=(6, 0))

        if finding.provenance:
            tk.Label(
                body, text=f"Source: {finding.provenance}",
                bg=CARD_BG, fg=FAINT, font=("Segoe UI", 8, "italic"),
                anchor="w", justify="left", wraplength=self._wraplength,
            ).pack(fill="x", pady=(2, 0))


# --------------------------------------------------------------------------
# Main window
# --------------------------------------------------------------------------

class FedTrustGUI(tk.Tk):
    """The FedTrust desktop application window."""

    def __init__(self):
        super().__init__()

        self.title("FedTrust - Trust-Gap Detection for AWS-GCP Federation")
        self.geometry("1180x740")
        self.minsize(980, 620)
        self.configure(bg=PAGE_BG)

        self.engine = AnalysisEngine()
        self.root_dir = _package_root()
        self.last_report = None

        self._configure_style()
        self._build_header()

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        # Tab order follows the dissertation figures.
        self._build_analyse_tab()
        self._build_evaluation_tab()
        self._build_rule_library_tab()
        self._build_live_editor_tab()

    # -- chrome ------------------------------------------------------------

    def _configure_style(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("TNotebook", background=PAGE_BG, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            font=FONT_H2, padding=(14, 7),
            background="#D9D9D9", foreground="#1A1A1A",
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", NAVY)],
            foreground=[("selected", WHITE)],
        )
        style.configure(
            "Treeview.Heading", font=FONT_SMALL,
            background=NAVY, foreground=WHITE,
        )
        style.configure("Treeview", font=FONT_SMALL, rowheight=20)

    def _build_header(self):
        header = tk.Frame(self, bg=NAVY, height=46)
        header.pack(fill="x")
        header.pack_propagate(False)

        tk.Frame(header, bg=ORANGE, width=5).pack(side="left", fill="y")

        tk.Label(
            header, text="FedTrust", bg=NAVY, fg=WHITE,
            font=("Segoe UI", 17, "bold"), padx=12,
        ).pack(side="left")

        tk.Label(
            header,
            text="Trust-gap detection for AWS-GCP federated identity configurations",
            bg=NAVY, fg=ORANGE_LIGHT, font=("Segoe UI", 10),
        ).pack(side="left")

        tk.Label(
            header, text="v1.0.0", bg=NAVY, fg="#8FA6C6",
            font=FONT_SMALL, padx=12,
        ).pack(side="right")

    def _tab_heading(self, parent, title: str, subtitle: str) -> tk.Frame:
        """Page title, explanatory line, and a right-hand button strip."""
        block = tk.Frame(parent, bg=PAGE_BG)
        block.pack(fill="x", padx=12, pady=(10, 4))

        buttons = tk.Frame(block, bg=PAGE_BG)
        buttons.pack(side="right", anchor="ne")

        tk.Label(
            block, text=title, bg=PAGE_BG, fg=NAVY,
            font=FONT_H1, anchor="w",
        ).pack(anchor="w")

        sub = tk.Label(
            block, text=subtitle, bg=PAGE_BG, fg=MUTED,
            font=FONT_BODY, anchor="w", justify="left",
        )
        sub.pack(anchor="w", fill="x", pady=(2, 0))

        # Re-flow the explanatory line whenever the window is resized so it
        # is never clipped by the right-hand button strip.
        def _rewrap(event, label=sub, strip=buttons):
            width = max(320, event.width - strip.winfo_width() - 24)
            label.configure(wraplength=width)

        block.bind("<Configure>", _rewrap)

        return buttons

    # ------------------------------------------------------------------
    # Tab 1: Analyse Configuration
    # ------------------------------------------------------------------

    def _build_analyse_tab(self):
        tab = tk.Frame(self.notebook, bg=PAGE_BG)
        self.notebook.add(tab, text="Analyse Configuration")

        buttons = self._tab_heading(
            tab,
            "Single Configuration Analysis",
            "Load an AWS IAM trust policy or GCP Workload Identity provider "
            "configuration, then click Analyse to run all "
            f"{len(registry)} detection rules.",
        )

        ttk.Button(
            buttons, text="Open Configuration File...",
            command=self._analyse_open_file,
        ).pack(side="right", padx=(6, 0))
        ttk.Button(
            buttons, text="Analyse", command=self._analyse_run,
        ).pack(side="right")

        panes = tk.PanedWindow(
            tab, orient="horizontal", bg=PAGE_BG,
            sashwidth=6, borderwidth=0,
        )
        panes.pack(fill="both", expand=True, padx=12, pady=(8, 12))

        left = tk.Frame(panes, bg=PANEL_BG, highlightbackground=BORDER,
                        highlightthickness=1)
        _panel_header(left, "LOADED CONFIGURATION")

        self.analyse_filename = tk.Label(
            left, text="No file loaded.", bg=PANEL_BG, fg=FAINT,
            font=FONT_MONO, anchor="w", padx=10, pady=5,
        )
        self.analyse_filename.pack(fill="x")

        self.analyse_text = tk.Text(
            left, font=FONT_MONO, wrap="none", bg=PANEL_BG,
            relief="flat", padx=8, pady=4,
        )
        self.analyse_text.pack(fill="both", expand=True)
        panes.add(left, minsize=340, width=560)

        self.analyse_findings = FindingsPanel(panes, header="FINDINGS")
        panes.add(self.analyse_findings, minsize=340)

        self.analyse_config_path = None

    def _analyse_open_file(self):
        path = filedialog.askopenfilename(
            title="Select a configuration JSON file",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            initialdir=str(self.root_dir / "test_data"),
        )
        if not path:
            return

        try:
            text = Path(path).read_text()
        except OSError as e:
            messagebox.showerror("FedTrust", f"Could not read file:\n{e}")
            return

        self.analyse_config_path = path
        self.analyse_filename.configure(text=Path(path).name, fg=MUTED)
        self.analyse_text.delete("1.0", "end")
        self.analyse_text.insert("1.0", text)
        self.analyse_findings.clear("Click Analyse to run the detection rules.")

        self._analyse_run()

    def _analyse_run(self):
        text = self.analyse_text.get("1.0", "end").strip()
        if not text:
            messagebox.showinfo(
                "FedTrust",
                "Open a configuration file first, then click Analyse.",
            )
            return

        fallback = (
            Path(self.analyse_config_path).stem
            if self.analyse_config_path else "inline-config"
        )
        try:
            config = _config_from_text(text, fallback)
        except (json.JSONDecodeError, ValueError) as e:
            messagebox.showerror("FedTrust", f"Could not parse configuration:\n{e}")
            return

        result = self.engine.analyse(config)
        self.analyse_findings.render(result)

    # ------------------------------------------------------------------
    # Tab 2: Run Evaluation
    # ------------------------------------------------------------------

    def _build_evaluation_tab(self):
        tab = tk.Frame(self.notebook, bg=PAGE_BG)
        self.notebook.add(tab, text="Run Evaluation")

        buttons = self._tab_heading(
            tab,
            "Empirical Evaluation",
            "Run the FedTrust analysis engine against the bundled "
            "12-configuration test dataset and compute the empirical metrics "
            "that test the central hypothesis (H1).",
        )

        ttk.Button(
            buttons, text="Run Full Evaluation",
            command=self._evaluation_run,
        ).pack(side="right", padx=(6, 0))
        ttk.Button(
            buttons, text="Export Report...",
            command=self._evaluation_export,
        ).pack(side="right")

        # --- headline metric cards ---
        metrics_row = tk.Frame(tab, bg=PAGE_BG)
        metrics_row.pack(fill="x", padx=12, pady=(8, 6))

        self.metric_values = {}
        for i, (key, label, note) in enumerate([
            ("precision", "Precision", "target 0.80"),
            ("recall", "Recall", "target 0.80"),
            ("f1", "F1 Score", "rule-level evaluation"),
        ]):
            card = tk.Frame(
                metrics_row, bg=PANEL_BG,
                highlightbackground=BORDER, highlightthickness=1,
            )
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 8, 0))
            metrics_row.columnconfigure(i, weight=1)

            _panel_header(card, label.upper())

            value = tk.Label(
                card, text="--", bg=PANEL_BG, fg=ORANGE, font=FONT_METRIC,
            )
            value.pack(pady=(10, 0))

            note_lbl = tk.Label(
                card, text=note, bg=PANEL_BG, fg=FAINT, font=FONT_SMALL,
            )
            note_lbl.pack(pady=(0, 10))

            self.metric_values[key] = (value, note_lbl)

        # --- confusion matrix + per-configuration table ---
        lower = tk.Frame(tab, bg=PAGE_BG)
        lower.pack(fill="both", expand=True, padx=12, pady=(4, 12))

        cm_panel = tk.Frame(lower, bg=PANEL_BG, highlightbackground=BORDER,
                            highlightthickness=1)
        cm_panel.pack(side="left", fill="y", padx=(0, 8))
        _panel_header(cm_panel, "CONFUSION MATRIX (CONFIGURATION LEVEL)")

        grid = tk.Frame(cm_panel, bg=PANEL_BG, padx=14, pady=14)
        grid.pack()

        headers = ["", "Predicted +", "Predicted -"]
        for c, text in enumerate(headers):
            tk.Label(
                grid, text=text, bg=NAVY if c else PANEL_BG,
                fg=WHITE if c else PANEL_BG, font=FONT_H2,
                width=12, pady=6,
            ).grid(row=0, column=c, padx=1, pady=1, sticky="nsew")

        self.cm_cells = {}
        for r, row_label in enumerate(["Actual +", "Actual -"], start=1):
            tk.Label(
                grid, text=row_label, bg=NAVY, fg=WHITE,
                font=FONT_H2, width=12, pady=10,
            ).grid(row=r, column=0, padx=1, pady=1, sticky="nsew")

            for c in (1, 2):
                cell = tk.Label(
                    grid, text="-", bg="#F2F2F2", fg="#000000",
                    font=("Segoe UI", 15, "bold"), width=12, pady=10,
                )
                cell.grid(row=r, column=c, padx=1, pady=1, sticky="nsew")
                key = {(1, 1): "tp", (1, 2): "fn", (2, 1): "fp", (2, 2): "tn"}[(r, c)]
                self.cm_cells[key] = cell

        self.cm_caption = tk.Label(
            cm_panel, text="Not yet evaluated.", bg=PANEL_BG, fg=FAINT,
            font=FONT_SMALL, padx=14, justify="left",
        )
        self.cm_caption.pack(anchor="w", pady=(0, 10))

        table_panel = tk.Frame(lower, bg=PANEL_BG, highlightbackground=BORDER,
                               highlightthickness=1)
        table_panel.pack(side="left", fill="both", expand=True)
        _panel_header(table_panel, "PER-CONFIGURATION RESULTS")

        columns = ("config", "type", "outcome", "expected", "predicted")
        self.eval_table = ttk.Treeview(
            table_panel, columns=columns, show="headings", height=14,
        )
        for col, heading, width in [
            ("config", "Config ID", 90),
            ("type", "Type", 140),
            ("outcome", "Outcome", 60),
            ("expected", "Expected rules", 200),
            ("predicted", "Predicted rules", 200),
        ]:
            self.eval_table.heading(col, text=heading)
            self.eval_table.column(col, width=width, anchor="w")

        vsb = ttk.Scrollbar(
            table_panel, orient="vertical", command=self.eval_table.yview,
        )
        self.eval_table.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        self.eval_table.pack(fill="both", expand=True, padx=1, pady=1)

        for outcome, colour in OUTCOME_COLOUR.items():
            self.eval_table.tag_configure(outcome, background=colour)

    def _evaluation_run(self):
        dataset = self.root_dir / "test_data"
        labels = self.root_dir / "ground_truth" / "labels.json"

        if not dataset.is_dir():
            chosen = filedialog.askdirectory(title="Select the test_data directory")
            if not chosen:
                return
            dataset = Path(chosen)

        if not labels.is_file():
            chosen = filedialog.askopenfilename(
                title="Select ground-truth labels JSON",
                filetypes=[("JSON files", "*.json")],
            )
            if not chosen:
                return
            labels = Path(chosen)

        # Delegate to the same harness the CLI uses, then read its report
        # back so the GUI can never diverge from the command-line numbers.
        tmp = Path(tempfile.gettempdir()) / "fedtrust_gui_evaluation.json"
        try:
            code = run_evaluation(str(dataset), str(labels), str(tmp))
        except Exception as e:
            messagebox.showerror("FedTrust", f"Evaluation failed:\n{e}")
            return

        if code != 0 or not tmp.is_file():
            messagebox.showerror("FedTrust", "Evaluation did not produce a report.")
            return

        report = json.loads(tmp.read_text())
        self.last_report = report
        self._render_evaluation(report)

    def _render_evaluation(self, report):
        rule_metrics = report["rule_level"]["metrics"]
        for key in ("precision", "recall", "f1"):
            value_lbl, _ = self.metric_values[key]
            value_lbl.configure(text=f"{rule_metrics[key]:.3f}")

        for key in ("precision", "recall"):
            _, note_lbl = self.metric_values[key]
            met = "met" if rule_metrics[key] >= 0.80 else "not met"
            note_lbl.configure(text=f"target 0.80 - {met}")

        cm = report["configuration_level"]["confusion_matrix"]
        for key in ("tp", "fp", "tn", "fn"):
            self.cm_cells[key].configure(text=str(cm[key]))

        cfg_metrics = report["configuration_level"]["metrics"]
        self.cm_caption.configure(
            text=(
                f"Dataset: {report['dataset_size']} configurations\n"
                f"Configuration-level accuracy: {cfg_metrics['accuracy']}\n"
                f"Rule-level  TP={report['rule_level']['confusion_matrix']['tp']}  "
                f"FP={report['rule_level']['confusion_matrix']['fp']}  "
                f"FN={report['rule_level']['confusion_matrix']['fn']}"
            ),
            fg=MUTED,
        )

        for item in self.eval_table.get_children():
            self.eval_table.delete(item)

        for row in report["per_configuration"]:
            self.eval_table.insert(
                "", "end",
                values=(
                    row["config_id"],
                    row["config_type"],
                    row["outcome"],
                    ", ".join(row["expected_rule_ids"]) or "-",
                    ", ".join(row["predicted_rule_ids"]) or "-",
                ),
                tags=(row["outcome"],),
            )

    def _evaluation_export(self):
        if self.last_report is None:
            messagebox.showinfo(
                "FedTrust", "Run the evaluation first, then export the report."
            )
            return

        path = filedialog.asksaveasfilename(
            title="Export evaluation report",
            defaultextension=".json",
            initialfile="evaluation.json",
            filetypes=[("JSON files", "*.json")],
        )
        if not path:
            return

        Path(path).write_text(json.dumps(self.last_report, indent=2))
        messagebox.showinfo("FedTrust", f"Report written to:\n{path}")

    # ------------------------------------------------------------------
    # Tab 3: Rule Library
    # ------------------------------------------------------------------

    def _build_rule_library_tab(self):
        tab = tk.Frame(self.notebook, bg=PAGE_BG)
        self.notebook.add(tab, text="Rule Library")

        self._tab_heading(
            tab,
            f"{len(registry)} Detection Rules",
            "All registered rules across the five framework dimensions. "
            "Click any row to see its full description and provenance.",
        )

        body = tk.Frame(tab, bg=PAGE_BG)
        body.pack(fill="both", expand=True, padx=12, pady=(8, 12))

        table_panel = tk.Frame(body, bg=PANEL_BG, highlightbackground=BORDER,
                               highlightthickness=1)
        table_panel.pack(side="left", fill="both", expand=True, padx=(0, 8))

        columns = ("id", "config_type", "dimension", "severity", "title")
        self.rules_table = ttk.Treeview(
            table_panel, columns=columns, show="headings",
        )
        for col, heading, width in [
            ("id", "ID", 55),
            ("config_type", "Config Type", 150),
            ("dimension", "Dimension", 130),
            ("severity", "Severity", 65),
            ("title", "Title", 300),
        ]:
            self.rules_table.heading(col, text=heading)
            self.rules_table.column(col, width=width, anchor="w")

        vsb = ttk.Scrollbar(
            table_panel, orient="vertical", command=self.rules_table.yview,
        )
        self.rules_table.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        self.rules_table.pack(fill="both", expand=True, padx=1, pady=1)

        for rule in sorted(registry.all_rules(), key=lambda r: r["id"]):
            self.rules_table.insert(
                "", "end", iid=rule["id"],
                values=(
                    rule["id"],
                    rule["config_type"].value,
                    rule["dimension"].value,
                    rule["severity"].value,
                    rule["title"],
                ),
            )

        detail = tk.Frame(body, bg=PANEL_BG, highlightbackground=BORDER,
                          highlightthickness=1, width=330)
        detail.pack(side="left", fill="both")
        detail.pack_propagate(False)
        _panel_header(detail, "RULE DETAIL")

        self.rule_detail = tk.Frame(detail, bg=PANEL_BG)
        self.rule_detail.pack(fill="both", expand=True, padx=10, pady=8)

        tk.Label(
            self.rule_detail,
            text="Select a rule to see its description and provenance.",
            bg=PANEL_BG, fg=FAINT, font=FONT_BODY,
            wraplength=290, justify="left", anchor="w",
        ).pack(anchor="w")

        self.rules_table.bind("<<TreeviewSelect>>", self._rule_selected)

    def _rule_selected(self, _event):
        selection = self.rules_table.selection()
        if not selection:
            return

        rule = registry.get(selection[0])
        for child in self.rule_detail.winfo_children():
            child.destroy()

        wrap = 290
        tk.Label(
            self.rule_detail, text=rule["id"], bg=PANEL_BG, fg=NAVY,
            font=("Segoe UI", 11, "bold"), anchor="w",
        ).pack(anchor="w")

        tk.Label(
            self.rule_detail, text=rule["title"], bg=PANEL_BG, fg="#000000",
            font=FONT_H2, wraplength=wrap, justify="left", anchor="w",
        ).pack(anchor="w", pady=(2, 8))

        sev = rule["severity"].value
        row = tk.Frame(self.rule_detail, bg=PANEL_BG)
        row.pack(anchor="w", pady=(0, 2))
        tk.Label(
            row, text="Severity: ", bg=PANEL_BG, fg=MUTED, font=FONT_SMALL,
        ).pack(side="left")
        tk.Label(
            row, text=sev, bg=PANEL_BG,
            fg=SEVERITY_COLOUR.get(sev, FAINT), font=FONT_BADGE,
        ).pack(side="left")

        for label, value in [
            ("Dimension: ", rule["dimension"].value),
            ("Applies to: ", rule["config_type"].value),
        ]:
            tk.Label(
                self.rule_detail, text=f"{label}{value}",
                bg=PANEL_BG, fg=MUTED, font=FONT_SMALL,
                anchor="w", justify="left", wraplength=wrap,
            ).pack(anchor="w")

        doc = _clean_docstring(rule["fn"].__doc__)

        tk.Label(
            self.rule_detail, text="Description", bg=PANEL_BG, fg=NAVY,
            font=FONT_H2, anchor="w",
        ).pack(anchor="w", pady=(10, 2))
        tk.Label(
            self.rule_detail, text=doc, bg=PANEL_BG, fg="#1A1A1A",
            font=FONT_BODY, wraplength=wrap, justify="left", anchor="w",
        ).pack(anchor="w")

        tk.Label(
            self.rule_detail, text="Provenance", bg=PANEL_BG, fg=NAVY,
            font=FONT_H2, anchor="w",
        ).pack(anchor="w", pady=(10, 2))
        tk.Label(
            self.rule_detail, text=rule["provenance"] or "-",
            bg=PANEL_BG, fg=MUTED, font=FONT_BODY,
            wraplength=wrap, justify="left", anchor="w",
        ).pack(anchor="w")

    # ------------------------------------------------------------------
    # Tab 4: Live Editor
    # ------------------------------------------------------------------

    def _build_live_editor_tab(self):
        tab = tk.Frame(self.notebook, bg=PAGE_BG)
        self.notebook.add(tab, text="Live Editor")

        buttons = self._tab_heading(
            tab,
            "Live Configuration Editor",
            "Edit a configuration JSON in place, then click Re-Analyse to see "
            "how the findings change. Useful for demonstrating how specific "
            "configuration changes activate or deactivate detection rules.",
        )

        ttk.Button(
            buttons, text="Re-Analyse", command=self._editor_run,
        ).pack(side="right")

        samples = tk.Frame(tab, bg=PAGE_BG)
        samples.pack(fill="x", padx=12, pady=(6, 0))

        ttk.Button(
            samples, text="Load Sample (gcp-pos-02)",
            command=lambda: self._editor_load_sample(
                "test_data/positive_gcp/gcp-pos-02.json"
            ),
        ).pack(side="left")
        ttk.Button(
            samples, text="Load Sample (aws-pos-01)",
            command=lambda: self._editor_load_sample(
                "test_data/positive_aws/aws-pos-01.json"
            ),
        ).pack(side="left", padx=(6, 0))
        ttk.Button(
            samples, text="Open File...", command=self._editor_open_file,
        ).pack(side="left", padx=(6, 0))

        panes = tk.PanedWindow(
            tab, orient="horizontal", bg=PAGE_BG,
            sashwidth=6, borderwidth=0,
        )
        panes.pack(fill="both", expand=True, padx=12, pady=(8, 12))

        left = tk.Frame(panes, bg=PANEL_BG, highlightbackground=BORDER,
                        highlightthickness=1)
        _panel_header(left, "EDIT CONFIGURATION")

        self.editor_text = tk.Text(
            left, font=FONT_MONO, wrap="none", bg=PANEL_BG,
            relief="flat", padx=8, pady=6, undo=True,
        )
        self.editor_text.pack(fill="both", expand=True)
        panes.add(left, minsize=340, width=560)

        self.editor_findings = FindingsPanel(
            panes, header="FINDINGS AFTER RE-ANALYSE",
        )
        panes.add(self.editor_findings, minsize=340)

    def _editor_load_sample(self, relative: str):
        path = self.root_dir / relative
        if not path.is_file():
            messagebox.showerror(
                "FedTrust",
                f"Sample not found:\n{path}\n\n"
                "Launch FedTrust from the project root so the bundled "
                "test data can be located.",
            )
            return

        self.editor_text.delete("1.0", "end")
        self.editor_text.insert("1.0", path.read_text())
        self._editor_run()

    def _editor_open_file(self):
        path = filedialog.askopenfilename(
            title="Select a configuration JSON file",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            initialdir=str(self.root_dir / "test_data"),
        )
        if not path:
            return

        self.editor_text.delete("1.0", "end")
        self.editor_text.insert("1.0", Path(path).read_text())
        self._editor_run()

    def _editor_run(self):
        text = self.editor_text.get("1.0", "end").strip()
        if not text:
            messagebox.showinfo(
                "FedTrust", "Load a sample configuration first, then edit it."
            )
            return

        try:
            config = _config_from_text(text, "edited-config")
        except (json.JSONDecodeError, ValueError) as e:
            self.editor_findings.clear(f"Configuration is not valid: {e}")
            return

        result = self.engine.analyse(config)
        self.editor_findings.render(result)


def launch() -> int:
    """Entry point used by `python -m fedtrust gui`."""
    app = FedTrustGUI()
    app.mainloop()
    return 0


if __name__ == "__main__":
    launch()
