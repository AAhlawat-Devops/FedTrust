"""
FedTrust desktop GUI.

A Tkinter-based graphical interface for the FedTrust detection tool. The
GUI is a thin presentation layer over the same analysis engine, rule
registry, and evaluation harness used by the command-line interface;
it introduces no detection logic of its own and calls the identical
code paths as `python -m fedtrust`. Launched with:

    python -m fedtrust gui

The window provides four tabs corresponding to the tool's capabilities:

  * Analyse Configuration - load a single configuration JSON file and
    view the structured findings the engine produces.
  * Rule Library - browse the full catalogue of registered detection
    rules retrieved from the central registry at runtime.
  * Live Editor - edit a configuration in place and re-analyse to see
    how rule activation responds to specific configuration changes.
  * Run Evaluation - execute the evaluation harness against a dataset
    and ground-truth labels, and view the confusion matrix and metrics.

The GUI depends only on tkinter from the Python standard library, so it
adds no external runtime dependencies to the artefact.
"""

import json
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .engine import AnalysisEngine
from .evaluation import run_evaluation
from .models import Configuration, ConfigType
from .registry import registry


# Severity -> display colour, used for the finding list and rule library.
SEVERITY_COLOUR = {
    "Critical": "#c0392b",
    "High": "#e67e22",
    "Medium": "#d4ac0d",
    "Low": "#27ae60",
    "Info": "#7f8c8d",
}


class FedTrustGUI(tk.Tk):
    """Main application window."""

    def __init__(self):
        super().__init__()
        self.title("FedTrust - Multi-Cloud Federation Trust-Gap Analyser")
        self.geometry("1000x680")
        self.minsize(820, 560)

        self.engine = AnalysisEngine()
        self._loaded_config_path: str | None = None

        self._build_header()

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        self._build_analyse_tab()
        self._build_rule_library_tab()
        self._build_live_editor_tab()
        self._build_evaluation_tab()

    # ------------------------------------------------------------------
    # Header
    # ------------------------------------------------------------------
    def _build_header(self):
        header = tk.Frame(self, bg="#1b2838", height=54)
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Label(
            header,
            text="FedTrust",
            bg="#1b2838",
            fg="#ffffff",
            font=("Segoe UI", 16, "bold"),
        ).pack(side="left", padx=14)
        tk.Label(
            header,
            text="Rule-based trust-gap detection for AWS-GCP identity federation",
            bg="#1b2838",
            fg="#9fb3c8",
            font=("Segoe UI", 9),
        ).pack(side="left")
        tk.Label(
            header,
            text=f"{len(registry)} rules loaded",
            bg="#1b2838",
            fg="#66c2a5",
            font=("Segoe UI", 9, "bold"),
        ).pack(side="right", padx=14)

    # ------------------------------------------------------------------
    # Tab 1: Analyse Configuration
    # ------------------------------------------------------------------
    def _build_analyse_tab(self):
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="  Analyse Configuration  ")

        bar = ttk.Frame(tab)
        bar.pack(fill="x", padx=8, pady=8)
        ttk.Button(bar, text="Load configuration...", command=self._load_and_analyse).pack(side="left")
        self.analyse_status = ttk.Label(bar, text="No configuration loaded.")
        self.analyse_status.pack(side="left", padx=10)

        panes = ttk.PanedWindow(tab, orient="horizontal")
        panes.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        left = ttk.LabelFrame(panes, text="Configuration (JSON)")
        self.analyse_input = tk.Text(left, wrap="none", font=("Consolas", 9))
        self.analyse_input.pack(fill="both", expand=True, padx=4, pady=4)
        panes.add(left, weight=1)

        right = ttk.LabelFrame(panes, text="Findings")
        self.analyse_findings = ttk.Treeview(
            right,
            columns=("severity", "dimension", "target"),
            show="tree headings",
            height=16,
        )
        self.analyse_findings.heading("#0", text="Rule / Title")
        self.analyse_findings.heading("severity", text="Severity")
        self.analyse_findings.heading("dimension", text="Dimension")
        self.analyse_findings.heading("target", text="Target path")
        self.analyse_findings.column("#0", width=230)
        self.analyse_findings.column("severity", width=70, anchor="center")
        self.analyse_findings.column("dimension", width=120)
        self.analyse_findings.column("target", width=160)
        self.analyse_findings.pack(fill="both", expand=True, padx=4, pady=4)
        for sev, colour in SEVERITY_COLOUR.items():
            self.analyse_findings.tag_configure(sev, foreground=colour)
        panes.add(right, weight=1)

    def _load_and_analyse(self):
        path = filedialog.askopenfilename(
            title="Select a configuration JSON file",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            text = Path(path).read_text()
            self.analyse_input.delete("1.0", "end")
            self.analyse_input.insert("1.0", text)
            config = Configuration.from_file(path)
        except (OSError, ValueError, json.JSONDecodeError) as e:
            messagebox.showerror("Load error", str(e))
            return

        result = self.engine.analyse(config)
        self._render_findings(self.analyse_findings, result)
        counts = result.severity_counts
        self.analyse_status.config(
            text=(
                f"{config.config_id} ({config.config_type.value}): "
                f"{len(result.findings)} findings  -  "
                f"Critical {counts['Critical']}, High {counts['High']}, "
                f"Medium {counts['Medium']}, Low {counts['Low']}"
            )
        )

    def _render_findings(self, tree: ttk.Treeview, result):
        tree.delete(*tree.get_children())
        for f in sorted(result.findings, key=lambda x: -x.severity.numeric()):
            tree.insert(
                "",
                "end",
                text=f"{f.rule_id}  -  {f.title}",
                values=(f.severity.value, f.dimension.value, f.target_path),
                tags=(f.severity.value,),
            )

    # ------------------------------------------------------------------
    # Tab 2: Rule Library
    # ------------------------------------------------------------------
    def _build_rule_library_tab(self):
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="  Rule Library  ")

        top = ttk.Frame(tab)
        top.pack(fill="x", padx=8, pady=8)
        ttk.Label(
            top,
            text=f"Catalogue of {len(registry)} detection rules retrieved from the registry at runtime.",
        ).pack(side="left")

        tree = ttk.Treeview(
            tab,
            columns=("type", "dimension", "severity"),
            show="tree headings",
        )
        tree.heading("#0", text="Rule ID / Title")
        tree.heading("type", text="Config type")
        tree.heading("dimension", text="Dimension")
        tree.heading("severity", text="Severity")
        tree.column("#0", width=320)
        tree.column("type", width=170)
        tree.column("dimension", width=150)
        tree.column("severity", width=80, anchor="center")
        tree.pack(fill="both", expand=True, padx=8, pady=(0, 4))
        for sev, colour in SEVERITY_COLOUR.items():
            tree.tag_configure(sev, foreground=colour)

        detail = ttk.LabelFrame(tab, text="Rule detail")
        self.rule_detail = tk.Text(detail, height=5, wrap="word", font=("Segoe UI", 9))
        self.rule_detail.pack(fill="both", expand=True, padx=4, pady=4)
        detail.pack(fill="x", padx=8, pady=(0, 8))

        for r in sorted(registry.all_rules(), key=lambda x: x["id"]):
            tree.insert(
                "",
                "end",
                iid=r["id"],
                text=f"{r['id']}  -  {r['title']}",
                values=(r["config_type"].value, r["dimension"].value, r["severity"].value),
                tags=(r["severity"].value,),
            )

        def on_select(_event):
            sel = tree.selection()
            if not sel:
                return
            r = registry.get(sel[0])
            self.rule_detail.delete("1.0", "end")
            self.rule_detail.insert(
                "1.0",
                f"{r['id']} - {r['title']}\n"
                f"Dimension: {r['dimension'].value}   Severity: {r['severity'].value}   "
                f"Applies to: {r['config_type'].value}\n\n"
                f"Provenance: {r['provenance']}",
            )

        tree.bind("<<TreeviewSelect>>", on_select)

    # ------------------------------------------------------------------
    # Tab 3: Live Editor
    # ------------------------------------------------------------------
    def _build_live_editor_tab(self):
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="  Live Editor  ")

        bar = ttk.Frame(tab)
        bar.pack(fill="x", padx=8, pady=8)
        ttk.Button(bar, text="Load...", command=self._editor_load).pack(side="left")
        ttk.Button(bar, text="Re-analyse", command=self._editor_reanalyse).pack(side="left", padx=6)
        self.editor_type = tk.StringVar(value=ConfigType.GCP_WORKLOAD_IDENTITY.value)
        ttk.Label(bar, text="Config type:").pack(side="left", padx=(12, 4))
        ttk.Combobox(
            bar,
            textvariable=self.editor_type,
            values=[c.value for c in ConfigType],
            state="readonly",
            width=24,
        ).pack(side="left")
        self.editor_status = ttk.Label(bar, text="Edit the JSON and click Re-analyse.")
        self.editor_status.pack(side="left", padx=10)

        panes = ttk.PanedWindow(tab, orient="horizontal")
        panes.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        left = ttk.LabelFrame(panes, text="Editable configuration")
        self.editor_input = tk.Text(left, wrap="none", font=("Consolas", 9))
        self.editor_input.pack(fill="both", expand=True, padx=4, pady=4)
        panes.add(left, weight=1)

        right = ttk.LabelFrame(panes, text="Findings")
        self.editor_findings = ttk.Treeview(
            right,
            columns=("severity", "dimension"),
            show="tree headings",
        )
        self.editor_findings.heading("#0", text="Rule / Title")
        self.editor_findings.heading("severity", text="Severity")
        self.editor_findings.heading("dimension", text="Dimension")
        self.editor_findings.column("#0", width=250)
        self.editor_findings.column("severity", width=70, anchor="center")
        self.editor_findings.column("dimension", width=130)
        self.editor_findings.pack(fill="both", expand=True, padx=4, pady=4)
        for sev, colour in SEVERITY_COLOUR.items():
            self.editor_findings.tag_configure(sev, foreground=colour)
        panes.add(right, weight=1)

    def _editor_load(self):
        path = filedialog.askopenfilename(
            title="Select a configuration JSON file",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            raw = json.loads(Path(path).read_text())
        except (OSError, json.JSONDecodeError) as e:
            messagebox.showerror("Load error", str(e))
            return
        if "config_type" in raw:
            self.editor_type.set(raw["config_type"])
        self.editor_input.delete("1.0", "end")
        self.editor_input.insert("1.0", json.dumps(raw, indent=2))
        self._editor_reanalyse()

    def _editor_reanalyse(self):
        text = self.editor_input.get("1.0", "end").strip()
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as e:
            self.editor_status.config(text=f"Invalid JSON: {e}")
            return
        raw.setdefault("config_type", self.editor_type.get())
        try:
            config = Configuration(
                config_id=raw.get("config_id", "live-editor"),
                config_type=ConfigType(raw["config_type"]),
                data={k: v for k, v in raw.items() if k not in ("config_type", "config_id")},
            )
        except ValueError as e:
            self.editor_status.config(text=str(e))
            return

        result = self.engine.analyse(config)
        self.editor_findings.delete(*self.editor_findings.get_children())
        for f in sorted(result.findings, key=lambda x: -x.severity.numeric()):
            self.editor_findings.insert(
                "",
                "end",
                text=f"{f.rule_id}  -  {f.title}",
                values=(f.severity.value, f.dimension.value),
                tags=(f.severity.value,),
            )
        counts = result.severity_counts
        self.editor_status.config(
            text=(
                f"{len(result.findings)} findings  -  "
                f"Critical {counts['Critical']}, High {counts['High']}, "
                f"Medium {counts['Medium']}, Low {counts['Low']}"
            )
        )

    # ------------------------------------------------------------------
    # Tab 4: Run Evaluation
    # ------------------------------------------------------------------
    def _build_evaluation_tab(self):
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="  Run Evaluation  ")

        form = ttk.Frame(tab)
        form.pack(fill="x", padx=8, pady=8)

        ttk.Label(form, text="Dataset directory:").grid(row=0, column=0, sticky="w", pady=3)
        self.eval_dataset = tk.StringVar(value="test_data")
        ttk.Entry(form, textvariable=self.eval_dataset, width=48).grid(row=0, column=1, padx=6)
        ttk.Button(form, text="Browse...", command=lambda: self._pick_dir(self.eval_dataset)).grid(row=0, column=2)

        ttk.Label(form, text="Ground-truth labels:").grid(row=1, column=0, sticky="w", pady=3)
        self.eval_labels = tk.StringVar(value="ground_truth/labels.json")
        ttk.Entry(form, textvariable=self.eval_labels, width=48).grid(row=1, column=1, padx=6)
        ttk.Button(form, text="Browse...", command=lambda: self._pick_file(self.eval_labels)).grid(row=1, column=2)

        ttk.Button(form, text="Run evaluation", command=self._run_evaluation).grid(row=2, column=1, sticky="w", pady=8)

        self.eval_output = tk.Text(tab, height=20, wrap="word", font=("Consolas", 9))
        self.eval_output.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    def _pick_dir(self, var: tk.StringVar):
        d = filedialog.askdirectory(title="Select dataset directory")
        if d:
            var.set(d)

    def _pick_file(self, var: tk.StringVar):
        f = filedialog.askopenfilename(
            title="Select ground-truth labels",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if f:
            var.set(f)

    def _run_evaluation(self):
        dataset = self.eval_dataset.get()
        labels = self.eval_labels.get()
        if not Path(dataset).is_dir():
            messagebox.showerror("Evaluation error", f"Dataset directory not found: {dataset}")
            return
        if not Path(labels).is_file():
            messagebox.showerror("Evaluation error", f"Labels file not found: {labels}")
            return

        # run_evaluation writes a JSON report and returns an exit code; it
        # also produces the same report object the CLI writes to disk. We
        # read that report back to render the metrics in the window.
        import tempfile

        out_path = Path(tempfile.gettempdir()) / "fedtrust_gui_eval.json"
        run_evaluation(dataset, labels, str(out_path))
        report = json.loads(out_path.read_text())

        cfg = report["configuration_level"]["confusion_matrix"]
        cfg_m = report["configuration_level"]["metrics"]
        rule = report["rule_level"]["confusion_matrix"]
        rule_m = report["rule_level"]["metrics"]

        self.eval_output.delete("1.0", "end")
        self.eval_output.insert(
            "1.0",
            f"Dataset size: {report['dataset_size']} configurations\n\n"
            f"=== Configuration-level ===\n"
            f"  TP={cfg['tp']}  FP={cfg['fp']}  TN={cfg['tn']}  FN={cfg['fn']}\n"
            f"  Precision: {cfg_m['precision']}\n"
            f"  Recall:    {cfg_m['recall']}\n"
            f"  F1 score:  {cfg_m['f1']}\n\n"
            f"=== Rule-level ===\n"
            f"  TP={rule['tp']}  FP={rule['fp']}  FN={rule['fn']}\n"
            f"  Precision: {rule_m['precision']}\n"
            f"  Recall:    {rule_m['recall']}\n"
            f"  F1 score:  {rule_m['f1']}\n",
        )


def launch() -> int:
    """Entry point used by `python -m fedtrust gui`."""
    app = FedTrustGUI()
    app.mainloop()
    return 0


if __name__ == "__main__":
    launch()
