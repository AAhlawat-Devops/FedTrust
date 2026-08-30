# FedTrust — Windows Quick Start

This file walks you through getting FedTrust running on your Windows
laptop. Follow the steps in order. The whole process takes about 20
minutes the first time.

## Step 1 — Install Python

1. Go to https://www.python.org/downloads/
2. Download "Python 3.12" (or any 3.10+ version)
3. Run the installer
4. **IMPORTANT**: On the first installer screen, tick the box that says
   "Add Python to PATH" before clicking Install
5. Click "Install Now"
6. When done, click "Close"

## Step 2 — Verify Python is installed

1. Press the Windows key, type "cmd", and open Command Prompt
2. Type `python --version` and press Enter
3. You should see something like `Python 3.12.0`
4. If you see "command not found", you missed the "Add Python to PATH"
   step. Reinstall and tick that box.

## Step 3 — Extract FedTrust

1. Save the FedTrust zip file to your Desktop or Documents folder
2. Right-click the zip file -> Extract All -> Extract
3. You should now have a folder called `fedtrust` containing files like
   `setup.py`, `README.md`, and a `src` folder

## Step 4 — Open Command Prompt in the FedTrust folder

1. Open File Explorer and navigate into the `fedtrust` folder
2. Click in the address bar at the top so it shows the folder path
3. Type `cmd` in that address bar and press Enter
4. A Command Prompt window opens, already set to the fedtrust folder

## Step 5 — Run the tool

Type each of these commands at the Command Prompt and press Enter.

### List all detection rules

```
set PYTHONPATH=src
python -m fedtrust list-rules
```

You should see 19 detection rules listed.

### Analyse a single configuration

```
python -m fedtrust analyse test_data\positive_gcp\gcp-pos-01.json
```

You will see a JSON output with multiple findings.

### Run the full evaluation

```
python -m fedtrust evaluate test_data ground_truth\labels.json -o results\evaluation.json
```

You should see this output:

```
Loaded 12 test configurations

=== Configuration-level metrics ===
  TP=8  FP=0  TN=4  FN=0
  Precision: 1.0
  Recall:    1.0
  F1 score:  1.0
  Accuracy:  1.0

=== Rule-level metrics ===
  TP=28  FP=3  FN=1
  Precision: 0.9032
  Recall:    0.9655
  F1 score:  0.9333
```

These are the numbers that go into your dissertation.

## Step 6 — Check the results file

Open `results\evaluation.json` in any text editor (Notepad, VS Code, etc.).
You will see:
- The confusion matrix
- Per-configuration breakdown of what was detected vs expected
- Detailed metrics

## Step 7 — Launch the desktop GUI

```
python -m fedtrust gui
```

The window opens with four tabs: Analyse Configuration, Run Evaluation,
Rule Library, and Live Editor. Run this from the fedtrust folder so the
bundled test data is found automatically.

## Step 8 — Run the unit tests

```
python -m unittest discover tests
```

You should see `Ran 60 tests` followed by `OK`, indicating all tests
passed.

## Troubleshooting

**"python is not recognised as an internal or external command"**
Python is not on your PATH. Reinstall Python and tick the "Add Python to
PATH" box on the first installer screen.

**"ModuleNotFoundError: No module named 'fedtrust'"**
You forgot to set PYTHONPATH. Run `set PYTHONPATH=src` first.

**"FileNotFoundError"**
You're not in the right folder. Make sure your Command Prompt shows the
fedtrust folder path. If not, type `cd C:\path\to\fedtrust` to change to
the right folder.

## What to capture for the video

For your 10-minute dissertation video, capture screenshots or a screen
recording of:

1. The output of `python -m fedtrust list-rules` (shows the 19 rules)
2. The output of analysing one positive config (e.g., gcp-pos-01)
3. The output of analysing one negative config (e.g., gcp-neg-01) showing zero findings
4. The output of the full evaluation showing precision/recall/F1
5. The contents of `results/evaluation.json` (showing the confusion matrix)
6. The unit test output showing 60 tests passed
7. The GUI Analyse Configuration tab with gcp-pos-02 loaded (3 findings)
8. The GUI Rule Library tab showing the 19-rule catalogue
9. The GUI Live Editor before and after tightening `attribute_condition`,
   showing the Critical CI-02 finding disappear
10. The GUI Run Evaluation dashboard showing 0.903 / 0.966 / 0.933

These captures form the empirical evidence section of your video.
