"""Build submission/ with the four required items.

    python make_submission.py
1_AgentWall_final_report.pdf          (compile report/agentwall_final_report.tex first)
2_AgentWall_class_presentation.pptx
3_AgentWall_code_and_data.zip         every git-tracked/unignored file: code, policies, tests, raw results,
                                      report sources; no virtualenv, caches, keys or taint databases
4_AgentWall_one_page_summary.pptx     (python eval/make_poster.py)
"""
import shutil
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "submission"
OUT.mkdir(exist_ok=True)
for old in OUT.iterdir():
    old.unlink()

for src, dst in [("report/agentwall_final_report.pdf", "1_AgentWall_final_report.pdf"),
                 ("report/slides/AgentWall_class_presentation.pptx", "2_AgentWall_class_presentation.pptx"),
                 ("report/poster/AgentWall_poster.pptx", "4_AgentWall_one_page_summary.pptx")]:
    if (ROOT / src).exists():
        shutil.copy(ROOT / src, OUT / dst)
    else:
        print(f"!! missing {src}")
files = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=ROOT,
                       capture_output=True, text=True, check=True).stdout.splitlines()
files = [f for f in files if not f.startswith("submission/") and (ROOT / f).is_file()]
with zipfile.ZipFile(OUT / "3_AgentWall_code_and_data.zip", "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for f in files:
        z.write(ROOT / f, f"agentwall/{f}")
print(f"zipped {len(files)} files")
# Overleaf-ready report source (upload as a new project -> Recompile -> download PDF)
with zipfile.ZipFile(OUT / "report_overleaf_source.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for p in [ROOT / "report/agentwall_final_report.tex", *(ROOT / "report/figs").glob("*.pdf"),
              *(ROOT / "report/tables").glob("*.tex")]:
        z.write(p, p.relative_to(ROOT / "report").as_posix())
for p in sorted(OUT.iterdir()):
    print(f"  {p.name:45s} {p.stat().st_size / 1e6:7.2f} MB")
