"""Print the matrix table for a split: python scripts/table.py <split>"""
import glob, json, sys
split = sys.argv[1]
rows = [json.load(open(f)) for f in sorted(glob.glob(f"results/matrix/{split}/*.json"))]
exp = next(m["company_tests"]["passed"] for m in rows if m["detector"] == "none" and m["policy"] == "pseudo")
print(f"{'config':<36}{'R':>6}{'P':>6}{'HN':>6}{'CLR':>7}{'anyL':>7}{'secL':>6}{'py':>7}{'tests':>8}{'cons':>6}")
for m in sorted(rows, key=lambda m: (m["detector"], m["policy"], m["history"], m.get("k_anon") or 0)):
    d, p = m["detection"], m["privacy"]
    print(f"{m['config']:<36}{d['mention_recall']:6.3f}{d['precision_injected_files']:6.3f}{d['hard_negative_fpr']:6.2f}"
          f"{p['critical_leakage_rate']:7.3f}{p['any_leakage_rate']:7.3f}{p['leakage_by_category']['SECRET']:6.2f}"
          f"{m['static']['validity'].get('python', 1):7.4f}{m['company_tests']['passed']:>5}/{exp}{m['consistency']['consistency_rate']:6.2f}")
