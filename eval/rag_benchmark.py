"""
eval/rag_benchmark.py

Do luong chat luong truy xuat RAG (Information Retrieval Metrics):
1. Dataset: 33 evaluated cases.
2. Ground truth mappings:
   - Target Wazuh Rule document (e.g. rule-5503, rule-5710, ...)
   - Target MITRE Technique documents (e.g. mitre-T1110, mitre-T1110.001, mitre-T1562.001, ...)
3. Chi so IR:
   - Hit Rate@k (k = 1, 2, 3, 5, 10)
   - Recall@k (k = 1, 2, 3, 5, 10)
   - Mean Reciprocal Rank (MRR)
   - Ty le doan vuot nguong khoang cach (Pass Rate vs Threshold)
4. Ablation Study:
   - So sanh kho production (ai_module/rag_data) vs kho benchmark (ai_module/rag_data_full);
     nhan bang in theo so tai lieu thuc te trong moi kho
   - Ablation theo k: k in [1, 2, 3, 5, 10]
   - Ablation theo nguong khoang cach (Distance Threshold)
"""

import argparse
import glob
import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

sys.stdout.reconfigure(encoding="utf-8")
EVAL_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(EVAL_DIR)
sys.path.insert(0, os.path.join(ROOT_DIR, "ai_module"))

from rag import COLLECTION_DISTANCE_SPACE, DEFAULT_RELEVANCE_THRESHOLD, RuleRAG


def load_eval_cases_and_ground_truth():
    cases_dir = os.path.join(EVAL_DIR, "cases")
    expected_dir = os.path.join(EVAL_DIR, "expected")

    cases = []
    for c_path in sorted(glob.glob(os.path.join(cases_dir, "*.json"))):
        cid = os.path.basename(c_path).replace(".json", "")
        e_path = os.path.join(expected_dir, os.path.basename(c_path))

        with open(c_path, encoding="utf-8") as f:
            c_data = json.load(f)
        with open(e_path, encoding="utf-8") as f:
            e_data = json.load(f)

        rid = str(c_data.get("rule", {}).get("id", ""))
        rdesc = str(c_data.get("rule", {}).get("description", ""))
        mitre_ids = e_data.get("mitre_ids", [])

        target_docs = set()
        if rid:
            target_docs.add(f"rule-{rid}")
        for mid in mitre_ids:
            target_docs.add(f"mitre-{mid}")

        cases.append({
            "case_id": cid,
            "rule_id": rid,
            "rule_desc": rdesc,
            "query_text": f"Rule {rid}: {rdesc}",
            "mitre_ids": mitre_ids,
            "target_docs": target_docs
        })
    return cases


def evaluate_retrieval(rag_instance, cases, k_list=[1, 2, 3, 5, 10],
                       dist_thresholds=[0.05, 0.10, 0.15, 0.20, 0.25, 0.28, 0.30, 0.35, 0.40, 0.50, 0.70, 1.0]):
    all_query_results = []

    for case in cases:
        query_text = case["query_text"]
        max_k = max(k_list)
        results = rag_instance.semantic_query(query_text, min(max_k, rag_instance.collection.count()))

        retrieved_ids = [document_id.split(":", 1)[0] for document_id in results["ids"][0]]
        distances = results["distances"][0]
        documents = results["documents"][0]

        all_query_results.append({
            "case": case,
            "retrieved_ids": retrieved_ids,
            "distances": distances,
            "documents": documents
        })

    k_metrics = {}
    for k in k_list:
        hit_count = 0
        total_recall = 0.0
        reciprocal_ranks = []
        valid_cases_count = 0

        for item in all_query_results:
            case = item["case"]
            targets = case["target_docs"]
            if not targets:
                continue
            valid_cases_count += 1

            top_k_ids = item["retrieved_ids"][:k]
            hits = targets.intersection(top_k_ids)

            if hits:
                hit_count += 1

            recall = len(hits) / len(targets) if targets else 1.0
            total_recall += recall

            rr = 0.0
            for rank, doc_id in enumerate(top_k_ids, start=1):
                if doc_id in targets:
                    rr = 1.0 / rank
                    break
            reciprocal_ranks.append(rr)

        hit_rate = (hit_count / valid_cases_count) if valid_cases_count > 0 else 0.0
        mean_recall = (total_recall / valid_cases_count) if valid_cases_count > 0 else 0.0
        mrr = (sum(reciprocal_ranks) / len(reciprocal_ranks)) if reciprocal_ranks else 0.0

        k_metrics[k] = {
            "hit_rate": hit_rate,
            "recall": mean_recall,
            "mrr": mrr
        }

    thresh_metrics = {}
    for thresh in dist_thresholds:
        total_chunks = 0
        passed_chunks = 0
        query_has_passed = 0

        for item in all_query_results:
            dists = item["distances"][:3]
            total_chunks += len(dists)
            passed = [d for d in dists if d <= thresh]
            passed_chunks += len(passed)
            if passed:
                query_has_passed += 1

        thresh_metrics[thresh] = {
            "chunk_pass_rate": passed_chunks / total_chunks if total_chunks > 0 else 0.0,
            "query_pass_rate": query_has_passed / len(all_query_results) if all_query_results else 0.0
        }

    return k_metrics, thresh_metrics, all_query_results


def main():
    parser = argparse.ArgumentParser(description="Historical semantic retrieval benchmark")
    parser.add_argument("--output", required=True, help="New JSON path; existing results are never overwritten")
    parser.add_argument("--reuse-persisted-rag", action="store_true",
                        help="Mo kho ChromaDB da dung san trong ai_module/rag_data thay vi dung lai trong RAM")
    args = parser.parse_args()
    if os.path.exists(args.output):
        raise FileExistsError("Output exists; choose a new output path")
    cases = load_eval_cases_and_ground_truth()
    print("=" * 85)
    print("BAO CAO THUC NGHIEM DO LUONG CHAT LUONG TRUY XUAT RAG (IR METRICS & ABLATION)")
    print("=" * 85)
    print(f"So luong canh bao danh gia: {len(cases)}")

    print("\nKhoi tao va danh chi muc 2 kho tri thuc RAG...")
    k_list = [1, 2, 3, 5, 10]
    # DEFAULT_RELEVANCE_THRESHOLD dang dung trong production (rag.py, cosine distance)
    thresh_list = sorted({0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.50, 0.70, 1.0,
                          DEFAULT_RELEVANCE_THRESHOLD})

    with TemporaryDirectory(prefix="siem-rag-legacy-") as store:
        reports = []
        for corpus, label in (("rag_data", "Production"), ("rag_data_full", "Benchmark")):
            rag_kwargs = {
                "data_dir": Path(ROOT_DIR) / "ai_module" / corpus,
                "base_url": "http://127.0.0.1:11434",
            }
            if args.reuse_persisted_rag and corpus == "rag_data":
                rag_kwargs["in_memory"] = False
            else:
                rag_kwargs["persist_dir"] = Path(store) / corpus
                rag_kwargs["in_memory"] = True
            rag = RuleRAG(**rag_kwargs)
            try:
                rag.ensure_indexed()
                reports.append((f"{label} {corpus} ({rag.collection.count()} doc)",
                                *evaluate_retrieval(rag, cases, k_list, thresh_list)))
            finally:
                rag.close()
        (label_19, metrics_19, thresh_19, results_19), (label_full, metrics_full, thresh_full, _) = reports

    print("\n" + "=" * 85)
    print("1. BANG SO SANH CHAT LUONG TRUY XUAT THEO QUY MO KHO VA ABLATION TOP-K")
    print("=" * 85)
    print(f"{'Cau hinh RAG':<32}{'Top-k':>7}{'Hit Rate@k':>14}{'Recall@k':>14}{'MRR':>12}")
    print("-" * 85)

    for k in k_list:
        m19 = metrics_19[k]
        print(f"{label_19:<32}{k:>7}{m19['hit_rate']*100:>13.1f}%{m19['recall']*100:>13.1f}%{m19['mrr']:>12.4f}")

    print("-" * 85)
    for k in k_list:
        mfull = metrics_full[k]
        print(f"{label_full:<32}{k:>7}{mfull['hit_rate']*100:>13.1f}%{mfull['recall']*100:>13.1f}%{mfull['mrr']:>12.4f}")

    print("\n" + "=" * 85)
    print("2. ABLATION STUDY: TY LE DOAN VUOT NGUONG KHOANG CACH (THRESHOLD PASS RATE @ TOP-3)")
    print("=" * 85)
    print(f"{'Nguong khoang cach (' + COLLECTION_DISTANCE_SPACE + ')':<30}{'Lot qua (production)':>25}{'Lot qua (benchmark)':>25}")
    print("-" * 85)
    for thresh in thresh_list:
        p19 = thresh_19[thresh]["chunk_pass_rate"] * 100
        pfull = thresh_full[thresh]["chunk_pass_rate"] * 100
        q19 = thresh_19[thresh]["query_pass_rate"] * 100
        qfull = thresh_full[thresh]["query_pass_rate"] * 100
        print(f"Threshold <= {thresh:<20}{p19:>16.1f}% (q {q19:5.1f}%){pfull:>10.1f}% (q {qfull:5.1f}%)")

    print("\n" + "=" * 85)
    print("3. TOM TAT (so lieu, khong dien giai)")
    print("=" * 85)
    for label, m, t in ((label_19, metrics_19, thresh_19), (label_full, metrics_full, thresh_full)):
        print(f"  {label}: Hit@1 {m[1]['hit_rate']*100:.1f}% | Hit@3 {m[3]['hit_rate']*100:.1f}% | "
              f"Recall@3 {m[3]['recall']*100:.1f}% | MRR@10 {m[10]['mrr']:.4f} | "
              f"truy van con >=1 doan o nguong {DEFAULT_RELEVANCE_THRESHOLD}: {t[DEFAULT_RELEVANCE_THRESHOLD]['query_pass_rate']*100:.1f}%")

    out_path = args.output
    report = {
        "cases": len(cases),
        "k_list": k_list,
        "thresholds": thresh_list,
        "distance_space": COLLECTION_DISTANCE_SPACE,
        "production_threshold": DEFAULT_RELEVANCE_THRESHOLD,
        "configs": {
            label_19: {"k": metrics_19, "threshold": thresh_19},
            label_full: {"k": metrics_full, "threshold": thresh_full},
        },
        "per_case_production": [
            {"case_id": it["case"]["case_id"], "rule_id": it["case"]["rule_id"],
             "targets": sorted(it["case"]["target_docs"]),
             "top10": it["retrieved_ids"], "distances": it["distances"]}
            for it in results_19
        ],
    }
    with open(out_path, "x", encoding="utf-8", newline="\n") as f:
        json.dump(report, f, ensure_ascii=False, indent=2, default=str)
        f.write("\n")
    print(f"\nDa ghi: {out_path}")


if __name__ == "__main__":
    main()
