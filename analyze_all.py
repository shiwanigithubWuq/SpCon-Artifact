import os
import subprocess
import json
import sys
import re
from datetime import datetime


def run_slither(sol_file):
    """Only use high-precision detectors to reduce false positives"""
    try:
        result = subprocess.run(
            ["slither", sol_file, "--detect",
             "suicidal,reentrancy-eth,controlled-delegatecall",
             "--json", "-"],
            capture_output=True, text=True, timeout=30
        )
        vulnerable_funcs = {}
        try:
            data = json.loads(result.stdout)
            for detector in data.get("results", {}).get("detectors", []):
                detector_name = detector.get("check", "unknown")
                severity = detector.get("impact", "unknown")
                description = detector.get("description", "")[:200]
                for element in detector.get("elements", []):
                    if element.get("type") == "function":
                        func_name = element.get("name", "")
                        if func_name:
                            if func_name not in vulnerable_funcs:
                                vulnerable_funcs[func_name] = []
                            vulnerable_funcs[func_name].append({
                                "type": detector_name,
                                "severity": severity,
                                "description": description
                            })
        except:
            pass
        return vulnerable_funcs
    except:
        return {}


def run_spcon(sol_file):
    try:
        subprocess.run(
            ["python", "generate_fake_txs.py", sol_file],
            capture_output=True, timeout=30
        )
        result = subprocess.run(
            ["python", "-m", "spcon", "--eth_address", "0xLOCAL", "--mode", "1"],
            capture_output=True, text=True, timeout=60,
            env={**os.environ, "SPCON_SOL_FILE": sol_file}
        )
        output = result.stdout + result.stderr
        vulnerable_funcs = {}
        policies = []
        num_functions = 0
        num_users = 0
        all_functions = []

        for line in output.split("\n"):
            if "functions [" in line:
                try:
                    num_functions = int(line.strip().split()[0])
                    funcs_str = line[line.index("[")+1:line.index("]")]
                    all_functions = [f.strip().strip("'") for f in funcs_str.split(",")]
                except:
                    pass
            if "No.user:" in line:
                try:
                    num_users = int(line.split("No.user:")[1].split(";")[0].strip())
                except:
                    pass
            if line.startswith("Policy#"):
                policies.append(line.strip())
            if "Controlled by functions" in line:
                funcs = line.split(":")[1].strip()
                for f in funcs.split(","):
                    fname = f.strip()
                    if fname:
                        vulnerable_funcs[fname] = {
                            "type": "permission-bug",
                            "severity": "High",
                            "description": "Controls sensitive state variables - potential unauthorized access"
                        }
        return {
            "num_functions": num_functions,
            "num_users": num_users,
            "all_functions": all_functions,
            "num_policies": len(policies),
            "policies": policies,
            "vulnerable_functions": vulnerable_funcs,
            "is_vulnerable": len(policies) > 0
        }
    except:
        return {
            "num_functions": 0, "num_users": 0,
            "all_functions": [], "num_policies": 0,
            "policies": [], "vulnerable_functions": {},
            "is_vulnerable": False
        }


def analyze_file(sol_file):
    spcon_result = run_spcon(sol_file)
    slither_result = run_slither(sol_file)

    all_vulnerable = {}
    for func, details in spcon_result["vulnerable_functions"].items():
        all_vulnerable[func] = [{"source": "SpCon", **details}]
    for func, issues in slither_result.items():
        if func not in all_vulnerable:
            all_vulnerable[func] = []
        for issue in issues:
            all_vulnerable[func].append({"source": "Slither", **issue})

    return {
        "file": sol_file,
        "num_functions": spcon_result["num_functions"],
        "num_users": spcon_result["num_users"],
        "all_functions": spcon_result["all_functions"],
        "num_policies": spcon_result["num_policies"],
        "policies": spcon_result["policies"],
        "vulnerable_functions": all_vulnerable,
        "is_vulnerable": len(all_vulnerable) > 0,
        "spcon_vulnerable": spcon_result["is_vulnerable"],
        "slither_vulnerable": len(slither_result) > 0
    }


def write_report(results, positive_files, negative_files, output_file="full_report.txt"):
    with open(output_file, "w") as f:
        f.write("="*70 + "\n")
        f.write("VULNERABILITY ANALYSIS REPORT (SpCon + Slither)\n")
        f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("="*70 + "\n\n")

        # Calculate metrics
        TP = sum(1 for r in results if r["file"] in positive_files and r["is_vulnerable"])
        FN = sum(1 for r in results if r["file"] in positive_files and not r["is_vulnerable"])
        TN = sum(1 for r in results if r["file"] in negative_files and not r["is_vulnerable"])
        FP = sum(1 for r in results if r["file"] in negative_files and r["is_vulnerable"])

        precision = TP / (TP + FP) if (TP + FP) > 0 else 0
        recall = TP / (TP + FN) if (TP + FN) > 0 else 0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
        accuracy = (TP + TN) / (TP + TN + FP + FN) if (TP + TN + FP + FN) > 0 else 0

        spcon_caught = sum(1 for r in results if r["spcon_vulnerable"])
        slither_caught = sum(1 for r in results if r["slither_vulnerable"])
        spcon_only = sum(1 for r in results if r["spcon_vulnerable"] and not r["slither_vulnerable"])
        slither_only = sum(1 for r in results if not r["spcon_vulnerable"] and r["slither_vulnerable"])
        both = sum(1 for r in results if r["spcon_vulnerable"] and r["slither_vulnerable"])

        f.write("SUMMARY\n")
        f.write("-"*40 + "\n")
        f.write(f"Total files          : {len(results)}\n")
        f.write(f"Positive files       : {len(positive_files)}\n")
        f.write(f"Negative files       : {len(negative_files)}\n\n")
        f.write("CONFUSION MATRIX\n")
        f.write("-"*40 + "\n")
        f.write(f"True Positives  (TP) : {TP}\n")
        f.write(f"False Negatives (FN) : {FN}\n")
        f.write(f"True Negatives  (TN) : {TN}\n")
        f.write(f"False Positives (FP) : {FP}\n\n")
        f.write("METRICS\n")
        f.write("-"*40 + "\n")
        f.write(f"Precision            : {precision:.2%}\n")
        f.write(f"Recall               : {recall:.2%}\n")
        f.write(f"F1 Score             : {f1:.2%}\n")
        f.write(f"Accuracy             : {accuracy:.2%}\n\n")
        f.write("BY METHOD\n")
        f.write("-"*40 + "\n")
        f.write(f"SpCon caught         : {spcon_caught}\n")
        f.write(f"Slither caught       : {slither_caught}\n")
        f.write(f"Only SpCon           : {spcon_only}\n")
        f.write(f"Only Slither         : {slither_only}\n")
        f.write(f"Both tools           : {both}\n\n")

        f.write("="*70 + "\n")
        f.write("DETAILED RESULTS\n")
        f.write("="*70 + "\n\n")

        for i, result in enumerate(results):
            is_positive = result["file"] in positive_files
            ground_truth = "VULNERABLE" if is_positive else "SAFE"
            prediction = "VULNERABLE" if result["is_vulnerable"] else "SAFE"
            correct = ground_truth == prediction

            f.write(f"[{i+1}] {result['file']}\n")
            f.write("-"*70 + "\n")
            f.write(f"Ground Truth     : {ground_truth}\n")
            f.write(f"Prediction       : {prediction}\n")
            f.write(f"Result           : {'CORRECT' if correct else 'WRONG'}\n")
            f.write(f"Total functions  : {result['num_functions']}\n")
            f.write(f"Total users      : {result['num_users']}\n")
            if result["all_functions"]:
                f.write(f"All functions    : {', '.join(result['all_functions'])}\n")
            if result["policies"]:
                f.write(f"Policies found   : {len(result['policies'])}\n")
                for p in result["policies"]:
                    f.write(f"  {p}\n")
            if result["is_vulnerable"]:
                f.write(f"Vulnerable functions ({len(result['vulnerable_functions'])}):\n")
                for func, issues in result["vulnerable_functions"].items():
                    sources = list(set([i["source"] for i in issues]))
                    types = list(set([i["type"] for i in issues]))
                    f.write(f"  - {func} | {', '.join(sources)} | {', '.join(types)}\n")
            f.write("\n" + "="*70 + "\n\n")


if __name__ == "__main__":
    positive_folder = "positive"
    negative_folder = "negative"

    if not os.path.exists(positive_folder) or not os.path.exists(negative_folder):
        print("ERROR: positive/ and negative/ folders not found!")
        sys.exit(1)

    positive_files = sorted([f"{positive_folder}/{f}" for f in os.listdir(positive_folder) if f.endswith(".sol")])
    negative_files = sorted([f"{negative_folder}/{f}" for f in os.listdir(negative_folder) if f.endswith(".sol")])
    all_files = positive_files + negative_files

    print(f"Positive files : {len(positive_files)}")
    print(f"Negative files : {len(negative_files)}")
    print(f"Total files    : {len(all_files)}")
    print("="*60)

    results = []
    TP = FN = TN = FP = 0
    spcon_caught = slither_caught = spcon_only = slither_only = both = 0

    for i, sol_file in enumerate(all_files):
        is_positive = sol_file in positive_files
        label = "VULNERABLE" if is_positive else "SAFE"
        print(f"\n[{i+1}/{len(all_files)}] {sol_file} [GT: {label}]")

        try:
            result = analyze_file(sol_file)
            results.append(result)

            print(f"  Total functions  : {result['num_functions']}")
            print(f"  Total users      : {result['num_users']}")
            if result["all_functions"]:
                print(f"  All functions    : {', '.join(result['all_functions'])}")

            correct = (is_positive == result["is_vulnerable"])

            if result["spcon_vulnerable"]: spcon_caught += 1
            if result["slither_vulnerable"]: slither_caught += 1
            if result["spcon_vulnerable"] and not result["slither_vulnerable"]: spcon_only += 1
            if result["slither_vulnerable"] and not result["spcon_vulnerable"]: slither_only += 1
            if result["spcon_vulnerable"] and result["slither_vulnerable"]: both += 1

            if is_positive and result["is_vulnerable"]:
                TP += 1
                print(f"  \033[92m✓ CORRECT - Vulnerable correctly detected\033[0m")
                print(f"  SpCon:{result['spcon_vulnerable']} Slither:{result['slither_vulnerable']}")
                for func, issues in result["vulnerable_functions"].items():
                    sources = list(set([i["source"] for i in issues]))
                    types = list(set([i["type"] for i in issues]))
                    print(f"    \033[91m✗ {func}\033[0m | {', '.join(sources)} | {', '.join(types)}")
            elif is_positive and not result["is_vulnerable"]:
                FN += 1
                print(f"  \033[91m✗ MISSED - Vulnerable but not detected\033[0m")
            elif not is_positive and not result["is_vulnerable"]:
                TN += 1
                print(f"  \033[92m✓ CORRECT - Safe correctly identified\033[0m")
            else:
                FP += 1
                print(f"  \033[91m✗ FALSE ALARM - Safe but flagged as vulnerable\033[0m")
                print(f"  SpCon:{result['spcon_vulnerable']} Slither:{result['slither_vulnerable']}")
                for func, issues in result["vulnerable_functions"].items():
                    sources = list(set([i["source"] for i in issues]))
                    types = list(set([i["type"] for i in issues]))
                    print(f"    \033[93m! {func}\033[0m | {', '.join(sources)} | {', '.join(types)}")

        except Exception as e:
            print(f"  \033[91m✗ ERROR: {e}\033[0m")

    precision = TP / (TP + FP) if (TP + FP) > 0 else 0
    recall = TP / (TP + FN) if (TP + FN) > 0 else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
    accuracy = (TP + TN) / (TP + TN + FP + FN) if (TP + TN + FP + FN) > 0 else 0

    print("\n" + "="*60)
    print("FINAL RESULTS")
    print("="*60)
    print(f"Total files          : {len(all_files)}")
    print(f"\nConfusion Matrix:")
    print(f"  True Positives  (TP) : {TP}")
    print(f"  False Negatives (FN) : {FN}")
    print(f"  True Negatives  (TN) : {TN}")
    print(f"  False Positives (FP) : {FP}")
    print(f"\nMetrics:")
    print(f"  Precision  : {precision:.2%}")
    print(f"  Recall     : {recall:.2%}")
    print(f"  F1 Score   : {f1:.2%}")
    print(f"  Accuracy   : {accuracy:.2%}")
    print(f"\nBy method:")
    print(f"  SpCon caught  : {spcon_caught}")
    print(f"  Slither caught: {slither_caught}")
    print(f"  Only SpCon    : {spcon_only}")
    print(f"  Only Slither  : {slither_only}")
    print(f"  Both tools    : {both}")

    write_report(results, positive_files, negative_files, "full_report.txt")
    print("\nDetailed report saved to full_report.txt")

    with open("full_results.json", "w") as f:
        json.dump({
            "TP": TP, "FN": FN, "TN": TN, "FP": FP,
            "precision": precision, "recall": recall,
            "f1": f1, "accuracy": accuracy,
            "spcon_caught": spcon_caught,
            "slither_caught": slither_caught,
            "spcon_only": spcon_only,
            "slither_only": slither_only,
            "both": both,
            "details": results
        }, f, indent=2)
    print("Results saved to full_results.json")
