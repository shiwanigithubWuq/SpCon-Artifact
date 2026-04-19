import os
import subprocess
import json
import sys
import re
from datetime import datetime


def run_slither(sol_file):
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


if __name__ == "__main__":
    folder = "negative"
    if not os.path.exists(folder):
        print(f"ERROR: folder {folder} not found!")
        sys.exit(1)

    sol_files = sorted([f"{folder}/{f}" for f in os.listdir(folder)
                        if f.endswith(".sol")])

    print(f"Total negative files: {len(sol_files)}")
    print("="*60)
    print("NOTE: All files are SAFE - correct prediction = NOT DETECTED")
    print("="*60)

    results = []
    correct = 0      # correctly identified as safe (TN)
    wrong = 0        # wrongly flagged as vulnerable (FP)
    error_count = 0

    spcon_wrong = 0
    slither_wrong = 0
    both_wrong = 0

    for i, sol_file in enumerate(sol_files):
        print(f"\n[{i+1}/{len(sol_files)}] {sol_file}")
        try:
            result = analyze_file(sol_file)
            results.append(result)

            print(f"  Total functions : {result['num_functions']}")
            print(f"  Total users     : {result['num_users']}")
            if result["all_functions"]:
                print(f"  All functions   : {', '.join(result['all_functions'])}")

            if not result["is_vulnerable"]:
                correct += 1
                print(f"  \033[92m✓ CORRECT - Not vulnerable (as expected)\033[0m")
            else:
                wrong += 1
                if result["spcon_vulnerable"] and result["slither_vulnerable"]:
                    both_wrong += 1
                elif result["spcon_vulnerable"]:
                    spcon_wrong += 1
                elif result["slither_vulnerable"]:
                    slither_wrong += 1
                print(f"  \033[91m✗ WRONG - Flagged as vulnerable (false positive)\033[0m")
                print(f"  SpCon:{result['spcon_vulnerable']} Slither:{result['slither_vulnerable']}")
                print(f"  Wrongly flagged functions: {list(result['vulnerable_functions'].keys())}")

        except Exception as e:
            error_count += 1
            print(f"  \033[91m✗ ERROR: {e}\033[0m")

    total = correct + wrong
    accuracy = correct / total if total > 0 else 0

    print("\n" + "="*60)
    print("FINAL RESULTS FOR NEGATIVE FILES")
    print("="*60)
    print(f"Total files          : {len(sol_files)}")
    print(f"Correctly identified : {correct} (safe files correctly marked safe)")
    print(f"False positives      : {wrong} (safe files wrongly flagged)")
    print(f"Errors               : {error_count}")
    print(f"\nAccuracy (specificity): {accuracy:.2%}")
    print(f"\nFalse positive breakdown:")
    print(f"  Both SpCon + Slither wrong : {both_wrong}")
    print(f"  Only SpCon wrong           : {spcon_wrong}")
    print(f"  Only Slither wrong         : {slither_wrong}")

    # Save results
    with open("negative_results.json", "w") as f:
        json.dump({
            "total": len(sol_files),
            "correct": correct,
            "wrong": wrong,
            "errors": error_count,
            "accuracy": accuracy,
            "spcon_wrong": spcon_wrong,
            "slither_wrong": slither_wrong,
            "both_wrong": both_wrong,
            "details": results
        }, f, indent=2)

    print("\nResults saved to negative_results.json")
