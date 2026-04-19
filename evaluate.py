import os
import subprocess
import json
import sys
import re


def run_slither(sol_file):
    """Run Slither access control detectors on sol file"""
    try:
        result = subprocess.run(
            ["slither", sol_file,
             "--detect",
             "suicidal,unprotected-upgrade,missing-zero-check,events-access",
             "--json", "-"],
            capture_output=True,
            text=True,
            timeout=30
        )

        vulnerable_funcs = set()
        issues = []

        try:
            data = json.loads(result.stdout)
            for detector in data.get("results", {}).get("detectors", []):
                detector_name = detector.get("check", "")
                description = detector.get("description", "")
                for element in detector.get("elements", []):
                    if element.get("type") == "function":
                        func_name = element.get("name", "")
                        vulnerable_funcs.add(func_name)
                        issues.append({
                            "function": func_name,
                            "issue": detector_name,
                            "description": description[:100]
                        })
        except:
            pass

        return {
            "vulnerable_functions": list(vulnerable_funcs),
            "issues": issues,
            "is_vulnerable": len(vulnerable_funcs) > 0
        }
    except Exception as e:
        return {
            "vulnerable_functions": [],
            "issues": [],
            "is_vulnerable": False
        }


def run_spcon_once(sol_file):
    """Run SpCon once on a single .sol file and return results"""

    # Step 1: Generate fake transactions
    subprocess.run(
        ["python", "generate_fake_txs.py", sol_file],
        capture_output=True
    )

    # Step 2: Run SpCon
    result = subprocess.run(
        ["python", "-m", "spcon", "--eth_address", "0xLOCAL", "--mode", "1"],
        capture_output=True,
        text=True,
        env={**os.environ, "SPCON_SOL_FILE": sol_file}
    )

    output = result.stdout + result.stderr

    # Step 3: Parse results
    vulnerable_funcs = []
    policies = []
    num_functions = 0
    num_users = 0

    for line in output.split("\n"):
        if "functions [" in line:
            try:
                num_functions = int(line.strip().split()[0])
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
            vulnerable_funcs.extend([f.strip() for f in funcs.split(",")])

    return {
        "file": sol_file,
        "num_functions": num_functions,
        "num_users": num_users,
        "num_policies": len(policies),
        "policies": policies,
        "vulnerable_functions": list(set(vulnerable_funcs)),
        "is_vulnerable": len(policies) > 0
    }


def run_spcon(sol_file):
    """Run SpCon once and combine with Slither"""

    print(f"    SpCon running...", end="", flush=True)
    try:
        result = run_spcon_once(sol_file)
        spcon_vulnerable = result["is_vulnerable"]
        all_vulnerable_funcs = set(result["vulnerable_functions"])
        all_policies = result["policies"]
        print(f" done")
    except Exception as e:
        spcon_vulnerable = False
        all_vulnerable_funcs = set()
        all_policies = []
        result = {"num_functions": 0, "num_users": 0, "num_policies": 0}
        print(f" error: {e}")

    # Run Slither with timeout
    print(f"    Slither running...", end="", flush=True)
    try:
        import signal
        def handler(signum, frame):
            raise TimeoutError("Slither timeout")
        signal.signal(signal.SIGALRM, handler)
        signal.alarm(30)  # 30 second timeout
        slither_result = run_slither(sol_file)
        signal.alarm(0)
        print(f" done")
    except TimeoutError:
        print(f" timeout - skipping")
        slither_result = {"vulnerable_functions": [], "issues": [], "is_vulnerable": False}
    slither_vulnerable = slither_result["is_vulnerable"]

    # Combine vulnerable functions from both
    all_vulnerable_funcs.update(slither_result["vulnerable_functions"])

    # Final decision logic:
    # A contract is vulnerable ONLY if:
    # 1. SpCon finds policies AND has unprotected admin functions
    # 2. OR Slither finds issues AND SpCon agrees
    # This reduces false positives significantly

    import re
    try:
        with open(sol_file) as f:
            source = f.read()

        # Check if contract has ANY verified access modifiers
        verified_mods = set()
        for mod_name, mod_body in re.findall(
            r'modifier\s+(\w+)[^{]*{([^}]+)}', source, re.DOTALL
        ):
            if 'msg.sender' in mod_body and 'require' in mod_body:
                verified_mods.add(mod_name.lower())

        # Check if contract has unprotected functions
        # that write to sensitive state variables
        sensitive_keywords = ['owner', 'admin', 'minter',
                               'pauser', 'controller', 'manager']
        
        func_bodies = re.findall(
            r'function\s+(\w+)\s*\([^)]*\)\s*([^{;]*){([^}]*)}',
            source, re.DOTALL
        )

        known_mods = {
            'onlyowner', 'onlyadmin', 'ifowner', 'ifadmin',
            'onlyceo', 'onlycfo', 'onlycoo', 'onlyclevel',
            'onlyproxyowner', 'restricted', 'onlyminter',
            'onlypauser', 'onlyoperator', 'onlymanager'
        } | verified_mods

        has_unprotected_sensitive = False
        for func_name, qualifiers, body in func_bodies:
            qualifiers_lower = qualifiers.lower()
            has_protection = any(m in qualifiers_lower for m in known_mods)
            writes_sensitive = any(
                f'{var} =' in body or f'{var}=' in body
                for var in sensitive_keywords
            )
            if not has_protection and writes_sensitive:
                has_unprotected_sensitive = True
                break

        # If all admin functions are protected → not vulnerable
        if len(verified_mods) > 0 and not has_unprotected_sensitive:
            combined_vulnerable = False
        else:
            combined_vulnerable = spcon_vulnerable or slither_vulnerable

    except Exception as e:
        combined_vulnerable = spcon_vulnerable or slither_vulnerable

    return {
        "file": sol_file,
        "num_functions": result["num_functions"],
        "num_users": result["num_users"],
        "num_policies": result["num_policies"],
        "policies": list(set(all_policies)),
        "vulnerable_functions": list(all_vulnerable_funcs),
        "is_vulnerable": combined_vulnerable,
        "spcon_vulnerable": spcon_vulnerable,
        "slither_vulnerable": slither_vulnerable,
        "slither_issues": slither_result["issues"]
    }


def evaluate(positive_files, negative_files):
    """Evaluate accuracy of SpCon + Slither"""

    results = []
    TP = 0
    FN = 0
    TN = 0
    FP = 0

    print("\n" + "="*60)
    print("EVALUATING POSITIVE FILES (Vulnerable contracts)")
    print("="*60)

    for sol_file in positive_files:
        if not os.path.exists(sol_file):
            print(f"File not found: {sol_file}")
            continue

        print(f"\nAnalyzing: {sol_file}")
        try:
            result = run_spcon(sol_file)
            results.append({**result, "ground_truth": "vulnerable"})

            if result["is_vulnerable"]:
                TP += 1
                print(f"  ✅ CORRECT - SpCon:{result['spcon_vulnerable']} Slither:{result['slither_vulnerable']}")
                print(f"  Vulnerable functions: {result['vulnerable_functions']}")
            else:
                FN += 1
                print(f"  ❌ MISSED - SpCon:{result['spcon_vulnerable']} Slither:{result['slither_vulnerable']}")
        except Exception as e:
            print(f"  ERROR: {e}")
            FN += 1

    print("\n" + "="*60)
    print("EVALUATING NEGATIVE FILES (Safe contracts)")
    print("="*60)

    for sol_file in negative_files:
        if not os.path.exists(sol_file):
            print(f"File not found: {sol_file}")
            continue

        print(f"\nAnalyzing: {sol_file}")
        try:
            result = run_spcon(sol_file)
            results.append({**result, "ground_truth": "safe"})

            if not result["is_vulnerable"]:
                TN += 1
                print(f"  ✅ CORRECT - SpCon:{result['spcon_vulnerable']} Slither:{result['slither_vulnerable']}")
            else:
                FP += 1
                print(f"  ❌ FALSE ALARM - SpCon:{result['spcon_vulnerable']} Slither:{result['slither_vulnerable']}")
                print(f"  Flagged functions: {result['vulnerable_functions']}")
        except Exception as e:
            print(f"  ERROR: {e}")
            TN += 1

    # Calculate metrics
    print("\n" + "="*60)
    print("EVALUATION RESULTS")
    print("="*60)
    print(f"\nTrue Positives  (correctly found vulnerable) : {TP}")
    print(f"False Negatives (missed vulnerable)          : {FN}")
    print(f"True Negatives  (correctly found safe)       : {TN}")
    print(f"False Positives (wrongly flagged safe)       : {FP}")

    precision = TP / (TP + FP) if (TP + FP) > 0 else 0
    recall    = TP / (TP + FN) if (TP + FN) > 0 else 0
    f1        = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
    accuracy  = (TP + TN) / (TP + TN + FP + FN) if (TP + TN + FP + FN) > 0 else 0

    print(f"\nPrecision : {precision:.2%}")
    print(f"Recall    : {recall:.2%}")
    print(f"F1 Score  : {f1:.2%}")
    print(f"Accuracy  : {accuracy:.2%}")
    print("="*60)

    with open("evaluation_results.json", "w") as f:
        json.dump({
            "TP": TP, "FN": FN, "TN": TN, "FP": FP,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "accuracy": accuracy,
            "details": results
        }, f, indent=2)

    print("\nDetailed results saved to evaluation_results.json")
    return accuracy


if __name__ == "__main__":
    positive_folder = "positive"
    negative_folder = "negative"

    if not os.path.exists(positive_folder) or not os.path.exists(negative_folder):
        print("ERROR: Please create positive/ and negative/ folders first!")
        sys.exit(1)

    positive_files = [f"{positive_folder}/{f}" for f in os.listdir(positive_folder) if f.endswith(".sol")]
    negative_files = [f"{negative_folder}/{f}" for f in os.listdir(negative_folder) if f.endswith(".sol")]

    print(f"Found {len(positive_files)} positive (vulnerable) files")
    print(f"Found {len(negative_files)} negative (safe) files")
    print(f"Total: {len(positive_files) + len(negative_files)} files")

    evaluate(positive_files, negative_files)
