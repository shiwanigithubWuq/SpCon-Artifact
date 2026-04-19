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

    # Combine vulnerable functions from both
    all_vulnerable = {}
    for func, details in spcon_result["vulnerable_functions"].items():
        all_vulnerable[func] = [{
            "source": "SpCon",
            "type": details["type"],
            "severity": details["severity"],
            "description": details["description"]
        }]
    for func, issues in slither_result.items():
        if func not in all_vulnerable:
            all_vulnerable[func] = []
        for issue in issues:
            all_vulnerable[func].append({
                "source": "Slither",
                "type": issue["type"],
                "severity": issue["severity"],
                "description": issue["description"]
            })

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


def write_report(results, output_file="vulnerability_report.txt"):
    with open(output_file, "w") as f:
        f.write("="*70 + "\n")
        f.write("VULNERABILITY ANALYSIS REPORT (SpCon + Slither)\n")
        f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("="*70 + "\n\n")

        total = len(results)
        vulnerable = [r for r in results if r["is_vulnerable"]]
        not_detected = [r for r in results if not r["is_vulnerable"]]
        spcon_caught = sum(1 for r in vulnerable if r["spcon_vulnerable"])
        slither_caught = sum(1 for r in vulnerable if r["slither_vulnerable"])

        f.write("SUMMARY\n")
        f.write("-"*40 + "\n")
        f.write(f"Total files analyzed     : {total}\n")
        f.write(f"Vulnerabilities found    : {len(vulnerable)}\n")
        f.write(f"Not detected             : {len(not_detected)}\n")
        f.write(f"Detection rate           : {len(vulnerable)/total:.2%}\n\n")
        f.write("BY METHOD\n")
        f.write("-"*40 + "\n")
        f.write(f"SpCon caught             : {spcon_caught}\n")
        f.write(f"Slither caught           : {slither_caught}\n\n")
        f.write("="*70 + "\n")
        f.write("DETAILED RESULTS\n")
        f.write("="*70 + "\n\n")

        for i, result in enumerate(results):
            f.write(f"[{i+1}] File: {result['file']}\n")
            f.write("-"*70 + "\n")
            f.write(f"Total functions          : {result['num_functions']}\n")
            f.write(f"Total users              : {result['num_users']}\n")
            if result["all_functions"]:
                f.write(f"All functions            : {', '.join(result['all_functions'])}\n")
            if result["policies"]:
                f.write(f"\nSecurity Policies ({len(result['policies'])}):\n")
                for p in result["policies"]:
                    f.write(f"  {p}\n")
            if result["is_vulnerable"]:
                f.write(f"\n[VULNERABLE DETECTED]\n")
                f.write(f"SpCon={result['spcon_vulnerable']} Slither={result['slither_vulnerable']}\n")
                f.write(f"Total vulnerable functions: {len(result['vulnerable_functions'])}\n")
                f.write(f"Vulnerable functions:\n")
                for func, issues in result["vulnerable_functions"].items():
                    f.write(f"  - {func}\n")
                    for issue in issues:
                        f.write(f"    Source     : {issue['source']}\n")
                        f.write(f"    Type       : {issue['type']}\n")
                        f.write(f"    Severity   : {issue['severity']}\n")
                        f.write(f"    Description: {issue['description']}\n")
            else:
                f.write(f"\n[NOT DETECTED]\n")
            f.write("\n" + "="*70 + "\n\n")

        f.write("FILES WITH NO VULNERABILITY DETECTED\n")
        f.write("-"*40 + "\n")
        for r in not_detected:
            f.write(f"  {r['file']}\n")


if __name__ == "__main__":
    folder = "pp"
    if not os.path.exists(folder):
        print(f"ERROR: folder {folder} not found!")
        sys.exit(1)

    sol_files = sorted([f"{folder}/{f}" for f in os.listdir(folder)
                        if f.endswith(".sol")])

    print(f"Total files: {len(sol_files)}")
    print("="*60)

    results = []
    vulnerable_count = 0
    not_vulnerable_count = 0
    error_count = 0
    spcon_caught = 0
    slither_caught = 0

    for i, sol_file in enumerate(sol_files):
        print(f"\n[{i+1}/{len(sol_files)}] {sol_file}")
        try:
            result = analyze_file(sol_file)
            results.append(result)

            print(f"  Total functions          : {result['num_functions']}")
            print(f"  Total users              : {result['num_users']}")
            if result["all_functions"]:
                print(f"  All functions            : {', '.join(result['all_functions'])}")

            if result["is_vulnerable"]:
                vulnerable_count += 1
                if result["spcon_vulnerable"]: spcon_caught += 1
                if result["slither_vulnerable"]: slither_caught += 1
                print(f"  \033[93m⚠ VULNERABLE DETECTED\033[0m | SpCon:{result['spcon_vulnerable']} Slither:{result['slither_vulnerable']}")
                print(f"  Total vulnerable functions: {len(result['vulnerable_functions'])}")
                for func, issues in result["vulnerable_functions"].items():
                    sources = list(set([i["source"] for i in issues]))
                    types = list(set([i["type"] for i in issues]))
                    severity = issues[0]["severity"]
                    print(f"    \033[91m✗ {func}\033[0m | Source: {', '.join(sources)} | Type: {', '.join(types)} | Severity: {severity}")
            else:
                not_vulnerable_count += 1
                print(f"  \033[92m✓ NOT DETECTED\033[0m")

        except Exception as e:
            error_count += 1
            print(f"  \033[91m✗ ERROR: {e}\033[0m")

    print("\n" + "="*60)
    print("FINAL SUMMARY")
    print("="*60)
    print(f"Total files              : {len(sol_files)}")
    print(f"Vulnerabilities found    : {vulnerable_count}")
    print(f"Not detected             : {not_vulnerable_count}")
    print(f"Errors                   : {error_count}")
    if len(sol_files) > 0:
        print(f"Detection rate           : {vulnerable_count/len(sol_files):.2%}")
    print(f"\nBy method:")
    print(f"  SpCon caught           : {spcon_caught}")
    print(f"  Slither caught         : {slither_caught}")

    write_report(results, "vulnerability_report.txt")
    print("\nDetailed report saved to vulnerability_report.txt")

    with open("pp_results.json", "w") as f:
        json.dump({
            "total": len(sol_files),
            "vulnerable": vulnerable_count,
            "not_detected": not_vulnerable_count,
            "errors": error_count,
            "detection_rate": vulnerable_count/len(sol_files) if sol_files else 0,
            "spcon_caught": spcon_caught,
            "slither_caught": slither_caught,
            "details": results
        }, f, indent=2)
    print("Results saved to pp_results.json")
