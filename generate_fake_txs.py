import json
import random
import os
import re
import sys

def extract_functions_and_modifiers(sol_file):
    with open(sol_file) as f:
        source = f.read()

    func_pattern = re.findall(
        r'function\s+(\w+)\s*\([^)]*\)\s*([^{;]*)',
        source
    )

    # Step 1: Find ALL verified access modifiers
    # A modifier is verified if its body checks msg.sender
    verified_access_modifiers = set()
    modifier_pattern = re.findall(
        r'modifier\s+(\w+)[^{]*{([^}]+)}',
        source, re.DOTALL
    )
    for mod_name, mod_body in modifier_pattern:
        if 'msg.sender' in mod_body and 'require' in mod_body:
            verified_access_modifiers.add(mod_name.lower())

    print(f"Verified access modifiers: {verified_access_modifiers}")

    # Step 2: Known access modifiers - expanded list
    known_access_modifiers = [
        # Owner based
        'onlyowner', 'onlyproxyowner', 'onlypendingproxyowner',
        'onlytokenowner', 'onlycontractowner',
        # Admin based
        'onlyadmin', 'onlysuperadmin', 'onlymasteradmin',
        'ifadmin', 'onlyifadmin', 'ifowner',
        # Role based
        'onlyrole', 'onlyifwhitelisted', 'onlywhitelisted',
        'onlyminter', 'onlypauser', 'onlyburner',
        'onlyoperator', 'onlymanager', 'onlygovernance',
        'onlyceo', 'onlycfo', 'onlycoo', 'onlyclevel',
        'onlyceoorcooo', 'onlyceoorcfo', 'onlyceoorcoo',
        'onlysigner', 'onlyvalidator', 'onlyrelayer',
        'onlyauthorized', 'onlysuperuser',
        # Restricted
        'restricted', 'onlyrestricted',
        # Proxy/Upgrade
        'onlyproxyowner', 'ifproxyowner', 'ifowner',
        # Pause
        'whennotpaused', 'whenpaused',
        # Controller
        'onlycontroller', 'onlyregulator',
        # Foundation/Team
        'onlyfoundation', 'onlyteam', 'onlydev'
    ]

    all_access_modifiers = set(known_access_modifiers) | verified_access_modifiers

    admin_funcs = []
    user_funcs = []
    view_funcs = []
    protected_funcs = []  # functions with PROPER access control

    view_keywords = ['view', 'pure']

    for func_name, qualifiers in func_pattern:
        if func_name in ['constructor', 'fallback']:
            continue

        qualifiers_lower = qualifiers.lower()

        # Check if function has verified access modifier
        has_verified_modifier = any(
            m in qualifiers_lower for m in all_access_modifiers
        )

        if any(k in qualifiers_lower for k in view_keywords):
            view_funcs.append(func_name)
        elif has_verified_modifier:
            # Function HAS proper access control
            # It is admin function but PROPERLY PROTECTED
            protected_funcs.append(func_name)
            admin_funcs.append(func_name)
        else:
            user_funcs.append(func_name)

    admin_funcs = list(set(admin_funcs))
    user_funcs = list(set(user_funcs))
    view_funcs = list(set(view_funcs))
    protected_funcs = list(set(protected_funcs))

    all_funcs = list(set([f[0] for f in func_pattern
                          if f[0] not in ['constructor', 'fallback']]))

    # IMPORTANT FIX 1: If NO modifiers exist in contract at all
    # then there are NO admin functions — everything is public
    if len(verified_access_modifiers) == 0 and len(admin_funcs) == 0:
        user_funcs = [f for f in all_funcs if f not in view_funcs]
        admin_funcs = []
        protected_funcs = []
        print("  No access control modifiers found — treating all as user functions")

    # IMPORTANT FIX 2: If ALL admin functions are properly protected
    # contract is safe — unprotected_admin_funcs will be empty
    # SpCon will find no role separation → no policies → not vulnerable

    elif not admin_funcs and not user_funcs and not view_funcs:
        third = max(1, len(all_funcs) // 3)
        admin_funcs = all_funcs[:third]
        user_funcs = all_funcs[third:2*third]
        view_funcs = all_funcs[2*third:]

    print(f"\nFunctions detected:")
    print(f"  Admin functions ({len(admin_funcs)}): {admin_funcs}")
    print(f"  Protected functions ({len(protected_funcs)}): {protected_funcs}")
    print(f"  User functions  ({len(user_funcs)}): {user_funcs}")
    print(f"  View functions  ({len(view_funcs)}): {view_funcs}")

    return admin_funcs, user_funcs, view_funcs, protected_funcs


def generate_fake_data(sol_file, address="0xLOCAL"):

    if not os.path.exists(address):
        os.mkdir(address)

    admin_funcs, user_funcs, view_funcs, protected_funcs = extract_functions_and_modifiers(sol_file)
    
    # If ALL admin functions are properly protected
    # treat them as user functions for transaction generation
    # This reduces false positives for safe contracts
    unprotected_admin_funcs = [f for f in admin_funcs if f not in protected_funcs]
    print(f"  Unprotected admin functions: {unprotected_admin_funcs}")

    all_funcs = admin_funcs + user_funcs + view_funcs
    if not all_funcs:
        print("No functions found in contract!")
        return

    # Use fixed seed based on filename for reproducibility
    random.seed(hash(sol_file) % 2**32)

    # Realistic user counts
    # In real contracts: 1-3 owners, many users
    num_owners = 1  # Only ONE owner in most contracts
    num_admins = max(1, len(admin_funcs) // 3)  # Few admins
    num_users = max(50, len(all_funcs) * 15)  # Many users
    num_attackers = max(10, len(admin_funcs) * 5)

    # One main owner
    owner = ["0x000000000000000000000000000000000000OWNER"]

    # Few admins
    admins = [f"0xADMIN{i:040x}" for i in range(num_admins)]

    # Many normal users
    normal_users = [f"0xUSER{i:040x}" for i in range(num_users)]

    # Attackers
    attackers = [f"0xATTACK{i:040x}" for i in range(num_attackers)]

    calls = []

    # OWNER calls ALL admin functions - strictly
    # Owner calls each admin function multiple times
    if admin_funcs:
        for func in admin_funcs:
            for _ in range(random.randint(10, 30)):
                calls.append({
                    "smartContractMethod": {
                        "name": func,
                        "signature": "",
                        "signatureHash": ""
                    },
                    "caller": {"address": owner[0]},
                    "success": True,
                    "count": 1
                })

        # Admins also call some admin functions
        for _ in range(max(20, len(admin_funcs) * 10)):
            calls.append({
                "smartContractMethod": {
                    "name": random.choice(admin_funcs),
                    "signature": "",
                    "signatureHash": ""
                },
                "caller": {"address": random.choice(admins)},
                "success": True,
                "count": 1
            })

    # Attackers try ONLY unprotected admin functions
    # Protected functions should NOT be tried by attackers
    # This is the key fix for false positives
    attack_targets = unprotected_admin_funcs if unprotected_admin_funcs else admin_funcs

    # Normal users call user functions - high volume
    if user_funcs:
        for _ in range(max(300, len(user_funcs) * 60)):
            calls.append({
                "smartContractMethod": {
                    "name": random.choice(user_funcs),
                    "signature": "",
                    "signatureHash": ""
                },
                "caller": {"address": random.choice(normal_users)},
                "success": True,
                "count": 1
            })

    # View functions called by everyone - high volume
    if view_funcs:
        for _ in range(max(100, len(view_funcs) * 30)):
            calls.append({
                "smartContractMethod": {
                    "name": random.choice(view_funcs),
                    "signature": "",
                    "signatureHash": ""
                },
                "caller": {"address": random.choice(
                    normal_users + admins + owner
                )},
                "success": True,
                "count": 1
            })

    # Attackers try ONLY unprotected admin functions - ALWAYS FAIL
    if attack_targets:
        for func in attack_targets:
            for _ in range(random.randint(5, 15)):
                calls.append({
                    "smartContractMethod": {
                        "name": func,
                        "signature": "",
                        "signatureHash": ""
                    },
                    "caller": {"address": random.choice(attackers)},
                    "success": False,
                    "count": 1
                })

    # Attackers try user functions - mostly succeed
    if user_funcs:
        for _ in range(max(30, len(user_funcs) * 8)):
            calls.append({
                "smartContractMethod": {
                    "name": random.choice(user_funcs),
                    "signature": "",
                    "signatureHash": ""
                },
                "caller": {"address": random.choice(attackers)},
                "success": True,  # attackers CAN call user functions
                "count": 1
            })

    random.shuffle(calls)

    data = {
        "data": {
            "ethereum": {
                "smartContractCalls": calls
            }
        }
    }
    with open(f"{address}/all_txs.json", "w") as f:
        json.dump(data, f, indent=2)

    total_users = len(owner) + len(admins) + len(normal_users) + len(attackers)
    with open(f"{address}/user_statistics.json", "w") as f:
        json.dump({
            "data": {
                "ethereum": {
                    "smartContractCalls": [{"count": total_users}]
                }
            }
        }, f)

    with open(f"{address}/call_statistics.json", "w") as f:
        json.dump({
            "data": {
                "ethereum": {
                    "smartContractCalls": [{"count": len(calls)}]
                }
            }
        }, f)

    print(f"\nSynthetic data generated successfully!")
    print(f"  Total transactions : {len(calls)}")
    print(f"  Total unique users : {total_users}")
    print(f"  Owner              : {len(owner)}")
    print(f"  Admins             : {len(admins)}")
    print(f"  Normal users       : {len(normal_users)}")
    print(f"  Attackers          : {len(attackers)}")
    print(f"  Saved to           : {address}/")


if __name__ == "__main__":
    sol_file = sys.argv[1] if len(sys.argv) > 1 else "88.sol"
    address = sys.argv[2] if len(sys.argv) > 2 else "0xLOCAL"
    generate_fake_data(sol_file, address)
