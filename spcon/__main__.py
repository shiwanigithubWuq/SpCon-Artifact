import argparse
import traceback
import time
from warnings import catch_warnings 
from .symExec import SymExecEVM
from .roleminer import runRoleMiningForSingleContract
from .query import main_collecttransaction_history
from .staticAnalyzer import getRWofContract

Mode_RoleMining = 1
Mode_Testing = 2

SYMENGINE_MANTICORE = "manticore"
SYMENGINE_MYTHRIL = "mythril"

def recoverLikelyRoleSecurityPolicy(address, contractName, contractAbi, generation, simratio, workdir, reads, reads2, writes):
    try:
        observed_methods, func_mappings, separation_policies, integrity_policies = runRoleMiningForSingleContract(address=address, \
            contractName=contractName, contractAbi=contractAbi, generation=generation, simratio=simratio, workdir=workdir, reads=reads, reads2=reads2, writes=writes) 
        return True, observed_methods, func_mappings, separation_policies, integrity_policies
    except:
        traceback.print_exc()
        return False, None, None, None, None


def print_vulnerable_summary(separation_policies, writes, reads2):
    print("\n" + "="*60)
    print("POTENTIALLY VULNERABLE FUNCTIONS SUMMARY")
    print("="*60)

    vulnerable_funcs = set()

    # Strategy 1: from separation_policies (may be empty if symexec timed out)
    if separation_policies:
        print("\n[Strategy 1: From Security Policies]")
        for policy in separation_policies:
            try:
                role, separation_data, privileged_functions = policy
                for func in privileged_functions:
                    vulnerable_funcs.add(func)
                role_perms = role[1] if isinstance(role, tuple) else role
                print(f"\n  [!] Role           : {set(role_perms)}")
                print(f"      Sensitive Vars   : {set(separation_data)}")
                print(f"      Risky Functions  : {set(privileged_functions)}")
                print(f"      Risk             : Unauthorized access = PERMISSION BUG")
            except Exception:
                traceback.print_exc()
    else:
        print("\n[Strategy 1: From Security Policies] — None detected (may have timed out).")

    # Strategy 2: directly from writes dict — always runs regardless of timeout
    # Same logic as getWritefuncs() in roleminer.py
    # A function is vulnerable if it writes to a state var not covered by reads2
    print("\n[Strategy 2: From Static Write Analysis (always runs)]")
    if writes:
        write_only_funcs = set()
        for func, written_vars in writes.items():
            reads2_for_func = reads2.get(func, set()) if reads2 else set()
            sensitive_writes = written_vars.difference(reads2_for_func)
            if len(sensitive_writes) > 0:
                write_only_funcs.add(func)
                vulnerable_funcs.add(func)
                print(f"  [!] Function '{func}' writes sensitive state: {sensitive_writes}")
        if not write_only_funcs:
            print("  No write-only sensitive functions found.")
    else:
        print("  writes data unavailable — skipping.")

    print("\n" + "-"*60)
    print(f"Total potentially vulnerable functions : {len(vulnerable_funcs)}")
    if vulnerable_funcs:
        for f in sorted(vulnerable_funcs):
            print(f"  -> {f}")
    else:
        print("  None detected.")
    print("="*60 + "\n")

    return vulnerable_funcs


def execute_command(args):
    contractName, contractAbi, reads, reads2, writes = getRWofContract(address=args.eth_address)
    main_collecttransaction_history(address=args.eth_address, workdir=args.workspace, date=args.date)

    boolflag, observed_methods, func_mappings, separation_policies, integrity_policies \
        = recoverLikelyRoleSecurityPolicy(address=args.eth_address, contractName=contractName, contractAbi=contractAbi,
                                          generation=args.generation, simratio=args.simratio, workdir=args.workspace,
                                          reads=reads, reads2=reads2, writes=writes)

    # Always prints — works even if symexec timed out
    print_vulnerable_summary(
        separation_policies=separation_policies,
        writes=writes,
        reads2=reads2
    )

    if args.mode == Mode_Testing:
        assert boolflag == True, "security policies inference error"
        try:
            SymExecEVM().fuzzing(contract=contractName, EthereumAddress=args.eth_address,
                                 separation_policies=separation_policies, integrity_policies=integrity_policies,
                                 all_accessed_functions=observed_methods, typesListofFuncs=func_mappings,
                                 reads=reads, reads2=reads2, writes=writes)
        except:
            traceback.print_exc()
            raise Exception("Unkown error")


def main():
    start = time.time()
    parser = argparse.ArgumentParser(description='SPCON, Mine role structures of smart contracts for permission bug detection!')

    parser.add_argument('--eth_address', type=str, required=True,
                        help='Ethereum address of contract')
    parser.add_argument('--simratio', type=float, default=0.40,
                        help='ratio of simErr for GA. (default 0.40)')
    parser.add_argument('--generation', type=int, default=100,
                        help='the number of generations for GA. (default 100)')
    parser.add_argument('--mode', type=int, default=Mode_Testing,
                        help='running mode either 1: Mode_RoleMining or 2: Mode_Testing (default Mode_Testing)')
    parser.add_argument('--workspace', type=str, default='./',
                        help='workspace directory (default ./)')
    parser.add_argument('--date', type=str, default='latest',
                        help='use transaction history up to which date YYYY-MM-DD (default latest)')

    args = parser.parse_args()
    assert args is not None
    try:
        execute_command(args)
    except:
        traceback.print_exc()
        pass
    print(f"total timecost: {time.time() - start} seconds")


if __name__ == "__main__":
    main()
