import os
from crytic_compile import CryticCompile
from slither.slither import Slither


class Analyzer:
    def analyze(self, address, network="mainnet", workdir="./"):
        export_dir = os.path.join(workdir, "crytic-export")
        etherscan_export_dir = os.path.join(export_dir, "etherscan-contracts2")

        try:
            cc = CryticCompile(
                target=f"{network}:{address}",
                export_dir=export_dir,
                etherscan_export_dir=etherscan_export_dir,
                compile_remove_metadata=False,
                etherscan_api_key="7NY9SB14NWFRH87TJGYX881F8XXYZZAWYJ"
            )
        except Exception as e:
            print("ERROR:CryticCompile:Contract has no public source code")
            exit(0)

        slither = Slither(cc)

        contract = slither.contracts[0]
        contractName = contract.name
        contractAbi = []
        for f in contract.functions:
            contractAbi.append({
                "name": f.name,
                "type": "function",
                "inputs": [],
                "outputs": []
            })

        reads = []
        reads2 = []
        writes = []

        for f in contract.functions:
            if f.is_constructor:
                continue

            read_vars = set()
            write_vars = set()

            for node in f.nodes:
                for v in node.state_variables_read:
                    read_vars.add(v.name)
                for v in node.state_variables_written:
                    write_vars.add(v.name)

            reads.append((f.name, list(read_vars)))
            writes.append((f.name, list(write_vars)))

        return contractName, contractAbi, reads, reads2, writes


def getRWofContract(address):
    analyzer = Analyzer()
    contractName, contractAbi, reads, reads2, writes = analyzer.analyze(address=address)
    return contractName, contractAbi, reads, reads2, writes
