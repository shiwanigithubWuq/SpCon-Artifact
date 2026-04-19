import os
import secrets

# Etherscan API Key - set via environment variable
ETHERSCAN_API_KEY = os.environ.get("ETHERSCAN_API_KEY", "")

# BitQuery API Token - set via environment variable  
BITQUERY_API_TOKEN = os.environ.get("BITQUERY_API_TOKEN", "")

# Network
NETWORK = os.environ.get("SPCON_NETWORK", "mainnet")

# Generate random owner and attacker addresses
def generate_address():
    return "0x" + secrets.token_hex(20)

# Owner account - high balance (simulated ETH)
OWNER_ADDRESS = os.environ.get("SPCON_OWNER_ADDRESS", "0x" + secrets.token_hex(20))
OWNER_BALANCE = int(os.environ.get("SPCON_OWNER_BALANCE", "100000000000000"))

# Attacker account - lower balance
ATTACKER_ADDRESS = os.environ.get("SPCON_ATTACKER_ADDRESS", "0x" + secrets.token_hex(20))
ATTACKER_BALANCE = int(os.environ.get("SPCON_ATTACKER_BALANCE", "1000000000000"))

# Local .sol file
SOL_FILE = os.environ.get("SPCON_SOL_FILE", None)
