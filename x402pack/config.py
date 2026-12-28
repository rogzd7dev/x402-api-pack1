"""Static configuration for the x402 API pack prototype.

Guardian rule 5 (zero-private-key server): this module intentionally holds
ONLY public values -- the receiving address placeholder, the asset contract
address (a public on-chain constant) and route prices. No secret material
of any kind exists anywhere in this codebase.
"""
import os

# Public receiving address placeholder. In production this would come from
# the X402_PAY_TO environment variable (a public address, read-only).
PAY_TO = os.environ.get("X402_PAY_TO", "PLACEHOLDER_PAY_TO")

NETWORK = "eip155:8453"  # Base mainnet, per U4 facilitator matrix
ASSET_USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"  # public constant
ASSET_SYMBOL = "USDC"
SCHEME = "exact"
X402_VERSION = 1

MAX_BODY_BYTES = 1_048_576  # 1 MiB hard cap (X06 acceptance: >1MB rejected)
MAX_TIMEOUT_SECONDS = 30

# Payers excluded from demand statistics (Guardian rule 6: filter test
# addresses so self-testing does not pollute natural-demand metrics).
TEST_PAYERS = {
    "0x000000000000000000000000000000000000dEaD",
    "MOCK-TEST-PAYER",
}

# Route price table (USDC decimal strings, from V4 spec sections).
# Dynamic pricing hooks may raise the price based on request options
# (e.g. X01 screenshot, X03 full audit); see services.price_for().
ROUTE_PRICES = {
    "/v1/browse/extract": "0.005",
    "/v1/mcp/inspect": "0.002",
    "/v1/context/trim-and-audit": "0.002",
    "/v1/schema/repair-validate": "0.001",
    "/v1/security/command-guard": "0.002",
}
