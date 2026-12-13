"""Compatibility import; use hash_broadcaster for the sequential hash-chain daemon.

Note: No Merkle tree is constructed; `audit_merkle_ledger` is a legacy table name.
"""

from backend.app.daemons.hash_broadcaster import (
    HashChainVerificationError,
    SequentialHashChainBroadcaster,
    main,
)

__all__ = ["HashChainVerificationError", "SequentialHashChainBroadcaster", "main"]


if __name__ == "__main__":
    main()
