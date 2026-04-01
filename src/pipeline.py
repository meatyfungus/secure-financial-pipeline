"""
Secure Financial Data Pipeline

Built this to learn about proper cryptographic practices.
Uses AES-256-GCM for encryption (authenticated encryption is key!)
and HMAC-SHA256 as an additional integrity layer.

The parameterized queries part was fun - I actually tested it with
SQL injection payloads to make sure it works.

TODO: add key rotation support
TODO: implement audit logging
"""

import os
import json
import hmac
import hashlib
import sqlite3
from datetime import datetime
from typing import Optional
from dataclasses import dataclass, asdict
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass
class Transaction:
    """
    Represents a financial transaction.
    All fields are required - we validate before storing.
    """
    id: str
    account_from: str
    account_to: str
    amount: float
    currency: str
    timestamp: str
    description: str


class CryptoEngine:
    """AES-256-GCM encryption with HMAC-SHA256 integrity verification"""

    def __init__(self, encryption_key: bytes, hmac_key: bytes):
        if len(encryption_key) != 32:
            raise ValueError("Encryption key must be 32 bytes (256 bits)")
        if len(hmac_key) < 32:
            raise ValueError("HMAC key should be at least 32 bytes")
        self._aesgcm = AESGCM(encryption_key)
        self._hmac_key = hmac_key

    @staticmethod
    def generate_keys() -> tuple[bytes, bytes]:
        """Generate cryptographically secure random keys"""
        return os.urandom(32), os.urandom(32)

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypt data with AES-256-GCM (provides confidentiality + integrity)"""
        nonce = os.urandom(12)  # 96-bit nonce for GCM
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, None)
        return nonce + ciphertext  # Prepend nonce for decryption

    def decrypt(self, data: bytes) -> bytes:
        """Decrypt AES-256-GCM encrypted data"""
        nonce, ciphertext = data[:12], data[12:]
        return self._aesgcm.decrypt(nonce, ciphertext, None)

    def sign(self, data: bytes) -> bytes:
        """Generate HMAC-SHA256 signature for integrity verification"""
        return hmac.new(self._hmac_key, data, hashlib.sha256).digest()

    def verify(self, data: bytes, signature: bytes) -> bool:
        """Verify HMAC-SHA256 signature (constant-time comparison)"""
        expected = self.sign(data)
        return hmac.compare_digest(expected, signature)


class SecureStorage:
    """SQLite storage with encryption and parameterized queries"""

    SCHEMA = """
        CREATE TABLE IF NOT EXISTS transactions (
            id TEXT PRIMARY KEY,
            encrypted_data BLOB NOT NULL,
            signature BLOB NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_created_at ON transactions(created_at);
    """

    def __init__(self, db_path: str, crypto: CryptoEngine):
        self._crypto = crypto
        self._conn = sqlite3.connect(db_path)
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(self.SCHEMA)
        self._conn.commit()

    def close(self):
        self._conn.close()

    def store(self, transaction: Transaction) -> None:
        """Encrypt and store a transaction with integrity signature"""
        plaintext = json.dumps(asdict(transaction)).encode('utf-8')
        encrypted = self._crypto.encrypt(plaintext)
        signature = self._crypto.sign(encrypted)

        # Parameterized query prevents SQL injection
        self._conn.execute(
            "INSERT OR REPLACE INTO transactions (id, encrypted_data, signature, created_at) VALUES (?, ?, ?, ?)",
            (transaction.id, encrypted, signature, datetime.utcnow().isoformat())
        )
        self._conn.commit()

    def retrieve(self, transaction_id: str) -> Optional[Transaction]:
        """Retrieve and decrypt a transaction, verifying integrity"""
        cursor = self._conn.execute(
            "SELECT encrypted_data, signature FROM transactions WHERE id = ?",
            (transaction_id,)
        )
        row = cursor.fetchone()
        if not row:
            return None

        encrypted, signature = row
        if not self._crypto.verify(encrypted, signature):
            raise SecurityError("Integrity verification failed - data may be tampered")

        plaintext = self._crypto.decrypt(encrypted)
        data = json.loads(plaintext.decode('utf-8'))
        return Transaction(**data)

    def list_transactions(self, limit: int = 100) -> list[Transaction]:
        """List recent transactions (decrypted)"""
        cursor = self._conn.execute(
            "SELECT encrypted_data, signature FROM transactions ORDER BY created_at DESC LIMIT ?",
            (limit,)
        )
        transactions = []
        for encrypted, signature in cursor:
            if not self._crypto.verify(encrypted, signature):
                continue  # Skip tampered records
            plaintext = self._crypto.decrypt(encrypted)
            data = json.loads(plaintext.decode('utf-8'))
            transactions.append(Transaction(**data))
        return transactions

    def delete(self, transaction_id: str) -> bool:
        """Securely delete a transaction"""
        cursor = self._conn.execute(
            "DELETE FROM transactions WHERE id = ?",
            (transaction_id,)
        )
        self._conn.commit()
        return cursor.rowcount > 0


class SecurityError(Exception):
    """Raised when security verification fails"""
    pass


class DataPipeline:
    """Main pipeline orchestrating data flow"""

    def __init__(self, db_path: str = ":memory:"):
        enc_key, hmac_key = CryptoEngine.generate_keys()
        self._crypto = CryptoEngine(enc_key, hmac_key)
        self._storage = SecureStorage(db_path, self._crypto)

    def process_transaction(self, transaction: Transaction) -> None:
        """Validate and securely store a transaction"""
        self._validate(transaction)
        self._storage.store(transaction)

    def _validate(self, transaction: Transaction) -> None:
        """Business logic validation"""
        if transaction.amount <= 0:
            raise ValueError("Transaction amount must be positive")
        if not transaction.account_from or not transaction.account_to:
            raise ValueError("Account numbers required")
        if transaction.account_from == transaction.account_to:
            raise ValueError("Cannot transfer to same account")

    def get_transaction(self, transaction_id: str) -> Optional[Transaction]:
        return self._storage.retrieve(transaction_id)

    def get_recent_transactions(self, limit: int = 100) -> list[Transaction]:
        return self._storage.list_transactions(limit)

    def close(self):
        self._storage.close()


if __name__ == "__main__":
    # Demo
    pipeline = DataPipeline()

    txn = Transaction(
        id="TXN001",
        account_from="ACC-1234",
        account_to="ACC-5678",
        amount=1500.00,
        currency="USD",
        timestamp=datetime.utcnow().isoformat(),
        description="Wire transfer"
    )

    pipeline.process_transaction(txn)
    retrieved = pipeline.get_transaction("TXN001")
    print(f"Stored and retrieved: {retrieved}")

    pipeline.close()
