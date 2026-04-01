"""Comprehensive pytest test suite for the Secure Financial Data Pipeline"""

import pytest
import os
import tempfile
from datetime import datetime
from src.pipeline import (
    Transaction, CryptoEngine, SecureStorage, DataPipeline, SecurityError
)


class TestCryptoEngine:
    """Tests for encryption and integrity verification"""

    @pytest.fixture
    def crypto(self):
        enc_key, hmac_key = CryptoEngine.generate_keys()
        return CryptoEngine(enc_key, hmac_key)

    def test_key_generation(self):
        """Keys should be 32 bytes and unique"""
        enc1, hmac1 = CryptoEngine.generate_keys()
        enc2, hmac2 = CryptoEngine.generate_keys()

        assert len(enc1) == 32
        assert len(hmac1) == 32
        assert enc1 != enc2  # Random keys should differ
        assert hmac1 != hmac2

    def test_encrypt_decrypt_roundtrip(self, crypto):
        """Encrypted data should decrypt to original"""
        plaintext = b"Sensitive financial data: $1,000,000"
        encrypted = crypto.encrypt(plaintext)
        decrypted = crypto.decrypt(encrypted)

        assert decrypted == plaintext
        assert encrypted != plaintext

    def test_encryption_is_non_deterministic(self, crypto):
        """Same plaintext should produce different ciphertext (due to random nonce)"""
        plaintext = b"Same data"
        encrypted1 = crypto.encrypt(plaintext)
        encrypted2 = crypto.encrypt(plaintext)

        assert encrypted1 != encrypted2  # Different nonces

    def test_hmac_sign_verify(self, crypto):
        """HMAC signatures should verify correctly"""
        data = b"Transaction data to sign"
        signature = crypto.sign(data)

        assert crypto.verify(data, signature)
        assert len(signature) == 32  # SHA-256 produces 32 bytes

    def test_hmac_detects_tampering(self, crypto):
        """Modified data should fail verification"""
        data = b"Original data"
        signature = crypto.sign(data)
        tampered = b"Tampered data"

        assert not crypto.verify(tampered, signature)

    def test_invalid_key_length(self):
        """Should reject invalid key lengths"""
        with pytest.raises(ValueError, match="32 bytes"):
            CryptoEngine(b"short", b"x" * 32)

    def test_tampered_ciphertext_detected(self, crypto):
        """GCM should detect ciphertext tampering"""
        plaintext = b"Sensitive data"
        encrypted = crypto.encrypt(plaintext)

        # Tamper with ciphertext (not nonce)
        tampered = encrypted[:12] + bytes([encrypted[12] ^ 0xFF]) + encrypted[13:]

        with pytest.raises(Exception):  # GCM raises InvalidTag
            crypto.decrypt(tampered)


class TestSecureStorage:
    """Tests for encrypted database storage"""

    @pytest.fixture
    def storage(self):
        enc_key, hmac_key = CryptoEngine.generate_keys()
        crypto = CryptoEngine(enc_key, hmac_key)
        storage = SecureStorage(":memory:", crypto)
        yield storage
        storage.close()

    @pytest.fixture
    def sample_transaction(self):
        return Transaction(
            id="TXN-001",
            account_from="ACC-1234",
            account_to="ACC-5678",
            amount=500.00,
            currency="USD",
            timestamp=datetime.utcnow().isoformat(),
            description="Test transfer"
        )

    def test_store_and_retrieve(self, storage, sample_transaction):
        """Should store and retrieve transaction correctly"""
        storage.store(sample_transaction)
        retrieved = storage.retrieve(sample_transaction.id)

        assert retrieved is not None
        assert retrieved.id == sample_transaction.id
        assert retrieved.amount == sample_transaction.amount
        assert retrieved.account_from == sample_transaction.account_from

    def test_retrieve_nonexistent(self, storage):
        """Should return None for missing transaction"""
        result = storage.retrieve("NONEXISTENT")
        assert result is None

    def test_list_transactions(self, storage):
        """Should list multiple transactions"""
        for i in range(5):
            txn = Transaction(
                id=f"TXN-{i:03d}",
                account_from="ACC-1234",
                account_to="ACC-5678",
                amount=100.0 * (i + 1),
                currency="USD",
                timestamp=datetime.utcnow().isoformat(),
                description=f"Transaction {i}"
            )
            storage.store(txn)

        transactions = storage.list_transactions(limit=10)
        assert len(transactions) == 5

    def test_delete_transaction(self, storage, sample_transaction):
        """Should delete transaction successfully"""
        storage.store(sample_transaction)
        assert storage.retrieve(sample_transaction.id) is not None

        deleted = storage.delete(sample_transaction.id)
        assert deleted
        assert storage.retrieve(sample_transaction.id) is None

    def test_delete_nonexistent(self, storage):
        """Should return False when deleting nonexistent"""
        assert not storage.delete("NONEXISTENT")

    def test_data_encrypted_at_rest(self, storage, sample_transaction):
        """Verify data is actually encrypted in database"""
        storage.store(sample_transaction)

        # Query raw data
        cursor = storage._conn.execute(
            "SELECT encrypted_data FROM transactions WHERE id = ?",
            (sample_transaction.id,)
        )
        encrypted_data = cursor.fetchone()[0]

        # Should not contain plaintext
        assert b"ACC-1234" not in encrypted_data
        assert b"500" not in encrypted_data


class TestDataPipeline:
    """Integration tests for the full pipeline"""

    @pytest.fixture
    def pipeline(self):
        pipe = DataPipeline()
        yield pipe
        pipe.close()

    @pytest.fixture
    def valid_transaction(self):
        return Transaction(
            id="TXN-VALID",
            account_from="ACC-1111",
            account_to="ACC-2222",
            amount=1000.00,
            currency="EUR",
            timestamp=datetime.utcnow().isoformat(),
            description="Valid test transaction"
        )

    def test_process_valid_transaction(self, pipeline, valid_transaction):
        """Should process and store valid transaction"""
        pipeline.process_transaction(valid_transaction)
        retrieved = pipeline.get_transaction(valid_transaction.id)

        assert retrieved is not None
        assert retrieved.amount == valid_transaction.amount

    def test_reject_negative_amount(self, pipeline):
        """Should reject transactions with negative amounts"""
        txn = Transaction(
            id="TXN-NEG",
            account_from="ACC-1111",
            account_to="ACC-2222",
            amount=-100.00,
            currency="USD",
            timestamp=datetime.utcnow().isoformat(),
            description="Negative amount"
        )

        with pytest.raises(ValueError, match="positive"):
            pipeline.process_transaction(txn)

    def test_reject_zero_amount(self, pipeline):
        """Should reject zero amount transactions"""
        txn = Transaction(
            id="TXN-ZERO",
            account_from="ACC-1111",
            account_to="ACC-2222",
            amount=0,
            currency="USD",
            timestamp=datetime.utcnow().isoformat(),
            description="Zero amount"
        )

        with pytest.raises(ValueError, match="positive"):
            pipeline.process_transaction(txn)

    def test_reject_same_account_transfer(self, pipeline):
        """Should reject transfers to same account"""
        txn = Transaction(
            id="TXN-SAME",
            account_from="ACC-1111",
            account_to="ACC-1111",
            amount=100.00,
            currency="USD",
            timestamp=datetime.utcnow().isoformat(),
            description="Same account"
        )

        with pytest.raises(ValueError, match="same account"):
            pipeline.process_transaction(txn)

    def test_reject_empty_accounts(self, pipeline):
        """Should reject empty account numbers"""
        txn = Transaction(
            id="TXN-EMPTY",
            account_from="",
            account_to="ACC-2222",
            amount=100.00,
            currency="USD",
            timestamp=datetime.utcnow().isoformat(),
            description="Empty account"
        )

        with pytest.raises(ValueError, match="required"):
            pipeline.process_transaction(txn)

    def test_get_recent_transactions(self, pipeline):
        """Should retrieve recent transactions in order"""
        for i in range(3):
            txn = Transaction(
                id=f"TXN-{i}",
                account_from="ACC-1111",
                account_to="ACC-2222",
                amount=100.0,
                currency="USD",
                timestamp=datetime.utcnow().isoformat(),
                description=f"Transaction {i}"
            )
            pipeline.process_transaction(txn)

        recent = pipeline.get_recent_transactions(limit=10)
        assert len(recent) == 3

    def test_persistence_across_sessions(self):
        """Verify data persists to disk"""
        with tempfile.NamedTemporaryFile(delete=False, suffix=".db") as f:
            db_path = f.name

        try:
            # Create and store
            enc_key, hmac_key = CryptoEngine.generate_keys()

            crypto1 = CryptoEngine(enc_key, hmac_key)
            storage1 = SecureStorage(db_path, crypto1)
            txn = Transaction(
                id="PERSIST-001",
                account_from="ACC-1",
                account_to="ACC-2",
                amount=999.99,
                currency="USD",
                timestamp=datetime.utcnow().isoformat(),
                description="Persistence test"
            )
            storage1.store(txn)
            storage1.close()

            # Reopen with same keys and retrieve
            crypto2 = CryptoEngine(enc_key, hmac_key)
            storage2 = SecureStorage(db_path, crypto2)
            retrieved = storage2.retrieve("PERSIST-001")
            storage2.close()

            assert retrieved is not None
            assert retrieved.amount == 999.99

        finally:
            os.unlink(db_path)


class TestSQLInjectionPrevention:
    """Security tests for SQL injection prevention"""

    @pytest.fixture
    def pipeline(self):
        pipe = DataPipeline()
        yield pipe
        pipe.close()

    def test_injection_in_transaction_id(self, pipeline):
        """SQL injection in ID should not work"""
        malicious_id = "'; DROP TABLE transactions; --"
        result = pipeline.get_transaction(malicious_id)
        assert result is None  # Should safely return None, not crash

        # Verify table still exists
        recent = pipeline.get_recent_transactions()
        assert isinstance(recent, list)

    def test_injection_in_stored_data(self, pipeline):
        """Malicious data should be safely stored and retrieved"""
        txn = Transaction(
            id="TXN-INJECT",
            account_from="'; DROP TABLE--",
            account_to="ACC-2222",
            amount=100.0,
            currency="USD",
            timestamp=datetime.utcnow().isoformat(),
            description="Robert'); DROP TABLE transactions;--"
        )

        pipeline.process_transaction(txn)
        retrieved = pipeline.get_transaction("TXN-INJECT")

        assert retrieved is not None
        assert "DROP TABLE" in retrieved.description


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
