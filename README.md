# Secure Financial Data Pipeline

Python data pipeline with proper cryptographic practices.

## Security Architecture

| Layer      | Technology                     | Purpose                        |
| ---------- | ------------------------------ | ------------------------------ |
| Encryption | AES-256-GCM                    | Confidentiality + authenticity |
| Integrity  | HMAC-SHA256                    | Detect tampering               |
| Storage    | SQLite + parameterized queries | Prevent SQL injection          |

## Features

- **AES-256-GCM**: Authenticated encryption with 96-bit random nonces
- **HMAC-SHA256**: Defense-in-depth integrity verification
- **Constant-time comparison**: Prevents timing attacks
- **Parameterized queries**: SQL injection prevention (tested)

## Install & Test

```bash
pip install cryptography pytest
pytest tests/ -v
```

```
22 passed in 0.15s
```

## Usage

```python
from src.pipeline import DataPipeline, Transaction
from datetime import datetime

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
```

## Why Double Integrity (GCM + HMAC)?

- GCM verifies ciphertext wasn't modified during decryption
- HMAC provides a separate signature stored in database
- Defense-in-depth: if either fails, tampering detected
