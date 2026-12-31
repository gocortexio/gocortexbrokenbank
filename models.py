# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later

import os
from app import db
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    # Ensure password hash field has length of at least 256
    password_hash = db.Column(db.String(256))
    
    # Intentionally vulnerable: Weak password storage (CKV3_SAST_71)
    password_plain = db.Column(db.String(128))  # Storing plain text passwords
    
    def set_password(self, password):
        # Intentionally vulnerable: Also store plain text
        self.password_plain = password
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)
    
    # Additional vulnerable fields for comprehensive testing
    api_key = db.Column(db.String(256))  # API keys stored in database
    secret_token = db.Column(db.String(512))  # Secret tokens
    
    # Hash function without salt (CKV3_SAST_72)
    def set_password_weak(self, password):
        import hashlib
        # Vulnerable: MD5 without salt
        self.password_hash = hashlib.md5(password.encode()).hexdigest()
    
    # Accessing None attributes (CKV3_SAST_73)
    def get_user_data(self):
        user_info = None
        # Vulnerable: Potential None access without proper checking
        # This demonstrates the vulnerability pattern for CKV3_SAST_73
        return getattr(user_info, 'name', 'default')  # Will work but shows the pattern

class BankAccount(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    account_number = db.Column(db.String(20), unique=True, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    balance = db.Column(db.Float, default=0.0)
    
    # Intentionally vulnerable: Storing sensitive financial data without encryption
    ssn = db.Column(db.String(11))  # Social Security Number in plain text
    routing_number = db.Column(db.String(9))

class Transaction(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    from_account = db.Column(db.Integer, db.ForeignKey('bank_account.id'))
    to_account = db.Column(db.Integer, db.ForeignKey('bank_account.id'))
    amount = db.Column(db.Float, nullable=False)
    description = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=db.func.current_timestamp())


# Fictional users written to an empty database at start-up (seed_demo_users),
# so the SQLite file holds credentials worth stealing. Every name, address,
# key, account number and identifier here is invented: the e-mail domain is
# the reserved .example, the SSN-format values use area number 000 (never
# issued) and the routing numbers start with 99 (not a valid prefix).
DEMO_USERS = (
    {
        "username": "admin",
        "email": "admin@marsbank.example",
        "password": "password123",
        "api_key": "bb_api_EXAMPLE_admin_4f7c2a9e1d3b",
        "secret_token": "bb_tok_EXAMPLE_admin_9a8b7c6d5e4f3a2b1c0d",
        "account_number": "40000001",
        "balance": 2500000.00,
        "ssn": "000-11-0001",
        "routing_number": "990000001",
    },
    {
        "username": "e.blackwood",
        "email": "eleanor.blackwood@marsbank.example",
        "password": "Blackwood2028!",
        "api_key": "bb_api_EXAMPLE_eblackwood_8c1d2e3f4a5b",
        "secret_token": "bb_tok_EXAMPLE_eblackwood_1f2e3d4c5b6a7980",
        "account_number": "40000002",
        "balance": 184250.75,
        "ssn": "000-11-0002",
        "routing_number": "990000002",
    },
    {
        "username": "m.chen",
        "email": "marcus.chen@marsbank.example",
        "password": "MarsGateway1",
        "api_key": "bb_api_EXAMPLE_mchen_3b4c5d6e7f80",
        "secret_token": "bb_tok_EXAMPLE_mchen_0a1b2c3d4e5f6a7b8c9d",
        "account_number": "40000003",
        "balance": 9120.40,
        "ssn": "000-11-0003",
        "routing_number": "990000003",
    },
    {
        "username": "p.sharma",
        "email": "priya.sharma@marsbank.example",
        "password": "Orbital#Auth7",
        "api_key": "bb_api_EXAMPLE_psharma_6e7f8091a2b3",
        "secret_token": "bb_tok_EXAMPLE_psharma_5d6e7f8091a2b3c4d5e6",
        "account_number": "40000004",
        "balance": 56310.00,
        "ssn": "000-11-0004",
        "routing_number": "990000004",
    },
    {
        "username": "ares_ops",
        "email": "ares-ops@marsbank.example",
        "password": "AresOps-Deploy-2028",
        "api_key": "bb_api_EXAMPLE_aresops_c4d5e6f70819",
        "secret_token": "bb_tok_EXAMPLE_aresops_7c8d9e0f1a2b3c4d5e6f",
        "account_number": "40000005",
        "balance": 0.00,
        "ssn": "000-11-0005",
        "routing_number": "990000005",
    },
)


def seed_demo_users():
    """Write DEMO_USERS, each with one bank account, to an empty user table.

    Returns the number of users added: 0 when the table already has rows,
    so a database kept on a volume is never duplicated or overwritten.
    Must run inside an application context.
    """
    if User.query.first() is not None:
        return 0
    for entry in DEMO_USERS:
        user = User(
            username=entry["username"],
            email=entry["email"],
            api_key=entry["api_key"],
            secret_token=entry["secret_token"],
        )
        # Vulnerable: set_password keeps the plaintext beside the hash
        user.set_password(entry["password"])
        db.session.add(user)
        db.session.flush()
        db.session.add(BankAccount(
            account_number=entry["account_number"],
            user_id=user.id,
            balance=entry["balance"],
            ssn=entry["ssn"],
            routing_number=entry["routing_number"],
        ))
    db.session.commit()
    return len(DEMO_USERS)
