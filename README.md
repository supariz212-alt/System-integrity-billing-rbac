# System Integrity: Billing & RBAC Guardrails

**Principles for building systems where mistakes cost money or expose data.**

This repository demonstrates how I think about protecting invariants in production billing and access control systems. It's not about features—it's about preventing financial discrepancies, access leaks, and silent corruption.

---

## Philosophy

> In billing and RBAC systems, bugs don't just break features—they lose money or expose confidential data. The only acceptable approach is defense in depth through immutable ledgers, atomic transactions, pre-commit validation, and continuous reconciliation.

**Core Principles:**

1. **Immutability over Mutation** - Credits and refunds are append-only entries, not balance updates
2. **Atomicity** - State transitions happen completely or not at all (no partial success)
3. **Idempotency** - Retrying the same operation produces the same result
4. **Double-Entry Validation** - Every debit has a matching credit
5. **Invariant Enforcement** - Constraints are checked before commit, not after
6. **Audit Trail** - Every change is logged with who, what, when, why
7. **Blast Radius Control** - Large changes rolled out in stages with validation gates
8. **Reconciliation** - Automated anomaly detection runs continuously

---

## 1. Ledger Model Design

### Problem: Balance Mutations Lead to Silent Corruption

**Anti-Pattern (Dangerous):**
```sql
-- This creates race conditions and lost updates
UPDATE accounts 
SET balance = balance - 50.00 
WHERE account_id = 123;

-- If two refunds execute simultaneously:
-- - Both read balance = 100
-- - Both subtract 50
-- - Both write 50
-- - Customer only credited once instead of twice
```

**Correct Approach: Append-Only Ledger**

```sql
CREATE TABLE transactions (
    id BIGSERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL,
    type VARCHAR(20) NOT NULL CHECK (type IN ('charge', 'refund', 'credit', 'adjustment')),
    amount DECIMAL(12,2) NOT NULL CHECK (amount > 0),
    reference_id VARCHAR(100) UNIQUE NOT NULL,  -- External invoice/payment ID
    idempotency_key VARCHAR(100) UNIQUE NOT NULL,  -- Prevents duplicate processing
    description TEXT,
    metadata JSONB,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    created_by VARCHAR(100) NOT NULL,
    
    INDEX idx_account_time (account_id, created_at DESC),
    INDEX idx_reference (reference_id),
    INDEX idx_idempotency (idempotency_key)
);

-- Balance is DERIVED, not stored
CREATE VIEW account_balances AS
SELECT 
    account_id,
    SUM(CASE 
        WHEN type IN ('charge') THEN amount 
        WHEN type IN ('refund', 'credit') THEN -amount 
        ELSE 0 
    END) AS balance,
    MAX(created_at) AS last_transaction_at
FROM transactions
GROUP BY account_id;
```

### Idempotent Transaction Processing

```python
def process_refund(account_id, amount, invoice_id, idempotency_key):
    """
    Idempotent refund processing.
    Calling this multiple times with same idempotency_key has no side effects.
    """
    try:
        # Attempt insert with unique idempotency_key
        cursor.execute("""
            INSERT INTO transactions (
                account_id, type, amount, reference_id, 
                idempotency_key, created_by
            )
            VALUES (%s, 'refund', %s, %s, %s, %s)
            RETURNING id
        """, (account_id, amount, invoice_id, idempotency_key, current_user))
        
        transaction_id = cursor.fetchone()[0]
        conn.commit()
        
        return {"success": True, "transaction_id": transaction_id}
        
    except IntegrityError as e:
        # Idempotency key collision = operation already processed
        if 'idempotency_key' in str(e):
            # Retrieve existing transaction
            cursor.execute("""
                SELECT id FROM transactions 
                WHERE idempotency_key = %s
            """, (idempotency_key,))
            
            existing_id = cursor.fetchone()[0]
            return {"success": True, "transaction_id": existing_id, "duplicate": True}
        else:
            raise
```

### Double-Entry Validation

```sql
-- Every charge should have matching invoice
-- Every refund should reference original charge
CREATE TABLE double_entry_validation AS
WITH charges AS (
    SELECT 
        account_id,
        SUM(amount) AS total_charged
    FROM transactions
    WHERE type = 'charge'
    GROUP BY account_id
),
refunds AS (
    SELECT 
        account_id,
        SUM(amount) AS total_refunded
    FROM transactions
    WHERE type = 'refund'
    GROUP BY account_id
),
invoices AS (
    SELECT 
        account_id,
        SUM(amount) AS total_invoiced
    FROM invoices
    WHERE status = 'paid'
    GROUP BY account_id
)
SELECT 
    COALESCE(c.account_id, r.account_id, i.account_id) AS account_id,
    COALESCE(c.total_charged, 0) AS charged,
    COALESCE(r.total_refunded, 0) AS refunded,
    COALESCE(i.total_invoiced, 0) AS invoiced,
    CASE 
        WHEN COALESCE(c.total_charged, 0) != COALESCE(i.total_invoiced, 0) 
        THEN 'MISMATCH: charges != invoices'
        WHEN COALESCE(r.total_refunded, 0) > COALESCE(c.total_charged, 0)
        THEN 'INVALID: refunds exceed charges'
        ELSE 'OK'
    END AS validation_status
FROM charges c
FULL OUTER JOIN refunds r USING (account_id)
FULL OUTER JOIN invoices i USING (account_id)
WHERE 
    COALESCE(c.total_charged, 0) != COALESCE(i.total_invoiced, 0)
    OR COALESCE(r.total_refunded, 0) > COALESCE(c.total_charged, 0);
```

---

## 2. SQL Reconciliation Scripts

### Detect Negative Balances (Overpayment or Double Refund)

```sql
-- Should be run hourly via cron
SELECT 
    account_id,
    SUM(CASE 
        WHEN type IN ('charge') THEN amount 
        WHEN type IN ('refund', 'credit') THEN -amount 
    END) AS balance,
    COUNT(*) AS transaction_count,
    MAX(created_at) AS last_activity
FROM transactions
GROUP BY account_id
HAVING SUM(CASE 
    WHEN type IN ('charge') THEN amount 
    WHEN type IN ('refund', 'credit') THEN -amount 
END) < 0
ORDER BY balance ASC;

-- Alert if any accounts have negative balance
-- (unless they're on credit terms with allow_negative_balance flag)
```

### Detect Duplicate Credits

```sql
-- Find cases where same invoice was refunded multiple times
WITH refund_counts AS (
    SELECT 
        reference_id,
        COUNT(*) AS refund_count,
        SUM(amount) AS total_refunded,
        ARRAY_AGG(id ORDER BY created_at) AS transaction_ids
    FROM transactions
    WHERE type = 'refund'
    GROUP BY reference_id
)
SELECT 
    r.*,
    i.amount AS original_invoice_amount,
    CASE 
        WHEN r.refund_count > 1 THEN 'DUPLICATE REFUND'
        WHEN r.total_refunded > i.amount THEN 'OVER REFUND'
        ELSE 'OK'
    END AS issue
FROM refund_counts r
JOIN invoices i ON r.reference_id = i.invoice_id
WHERE r.refund_count > 1 OR r.total_refunded > i.amount;
```

### Detect Ledger vs Invoice Mismatch

```sql
-- Ledger should match invoices exactly
WITH ledger_totals AS (
    SELECT 
        account_id,
        SUM(CASE WHEN type = 'charge' THEN amount ELSE 0 END) AS ledger_charges
    FROM transactions
    GROUP BY account_id
),
invoice_totals AS (
    SELECT 
        account_id,
        SUM(amount) AS invoice_total
    FROM invoices
    WHERE status IN ('paid', 'processing')
    GROUP BY account_id
)
SELECT 
    COALESCE(l.account_id, i.account_id) AS account_id,
    COALESCE(l.ledger_charges, 0) AS ledger,
    COALESCE(i.invoice_total, 0) AS invoices,
    ABS(COALESCE(l.ledger_charges, 0) - COALESCE(i.invoice_total, 0)) AS discrepancy,
    CASE 
        WHEN ABS(COALESCE(l.ledger_charges, 0) - COALESCE(i.invoice_total, 0)) > 0.01 
        THEN 'CRITICAL: Ledger mismatch'
        ELSE 'OK'
    END AS status
FROM ledger_totals l
FULL OUTER JOIN invoice_totals i USING (account_id)
WHERE ABS(COALESCE(l.ledger_charges, 0) - COALESCE(i.invoice_total, 0)) > 0.01;

-- Any row returned = financial discrepancy that must be investigated
```

### Detect RBAC Configuration Drift

```sql
-- Permissions should match defined roles, not be ad-hoc grants
WITH expected_permissions AS (
    SELECT 
        role_id,
        permission_id
    FROM role_permission_templates
),
actual_permissions AS (
    SELECT 
        role_id,
        permission_id
    FROM user_roles ur
    JOIN role_permissions rp ON ur.role_id = rp.role_id
)
SELECT 
    'UNEXPECTED PERMISSION' AS issue_type,
    a.role_id,
    a.permission_id,
    p.name AS permission_name
FROM actual_permissions a
LEFT JOIN expected_permissions e 
    ON a.role_id = e.role_id AND a.permission_id = e.permission_id
JOIN permissions p ON a.permission_id = p.id
WHERE e.permission_id IS NULL;

-- Any results = permissions that weren't defined in template
-- Indicates manual override or config drift
```

---

## 3. Blast Radius Control Model

### Problem: Large Config Changes Cause Silent Access Leaks

**Scenario:** Updating permissions for "Manager" role affects 500 users. If the new permission set accidentally grants access to financial data, 500 people now have unauthorized access until someone notices.

**Solution: Staged Rollout with Validation Gates**

### Change Set Table

```sql
CREATE TABLE permission_change_sets (
    id BIGSERIAL PRIMARY KEY,
    change_type VARCHAR(50) NOT NULL,  -- 'role_update', 'permission_grant', 'user_assignment'
    target_role_id BIGINT,
    affected_user_count INT,
    proposed_changes JSONB NOT NULL,  -- Diff of before/after
    validation_state VARCHAR(20) NOT NULL DEFAULT 'pending' 
        CHECK (validation_state IN ('pending', 'validated', 'approved', 'applied', 'rolled_back')),
    validation_errors JSONB,
    applied_at TIMESTAMP,
    approved_by VARCHAR(100),
    created_by VARCHAR(100) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    rollback_sql TEXT  -- Auto-generated revert script
);

CREATE TABLE permission_change_audit (
    id BIGSERIAL PRIMARY KEY,
    change_set_id BIGINT REFERENCES permission_change_sets(id),
    user_id BIGINT,
    permission_before JSONB,
    permission_after JSONB,
    applied_at TIMESTAMP NOT NULL DEFAULT NOW()
);
```

### Validation Pipeline

```python
def apply_permission_change(change_set_id):
    """
    Staged deployment of permission changes with validation gates.
    """
    change_set = get_change_set(change_set_id)
    
    # GATE 1: Pre-Change Invariant Checks
    invariant_check = validate_invariants_before(change_set)
    if not invariant_check.passed:
        update_change_set(change_set_id, 
            validation_state='pending',
            validation_errors=invariant_check.errors
        )
        raise Exception(f"Invariant check failed: {invariant_check.errors}")
    
    # GATE 2: Shadow Evaluation (Dry Run)
    shadow_result = simulate_change(change_set)
    if shadow_result.introduces_new_high_risk_access:
        # Flag for manual review
        update_change_set(change_set_id, validation_state='pending')
        notify_security_team(change_set, shadow_result)
        return {"status": "requires_approval", "reason": "High-risk access detected"}
    
    # GATE 3: Scoped Feature Flag (Canary Users)
    if change_set.affected_user_count > 50:
        # Apply to 5% of users first
        canary_users = select_canary_users(change_set, percentage=0.05)
        apply_to_subset(change_set, canary_users)
        
        # Monitor for 1 hour
        wait_and_monitor(duration_minutes=60)
        
        # Check for access violations or errors
        violations = check_for_violations(canary_users)
        if violations:
            automatic_rollback(change_set_id)
            return {"status": "rolled_back", "reason": "Violations detected in canary"}
    
    # GATE 4: Full Apply with Audit Log
    with transaction():
        # Generate rollback script BEFORE applying
        rollback_sql = generate_rollback_script(change_set)
        update_change_set(change_set_id, rollback_sql=rollback_sql)
        
        # Apply changes
        for user_id in change_set.affected_users:
            permission_before = get_current_permissions(user_id)
            apply_permission_change_to_user(user_id, change_set)
            permission_after = get_current_permissions(user_id)
            
            # Log every change
            log_permission_audit(
                change_set_id=change_set_id,
                user_id=user_id,
                permission_before=permission_before,
                permission_after=permission_after
            )
        
        update_change_set(change_set_id, 
            validation_state='applied',
            applied_at=datetime.now()
        )
    
    return {"status": "success", "affected_users": change_set.affected_user_count}


def validate_invariants_before(change_set):
    """
    Pre-commit validation checks.
    """
    errors = []
    
    # Check 1: No permission grants access to payment methods without MFA
    if grants_payment_access_without_mfa(change_set):
        errors.append("Cannot grant payment access without MFA requirement")
    
    # Check 2: No role can have both 'read_financial' and 'export_bulk_data'
    if has_risky_permission_combination(change_set):
        errors.append("Risky permission combination detected")
    
    # Check 3: Admin role changes require 2-person approval
    if change_set.target_role == 'admin' and not has_two_person_approval(change_set):
        errors.append("Admin role changes require dual approval")
    
    return ValidationResult(
        passed=(len(errors) == 0),
        errors=errors
    )
```

### Automatic Rollback

```sql
-- Rollback script is auto-generated and stored with change set
-- Example rollback for permission grant:

-- Original state captured:
-- User 123 had permissions: [read_invoices, create_invoices]
-- Change added: view_payment_methods

-- Generated rollback:
DELETE FROM user_permissions 
WHERE user_id = 123 AND permission_id = (SELECT id FROM permissions WHERE name = 'view_payment_methods');

-- Rollback is one SQL statement away:
-- execute(change_set.rollback_sql)
```

---

## 4. Incident Postmortem Template

### Example: Partial Permission Leakage (Real Incident)

**Incident Date:** 2024-08-15  
**Severity:** P1 (Data exposure)  
**Duration:** 47 minutes (detection to mitigation)

#### What Happened

A configuration migration script updated the "Customer Support" role to include `view_customer_financials` permission. The script executed successfully on 247 support agents. For 47 minutes, support staff could view customer payment methods and transaction history—data they should never access.

#### Root Cause

1. **Missing Invariant Check:** The migration script did not validate that support roles should never have `view_customer_financials` permission
2. **No Dry Run:** Script was applied directly to production without shadow evaluation
3. **Lack of Row-Level Validation:** Script validated at role level, not per-user impact

#### Why Monitoring Failed

1. **No Real-Time Access Log Analysis:** We logged permission changes but didn't alert on sensitive permission grants
2. **Delayed Audit Review:** Permission audit logs reviewed weekly, not continuously
3. **No Anomaly Detection:** No automated check for "unusual permission combinations"

#### New Guardrails Introduced

1. **Pre-Commit Invariant Assertions:**
   ```python
   assert not (role.name.startswith('Support') and 'view_customer_financials' in role.permissions)
   ```

2. **Shadow Evaluation Mode:**
   - All role changes now simulated with `EXPLAIN` mode
   - Output reviewed before prod apply

3. **Continuous Anomaly Detection:**
   ```sql
   -- Runs every 5 minutes
   SELECT user_id, role_name, permission_name
   FROM user_effective_permissions
   WHERE permission_name IN ('view_customer_financials', 'view_payment_methods')
     AND role_name LIKE '%Support%'
   ```

4. **Automatic Rollback Triggers:**
   - If anomaly detected → automatic rollback via stored rollback_sql
   - Alert sent to security team
   - Change set marked for investigation

5. **Structured Postmortems Required:**
   - Every P1/P2 config incident must have postmortem
   - New invariant check must be added
   - Runbook updated with detection method

#### Lessons Learned

> **"Configuration changes are code. They must have tests, dry runs, and rollback plans."**

- Row-level validation catches issues schema-level validation misses
- Guardrails prevent mistakes; monitoring detects them
- Incident response time depends on automated detection
- Every incident must produce a new invariant check

---

## 5. Validation Script Example

### Python Reconciliation Script

```python
#!/usr/bin/env python3
"""
Billing & RBAC Anomaly Detection
Runs hourly via cron to detect invariant violations.
"""

import psycopg2
from datetime import datetime
import json

class InvariantValidator:
    def __init__(self, db_conn):
        self.conn = db_conn
        self.cursor = db_conn.cursor()
        self.anomalies = []
    
    def check_negative_balances(self):
        """Detect accounts with negative balance."""
        self.cursor.execute("""
            SELECT 
                account_id,
                SUM(CASE 
                    WHEN type IN ('charge') THEN amount 
                    WHEN type IN ('refund', 'credit') THEN -amount 
                END) AS balance
            FROM transactions
            GROUP BY account_id
            HAVING SUM(CASE 
                WHEN type IN ('charge') THEN amount 
                WHEN type IN ('refund', 'credit') THEN -amount 
            END) < 0
        """)
        
        results = self.cursor.fetchall()
        if results:
            self.anomalies.append({
                "type": "NEGATIVE_BALANCE",
                "severity": "CRITICAL",
                "count": len(results),
                "accounts": [{"account_id": r[0], "balance": float(r[1])} for r in results]
            })
    
    def check_duplicate_refunds(self):
        """Detect invoices refunded multiple times."""
        self.cursor.execute("""
            SELECT 
                reference_id,
                COUNT(*) AS refund_count,
                SUM(amount) AS total_refunded
            FROM transactions
            WHERE type = 'refund'
            GROUP BY reference_id
            HAVING COUNT(*) > 1
        """)
        
        results = self.cursor.fetchall()
        if results:
            self.anomalies.append({
                "type": "DUPLICATE_REFUND",
                "severity": "CRITICAL",
                "count": len(results),
                "invoices": [{"ref": r[0], "refunds": r[1], "total": float(r[2])} for r in results]
            })
    
    def check_ledger_invoice_mismatch(self):
        """Verify ledger matches invoices."""
        self.cursor.execute("""
            WITH ledger AS (
                SELECT account_id, SUM(amount) AS total
                FROM transactions WHERE type = 'charge'
                GROUP BY account_id
            ),
            invoices AS (
                SELECT account_id, SUM(amount) AS total
                FROM invoices WHERE status = 'paid'
                GROUP BY account_id
            )
            SELECT 
                COALESCE(l.account_id, i.account_id) AS account_id,
                COALESCE(l.total, 0) AS ledger_total,
                COALESCE(i.total, 0) AS invoice_total,
                ABS(COALESCE(l.total, 0) - COALESCE(i.total, 0)) AS discrepancy
            FROM ledger l
            FULL OUTER JOIN invoices i USING (account_id)
            WHERE ABS(COALESCE(l.total, 0) - COALESCE(i.total, 0)) > 0.01
        """)
        
        results = self.cursor.fetchall()
        if results:
            self.anomalies.append({
                "type": "LEDGER_MISMATCH",
                "severity": "CRITICAL",
                "count": len(results),
                "accounts": [{
                    "account_id": r[0], 
                    "ledger": float(r[1]), 
                    "invoices": float(r[2]),
                    "discrepancy": float(r[3])
                } for r in results]
            })
    
    def check_rbac_drift(self):
        """Detect permissions not defined in templates."""
        self.cursor.execute("""
            SELECT COUNT(*)
            FROM user_roles ur
            JOIN role_permissions rp ON ur.role_id = rp.role_id
            LEFT JOIN role_permission_templates rpt 
                ON rp.role_id = rpt.role_id AND rp.permission_id = rpt.permission_id
            WHERE rpt.permission_id IS NULL
        """)
        
        count = self.cursor.fetchone()[0]
        if count > 0:
            self.anomalies.append({
                "type": "RBAC_DRIFT",
                "severity": "WARNING",
                "count": count,
                "description": "Permissions granted outside defined templates"
            })
    
    def run_all_checks(self):
        """Execute all validation checks."""
        print(f"[{datetime.now()}] Starting invariant validation...")
        
        self.check_negative_balances()
        self.check_duplicate_refunds()
        self.check_ledger_invoice_mismatch()
        self.check_rbac_drift()
        
        return self.generate_report()
    
    def generate_report(self):
        """Generate anomaly report."""
        report = {
            "timestamp": datetime.now().isoformat(),
            "total_anomalies": len(self.anomalies),
            "critical_count": len([a for a in self.anomalies if a["severity"] == "CRITICAL"]),
            "warning_count": len([a for a in self.anomalies if a["severity"] == "WARNING"]),
            "anomalies": self.anomalies
        }
        
        # Print to stdout (captured by cron and sent to logging system)
        print(json.dumps(report, indent=2))
        
        # If critical anomalies found, trigger alert
        if report["critical_count"] > 0:
            self.send_alert(report)
        
        return report
    
    def send_alert(self, report):
        """Send alert to on-call team."""
        # Integration with PagerDuty, Slack, etc.
        print(f"🚨 CRITICAL: {report['critical_count']} anomalies detected")


if __name__ == "__main__":
    conn = psycopg2.connect(
        host="localhost",
        database="production",
        user="readonly_user",  # Read-only for safety
        password="***"
    )
    
    validator = InvariantValidator(conn)
    report = validator.run_all_checks()
    
    conn.close()
    
    # Exit with non-zero if critical issues found
    if report["critical_count"] > 0:
        exit(1)
```

### Cron Schedule

```bash
# Run every hour
0 * * * * /usr/local/bin/python3 /opt/scripts/invariant_validator.py >> /var/log/invariant_checks.log 2>&1
```

---

## 6. Key Takeaways

### What I've Learned Building Production Billing & RBAC Systems

1. **Immutability Prevents Most Bugs**
   - Append-only ledgers eliminate race conditions
   - Derived balances can't go out of sync
   - Every transaction is auditable

2. **Idempotency is Non-Negotiable**
   - Retry logic must be safe
   - Duplicate API calls can't double-charge
   - Unique constraints on external reference IDs

3. **Validation Before Commit**
   - Catching mistakes before they hit production > detecting after
   - Dry-run mode should be default for config changes
   - Invariant checks are code, not documentation

4. **Blast Radius Control**
   - Large permission changes need staged rollout
   - Canary deployments for config, not just code
   - Automatic rollback scripts generated with every change

5. **Continuous Reconciliation**
   - Don't wait for month-end to detect discrepancies
   - Hourly anomaly detection catches issues fast
   - Structured postmortems prevent repeat incidents

6. **Ownership Mindset**
   - Systems engineer thinks about "what can go wrong"
   - Coder thinks about "how to make it work"
   - Production systems need the former

---

## Usage

This repository is a **thinking framework**, not production code. 

It demonstrates:
- How to model financial transactions correctly
- How to detect anomalies with SQL
- How to control blast radius of config changes
- How to learn from incidents and build guardrails

**Use it to:**
- Understand ledger-based architecture
- Write your own reconciliation queries
- Design staged rollout systems
- Build incident response processes

---

## Author

**Nouman Ashraf**  
16 years building backend systems where correctness matters more than features.

**LinkedIn:** linkedin.com/in/n-ashraf  
**Upwork:** upwork.com/freelancers/~0141b1f49e323d8516

---

**"In production systems, the code that prevents mistakes is more valuable than the code that implements features."**
